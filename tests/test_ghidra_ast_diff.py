import json
import os
import re
import shutil
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import pytest
import zstandard
from patchlens import _core
from patchlens.backends.base import SymbolConfig
from patchlens.backends.ghidra.backend import GhidraBackend

pytestmark = pytest.mark.ghidra

_ROOT = Path(__file__).resolve().parents[1]
_CHANGED = "patchlens_case"
_UNCHANGED = "patchlens_shared_00"
_GUARD = re.compile(r"\bif\s*\(\w+\s*<\s*(?:0x21|33)\s*\)")


@dataclass(frozen=True)
class _Export:
    path: Path
    function_id: int
    text: str
    prototype_line: int
    unchanged_text: str


def _decompiled_text(db: sqlite3.Connection, function_id: int) -> str:
    status, code = db.execute(
        "SELECT status, text_zst FROM pseudocode WHERE function_id = ?",
        (function_id,),
    ).fetchone()
    assert status == "ok"
    return zstandard.decompress(code).decode("utf-8")


@pytest.fixture(scope="module")
def ast_pair(tmp_path_factory: pytest.TempPathFactory) -> tuple[_Export, _Export]:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", _ROOT / "testdata/synth/out"))
    profile = corpus / "added-length-check" / "elf-x86_64-gcc"
    scratch = tmp_path_factory.mktemp("ghidra-ast")
    backend = GhidraBackend(scratch / "cache")
    exports = []
    for side in ("old", "new"):
        binary = profile / side / "debug" / "sample.so"
        assert binary.is_file(), "Build the synthetic inputs with `just synth`"
        database = scratch / f"{side}.plx"
        backend.export(binary, database, symbols=SymbolConfig(), timeout_s=120)
        with closing(sqlite3.connect(database)) as db:
            functions = {
                name: (function_id, rva)
                for name, function_id, rva in db.execute(
                    "SELECT name, id, entry_rva FROM function WHERE name IN (?, ?)",
                    (_CHANGED, _UNCHANGED),
                )
            }
        function_id, rva = functions[_CHANGED]
        unchanged_id, unchanged_rva = functions[_UNCHANGED]
        backend.decompile(binary, database, [rva, unchanged_rva], timeout_s=30)
        assert _core.validate_plx(str(database)) == []
        with closing(sqlite3.connect(database)) as db:
            ((prototype_line,),) = db.execute(
                "SELECT line FROM ast_node WHERE function_id = ? AND kind = 'prototype'",
                (function_id,),
            ).fetchall()
            assert type(prototype_line) is int and prototype_line > 0
            assert db.execute(
                "SELECT 1 FROM ast_node WHERE function_id = ? AND id = 0",
                (unchanged_id,),
            ).fetchone() == (1,)
            exports.append(
                _Export(
                    database,
                    function_id,
                    _decompiled_text(db, function_id),
                    prototype_line,
                    _decompiled_text(db, unchanged_id),
                )
            )
    return exports[0], exports[1]


def _matches(old: Path, new: Path, session: Path) -> dict[str, int]:
    _core.match_and_diff(str(old), str(new), str(session), "{}")
    with closing(sqlite3.connect(session)) as db:
        return dict(
            db.execute(
                """SELECT old_name, id FROM function_match
                   WHERE kind = 'matched' AND old_name = new_name
                       AND old_name IN (?, ?)""",
                (_CHANGED, _UNCHANGED),
            )
        )


def _saved_edits(
    session: Path,
) -> list[tuple[int, str, int | None, int | None, int | None, int | None, str | None]]:
    with closing(sqlite3.connect(session)) as db:
        return db.execute(
            """SELECT match_id, op, old_node, new_node, old_line, new_line, detail
               FROM ast_edit ORDER BY rowid"""
        ).fetchall()


def test_synthetic_guard_adds_a_real_ast_edit_and_persists_it(
    tmp_path: Path, ast_pair: tuple[_Export, _Export]
) -> None:
    old, new = ast_pair
    assert old.unchanged_text == new.unchanged_text
    assert not _GUARD.search(old.text)
    (guard_line,) = (
        line
        for line, text in enumerate(new.text.splitlines(), 1)
        if _GUARD.search(text)
    )
    assert (
        old.text.splitlines()[old.prototype_line - 1]
        == new.text.splitlines()[new.prototype_line - 1]
    )
    session = tmp_path / "guard.pldb"
    matches = _matches(old.path, new.path, session)
    match_id = matches[_CHANGED]
    requested = [match_id, matches[_UNCHANGED]]
    assert _saved_edits(session) == []

    assert (
        _core.diff_pseudocode(str(old.path), str(new.path), str(session), requested)
        == 2
    )
    edits = _saved_edits(session)
    assert any(
        op in ("insert", "update")
        and new_node is not None
        and new_line == guard_line
        and detail is not None
        and json.loads(detail)["new"]["kind"] == "if"
        for _, op, _, new_node, _, new_line, detail in edits
    ), edits
    assert all(
        relation == match_id
        and old_line != old.prototype_line
        and new_line != new.prototype_line
        for relation, _, _, _, old_line, new_line, _ in edits
    ), edits

    assert (
        _core.diff_pseudocode(str(old.path), str(new.path), str(session), requested)
        == 2
    )
    assert _saved_edits(session) == edits


def _rename_variables(source: _Export, destination: Path) -> None:
    with closing(sqlite3.connect(destination)) as db, db:
        labels = db.execute(
            """SELECT DISTINCT label FROM ast_node
               WHERE function_id = ? AND kind = 'var' AND label IS NOT NULL
               ORDER BY label""",
            (source.function_id,),
        ).fetchall()
        names = {
            label: f"fixture_renamed_{index}" for index, (label,) in enumerate(labels)
        }
        assert names
        pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, names)) + r")\b")
        text = pattern.sub(lambda match: names[match.group()], source.text)
        assert text != source.text
        db.executemany(
            """UPDATE ast_node SET label = ?
               WHERE function_id = ? AND kind = 'var' AND label = ?""",
            [
                (replacement, source.function_id, label)
                for label, replacement in names.items()
            ],
        )
        db.execute(
            "UPDATE pseudocode SET text_zst = ? WHERE function_id = ?",
            (zstandard.compress(text.encode()), source.function_id),
        )


def test_renaming_variables_in_real_ast_has_no_edits(
    tmp_path: Path, ast_pair: tuple[_Export, _Export]
) -> None:
    _, source = ast_pair
    duplicate = tmp_path / "copy.plx"
    shutil.copyfile(source.path, duplicate)
    # Change the spellings in an actual Ghidra tree while preserving its statements.
    _rename_variables(source, duplicate)
    assert _core.validate_plx(str(duplicate)) == []
    session = tmp_path / "unchanged.pldb"
    match_id = _matches(source.path, duplicate, session)[_CHANGED]
    assert (
        _core.diff_pseudocode(
            str(source.path), str(duplicate), str(session), [match_id]
        )
        == 1
    )
    assert _saved_edits(session) == []
