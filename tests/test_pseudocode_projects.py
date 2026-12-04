import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from patchlens import diff
from patchlens import open as open_session
from patchlens.backends.ghidra._decompile import AstRow, session_code
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.session import _pseudocode_projects as projects
from patchlens.session._views import decode_function_view

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata/fixtures/rules/added-length-check-new.sql"
KEY = "4" * 64


def test_session_code_preserves_disjoint_addressed_leaf_token_spans() -> None:
    entries = [
        (None, 1, 64, 500),
        (0, 2, 64, 500),
        (1, 2, 80, 81),
        (1, 2, 450, 451),
        (1, 2, 80, 81),
        (0, 3, 250, None),
        (0, 4, 320, 321),
    ]
    nodes: list[AstRow] = [
        {
            "id": index,
            "parent": parent,
            "kind": "token",
            "label": None,
            "line": line,
            "min_rva": lower,
            "max_rva": upper,
        }
        for index, (parent, line, lower, upper) in enumerate(entries)
    ]
    text = "void sample(void) {\n  local();\n}\n"
    mapped = session_code({"status": "ok", "text": text, "nodes": nodes, "rva": 64})
    assert mapped == {
        "status": "ok",
        "text": text,
        "lines": [
            {"line": 2, "min_rva": 80, "max_rva": 81},
            {"line": 2, "min_rva": 450, "max_rva": 451},
        ],
    }


def _cached_comparison(tmp_path: Path) -> tuple[Path, Path, str]:
    plx = tmp_path / "fixture.plx"
    cache = tmp_path / "cache"
    with create_plx(plx) as connection:
        connection.executescript("BEGIN;\n" + FIXTURE.read_text(encoding="utf-8"))
        connection.execute("INSERT INTO meta VALUES ('project_cache_key', ?)", (KEY,))
        (digest,) = connection.execute("SELECT sha256 FROM program").fetchone()
    project = cache / "ghidra" / digest / KEY
    project.mkdir(parents=True)
    (project / "analysis.gpr").touch()
    session = diff(
        plx, plx, out=tmp_path / "out.pldb", config={"cache_dir": str(cache)}
    )
    return session.path, cache, digest


def test_diff_records_an_exact_project_reference_without_local_paths(
    tmp_path: Path,
) -> None:
    session, cache, _ = _cached_comparison(tmp_path)
    with closing(sqlite3.connect(session)) as connection:
        (payload,) = connection.execute(
            "SELECT value FROM meta WHERE key = ?", (projects.PROJECTS_KEY,)
        ).fetchone()
    raw = json.loads(payload)
    schema = json.loads(
        (ROOT / "schemas/pldb-v1.schema.json").read_text(encoding="utf-8")
    )
    schema["$ref"] = "#/$defs/PseudocodeProjects"
    Draft202012Validator(schema).validate(raw)
    assert raw["1"]["old"] == raw["1"]["new"] == {"key": KEY, "analysis_options": "{}"}
    assert str(cache) not in payload and str(tmp_path) not in payload
    reopened = open_session(session, cache_dir=str(cache))
    assert reopened.cache_dir == cache.resolve()
    assert reopened == open_session(session)


def test_project_lookups_batch_only_requested_rvas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session, cache, expected_digest = _cached_comparison(tmp_path)
    requested: list[tuple[str, str, str, tuple[int, ...], int]] = []

    class LocalBackend:
        def __init__(self, cache_dir: Path, *, install_dir: Path | None) -> None:
            self.cache_dir = cache_dir

        def available(self) -> bool:
            return True

        def decompile_project(
            self,
            digest: str,
            key: str,
            options: str,
            rvas: list[int],
            *,
            timeout_s: int,
        ) -> dict[int, dict[str, str | None]]:
            requested.append((digest, key, options, tuple(rvas), timeout_s))
            return {rva: {"status": "ok", "text": "return 0;\n"} for rva in rvas}

    monkeypatch.setattr(projects, "GhidraBackend", LocalBackend)
    sides = projects.load_pseudocode(
        session, 1, {"new": 4480, "old": 4480}, cache_dir=cache, install_dir=tmp_path
    )

    assert requested == [(expected_digest, KEY, "{}", (4480,), 30)]
    assert sides == {
        "old": {"status": "ok", "text": "return 0;\n"},
        "new": {"status": "ok", "text": "return 0;\n"},
    }


def test_invalid_reference_is_rejected_without_opening_a_project(
    tmp_path: Path,
) -> None:
    session, cache, _ = _cached_comparison(tmp_path)
    with closing(sqlite3.connect(session)) as connection, connection:
        connection.execute(
            "UPDATE meta SET value = ? WHERE key = ?",
            (
                json.dumps(
                    {"1": {"new": {"key": "../unrelated", "analysis_options": "{}"}}}
                ),
                projects.PROJECTS_KEY,
            ),
        )

    with pytest.raises(PatchLensError, match="invalid project reference") as failure:
        projects.load_pseudocode(
            session, 1, {"new": 4480}, cache_dir=cache, install_dir=tmp_path
        )
    assert failure.value.exit_code == 5


def test_native_function_view_preserves_a_zero_plx_block_id(tmp_path: Path) -> None:
    fixture = (ROOT / "testdata/fixtures/plx/minimal.sql").read_text(encoding="utf-8")
    inputs = [tmp_path / "old.plx", tmp_path / "new.plx"]
    for path, immediate in zip(inputs, (1, 2), strict=True):
        with create_plx(path) as connection:
            connection.executescript("BEGIN;\n" + fixture)
            connection.execute("PRAGMA defer_foreign_keys = ON")
            connection.execute("UPDATE block SET id = 0 WHERE id = 2")
            connection.execute("UPDATE insn SET block_id = 0 WHERE block_id = 2")
            connection.execute(
                """UPDATE insn SET bytes = ?, operands = ?, norm = ?
                   WHERE block_id = 0 AND idx = 0""",
                (
                    bytes([0xB8, immediate, 0, 0, 0]),
                    f"eax, {immediate}",
                    f"mov eax {immediate}",
                ),
            )
    session = diff(*inputs, out=tmp_path / "comparison.pldb")
    with closing(sqlite3.connect(session.path)) as connection:
        match_id, payload = connection.execute(
            """SELECT fm.id, fv.view_zst FROM function_match AS fm
               JOIN function_view AS fv ON fv.match_id = fm.id
               WHERE fm.old_name = 'return_one' AND fm.new_name = 'return_one'"""
        ).fetchone()
    schema = json.loads(
        (ROOT / "schemas/pldb-v1.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator(schema).validate(decode_function_view(payload))
    view = session.function_diff(match_id)
    assert [block.old for block in view.blocks.modified] == [0]
    assert [block.new for block in view.blocks.modified] == [0]
