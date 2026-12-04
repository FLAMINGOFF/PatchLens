import json
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import zstandard
from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.session import Candidate, CandidateEndpoint, Session, open_session
from patchlens.session import _pseudocode_projects as projects
from patchlens.session._function_views import read_report_diffs
from patchlens.session._views import decode_function_view

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"
_OLD_DIGEST = "1" * 64
_NEW_DIGEST = "2" * 64
_PROJECT_KEY = "4" * 64
_OptionsCall = tuple[str, str, str, tuple[int, ...], int]


@pytest.fixture
def comparison(tmp_path: Path) -> tuple[Session, list[Candidate]]:
    for side, digest in (("old", _OLD_DIGEST), ("new", _NEW_DIGEST)):
        with create_plx(tmp_path / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))
            db.execute("UPDATE program SET sha256 = ?", (digest,))
            db.execute("UPDATE function SET name_source = 'dwarf'")
            if side == "new":
                db.execute(
                    """UPDATE insn SET mnemonic = 'sub', bytes = X'29c0', norm = 'sub eax eax'
                       WHERE block_id = 1 AND idx = 0"""
                )
                db.execute(
                    """UPDATE insn SET bytes = X'b802000000', operands = 'eax, 2', norm = 'mov eax 2'
                       WHERE block_id = 2 AND idx = 0"""
                )
    plx_old, plx_new = (tmp_path / f"{side}.plx" for side in ("old", "new"))
    output = tmp_path / "report.pldb"
    _core.match_and_diff(str(plx_old), str(plx_new), str(output), "{}")
    cache = tmp_path / "cache"
    for digest in (_OLD_DIGEST, _NEW_DIGEST):
        project = cache / "ghidra" / digest / _PROJECT_KEY
        project.mkdir(parents=True)
        (project / "analysis.gpr").touch()
    with closing(sqlite3.connect(output)) as db, db:
        db.executescript(
            """INSERT INTO pair (id, path, status) SELECT 2, 'other', status FROM pair WHERE id = 1;
               INSERT INTO side SELECT 2, side, sha256, file_name, plx_path, program_json
               FROM side WHERE pair_id = 1;
               INSERT INTO function_match SELECT id+100, 2, old_fid, new_fid, old_rva,
                   new_rva, old_name, new_name, kind, stage, similarity, confidence,
                   changed, evidence FROM function_match WHERE pair_id = 1 AND changed = 1;
               INSERT INTO function_view SELECT match_id+100, view_zst FROM function_view;"""
        )
        refs = {
            side: {"key": _PROJECT_KEY, "analysis_options": "{}"}
            for side in ("old", "new")
        }
        db.execute(
            "INSERT INTO meta VALUES (?, ?)",
            (projects.PROJECTS_KEY, json.dumps({"1": refs, "2": refs})),
        )
        candidates = [
            Candidate(
                rank,
                1.0,
                mid,
                CandidateEndpoint(old, old_rva),
                CandidateEndpoint(new, new_rva),
                (),
                (),
                {},
            )
            for rank, (mid, old, old_rva, new, new_rva) in enumerate(
                db.execute(
                    """SELECT id, old_name, old_rva, new_name, new_rva FROM function_match
                       WHERE changed = 1 ORDER BY id DESC"""
                ),
                1,
            )
        ]
    assert len(candidates) == 4
    return open_session(
        output, cache_dir=cache, install_dir=tmp_path / "jdk"
    ), candidates


def _view(session: Session, match_id: int) -> dict[str, Any]:
    with closing(sqlite3.connect(session.path)) as db:
        (payload,) = db.execute(
            "SELECT view_zst FROM function_view WHERE match_id = ?", (match_id,)
        ).fetchone()
    return decode_function_view(payload)


def _store(session: Session, match_id: int, view: dict[str, Any]) -> None:
    payload = zstandard.ZstdCompressor().compress(json.dumps(view).encode("utf-8"))
    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute(
            "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
            (payload, match_id),
        )


def _backend(
    monkeypatch: pytest.MonkeyPatch, on_request: Callable[[], None] | None = None
) -> list[_OptionsCall]:
    calls: list[_OptionsCall] = []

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
            if not calls and on_request is not None:
                on_request()
            calls.append((digest, key, options, tuple(rvas), timeout_s))
            if digest == _OLD_DIGEST:
                return {rva: {"status": "ok", "text": "return 1;\n"} for rva in rvas}
            return {
                rva: {"status": "ok", "text": "return 2;\n"}
                if rva == 0
                else {"status": "timeout", "text": None}
                for rva in rvas
            }

    monkeypatch.setattr(projects, "GhidraBackend", LocalBackend)
    return calls


def test_report_batches_by_exact_project_across_pairs_and_persists_results(
    comparison: tuple[Session, list[Candidate]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session, candidates = comparison

    def concurrent_pseudocode() -> None:
        first = candidates[0]
        view = _view(session, first.match_id)
        view["old"]["pseudocode"] = {"status": "ok", "text": "return 3;\n"}
        _store(session, first.match_id, view)

    calls = _backend(monkeypatch, concurrent_pseudocode)
    result = read_report_diffs(session, candidates, pseudocode=True)
    assert [diff.match_id for diff in result] == [item.match_id for item in candidates]
    assert calls == [
        (_OLD_DIGEST, _PROJECT_KEY, "{}", (0, 4), 30),
        (_NEW_DIGEST, _PROJECT_KEY, "{}", (0, 4), 30),
    ]
    for candidate, diff in zip(candidates, result, strict=True):
        saved = _view(session, candidate.match_id)
        assert diff.source_path == session.path
        assert diff.insns and diff.blocks.modified
        expected_old = "return 3;\n" if candidate == candidates[0] else "return 1;\n"
        assert diff.pseudocode.old.text == expected_old
        assert saved["old"]["pseudocode"]["text"] == expected_old
        if candidate.new.rva == 0:
            assert "+return 2;\n" in diff.pseudocode.unified()
            assert saved["new"]["pseudocode"]["status"] == "ok"
        else:
            assert diff.pseudocode.new.status == "timeout"
            assert diff.pseudocode.unified() == ""
            assert saved["new"]["pseudocode"]["status"] == "timeout"

    reread = read_report_diffs(session, candidates, pseudocode=True)
    assert [item.pseudocode.unified() for item in reread] == [
        item.pseudocode.unified() for item in result
    ]
    assert len(calls) == 2


def test_structural_report_does_not_read_project_references_or_decompile(
    comparison: tuple[Session, list[Candidate]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session, candidates = comparison
    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute(
            "UPDATE meta SET value = 'invalid project JSON' WHERE key = ?",
            (projects.PROJECTS_KEY,),
        )
    backend = Mock(side_effect=AssertionError("structural reports must not decompile"))
    monkeypatch.setattr(projects, "GhidraBackend", backend)
    result = read_report_diffs(session, candidates, pseudocode=False)
    assert len(result) == len(candidates)
    assert all(item.insns and item.blocks.modified for item in result)
    assert all(item.pseudocode.unified() == "" for item in result)
    backend.assert_not_called()


def test_batch_never_saves_results_if_a_report_view_was_replaced(
    comparison: tuple[Session, list[Candidate]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session, candidates = comparison

    def replace_view() -> None:
        last = candidates[-1]
        view = _view(session, last.match_id)
        view["new"]["function"]["size"] += 1
        _store(session, last.match_id, view)

    _backend(monkeypatch, replace_view)
    with pytest.raises(
        PatchLensError, match="changed during pseudocode retrieval"
    ) as stale:
        read_report_diffs(session, candidates, pseudocode=True)
    assert stale.value.exit_code == 5
    for candidate in candidates:
        view = _view(session, candidate.match_id)
        assert view["old"]["pseudocode"] is None and view["new"]["pseudocode"] is None


def test_malformed_structural_view_is_rejected_before_decompilation(
    comparison: tuple[Session, list[Candidate]], monkeypatch: pytest.MonkeyPatch
) -> None:
    session, candidates = comparison
    last = candidates[-1]
    view = _view(session, last.match_id)
    view["diff"]["blocks"][0]["cost"] = "invalid"
    _store(session, last.match_id, view)
    calls = _backend(monkeypatch)
    with pytest.raises(PatchLensError, match="invalid block cost") as malformed:
        read_report_diffs(session, candidates, pseudocode=True)
    assert malformed.value.exit_code == 5
    assert calls == []
