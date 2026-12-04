import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import zstandard
from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.session import CandidateEndpoint, Session, _function_views, open_session
from patchlens.session._views import decode_function_view
from patchlens.session.function_diff import PseudocodeLine

_FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"
_OLD = {"status": "ok", "text": "unsigned value(void) {\n    return 1;\n}\n"}
_NEW = {"status": "ok", "text": "unsigned value(void) {\n    return 2;\n}\n"}
_TIMEOUT = {"status": "timeout", "text": None}


def _session(
    tmp_path: Path, *, case: str = "added-length-check", unchanged: bool = False
) -> Session:
    for name in ("old", "new"):
        side = "old" if unchanged else name
        source = _FIXTURES / f"{case}-{side}.sql"
        with create_plx(tmp_path / f"{name}.plx") as db:
            db.executescript("BEGIN;\n" + source.read_text(encoding="utf-8"))
    path = tmp_path / "comparison.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(path), "{}"
    )
    return open_session(
        path, cache_dir=tmp_path / "cache", install_dir=tmp_path / "jdk"
    )


def _match_id(session: Session, name: str = "patchlens_case") -> int:
    with closing(sqlite3.connect(session.path)) as db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = ?", (name,)
        ).fetchone()
    return int(match_id)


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


def test_function_diff_is_lazy_and_reuses_persisted_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    candidate = next(
        item for item in session.candidates() if item.new.name == "patchlens_case"
    )

    def decompile(*args: object, **kwargs: object) -> dict[str, dict[str, str]]:
        # The lazy call has released its read snapshot while work is in progress.
        with closing(sqlite3.connect(session.path)) as db, db:
            db.execute("BEGIN EXCLUSIVE")
        return {"old": _OLD, "new": _NEW}

    loader = Mock(side_effect=decompile)
    monkeypatch.setattr(_function_views, "load_pseudocode", loader)
    diff = session.function_diff(candidate)
    assert diff.match_id == candidate.match_id
    assert diff.blocks.modified
    assert diff.edges and diff.insns
    loader.assert_not_called()

    assert "+    return 2;\n" in diff.pseudocode.unified()
    loader.assert_called_once_with(
        session.path,
        1,
        {"old": candidate.old.rva, "new": candidate.new.rva},
        cache_dir=session.cache_dir,
        install_dir=session.install_dir,
    )
    saved = _view(session, candidate.match_id)
    assert (saved["old"]["pseudocode"], saved["new"]["pseudocode"]) == (_OLD, _NEW)
    fresh = open_session(session.path).function_diff(candidate.match_id)
    assert fresh.pseudocode.unified() == diff.pseudocode.unified()
    assert loader.call_count == 1


def test_legacy_missing_text_is_retried_while_stored_timeout_is_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)
    view = _view(session, match_id)
    view["old"]["pseudocode"] = {"status": "ok", "text": None}
    view["new"]["pseudocode"] = _TIMEOUT
    _store(session, match_id, view)
    loader = Mock(return_value={"old": _OLD})
    monkeypatch.setattr(_function_views, "load_pseudocode", loader)
    diff = session.function_diff(match_id)
    assert diff.pseudocode.unified() == ""
    assert diff.pseudocode.old.status == "ok"
    assert diff.pseudocode.new.status == "timeout"
    assert loader.call_args.args[2] == {"old": view["old"]["function"]["entry_rva"]}
    saved = _view(session, match_id)
    assert (saved["old"]["pseudocode"], saved["new"]["pseudocode"]) == (_OLD, _TIMEOUT)


def test_explicit_resolution_enriches_identical_legacy_text_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)
    view = _view(session, match_id)
    view["old"]["pseudocode"] = _OLD
    view["new"]["pseudocode"] = _TIMEOUT
    _store(session, match_id, view)
    start = view["old"]["function"]["entry_rva"]
    mapped = {**_OLD, "lines": [{"line": 2, "min_rva": start, "max_rva": start}]}
    loader = Mock(return_value={"old": mapped})
    monkeypatch.setattr(_function_views, "load_pseudocode", loader)

    saved_view = _function_views.read_stored_view(session.path, match_id)
    assert not _function_views.stored_pseudocode(saved_view).old.lines
    assert session.function_diff(match_id).pseudocode.old.text == _OLD["text"]
    loader.assert_not_called()

    updated = _function_views.resolve_pseudocode(
        session.path,
        match_id,
        cache_dir=session.cache_dir,
        install_dir=session.install_dir,
    )
    assert updated.present == (True, True)
    assert updated.old.text == _OLD["text"]
    assert updated.old.lines == (PseudocodeLine(2, start, start),)
    assert updated.new.status == "timeout"
    loader.assert_called_once_with(
        session.path,
        1,
        {"old": start},
        cache_dir=session.cache_dir,
        install_dir=session.install_dir,
    )
    assert _view(session, match_id)["old"]["pseudocode"] == mapped
    assert _function_views.resolve_pseudocode(session.path, match_id).old == updated.old
    assert loader.call_count == 1


def test_explicit_mapping_does_not_replace_different_existing_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)
    view = _view(session, match_id)
    view["old"]["pseudocode"] = _OLD
    view["new"]["pseudocode"] = _TIMEOUT
    _store(session, match_id, view)
    original = session.path.read_bytes()
    loader = Mock(
        return_value={
            "old": {**_NEW, "lines": [{"line": 2, "min_rva": 48, "max_rva": 48}]}
        }
    )
    monkeypatch.setattr(_function_views, "load_pseudocode", loader)
    code = _function_views.resolve_pseudocode(session.path, match_id)
    loader.assert_called_once()
    assert code.old.text == _OLD["text"] and not code.old.lines
    assert session.path.read_bytes() == original


def test_persistence_merges_independent_concurrent_pseudocode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)
    concurrent = {"status": "ok", "text": "unsigned value(void) {\n    return 3;\n}\n"}

    def decompile(*args: object, **kwargs: object) -> dict[str, dict[str, str]]:
        view = _view(session, match_id)
        view["old"]["pseudocode"] = concurrent
        _store(session, match_id, view)
        return {"old": _OLD, "new": _NEW}

    monkeypatch.setattr(_function_views, "load_pseudocode", decompile)
    diff = session.function_diff(match_id).pseudocode.unified()
    assert "-    return 3;\n" in diff
    assert "+    return 2;\n" in diff
    saved = _view(session, match_id)
    assert (saved["old"]["pseudocode"], saved["new"]["pseudocode"]) == (
        concurrent,
        _NEW,
    )


def test_read_only_session_can_show_local_pseudocode_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)
    connect = sqlite3.connect

    def readonly(path: str | Path, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        if isinstance(path, str) and path.endswith("?mode=rw"):
            path = path.removesuffix("?mode=rw") + "?mode=ro"
        connection: sqlite3.Connection = connect(path, *args, **kwargs)
        return connection

    monkeypatch.setattr(sqlite3, "connect", readonly)
    monkeypatch.setattr(
        _function_views,
        "load_pseudocode",
        Mock(return_value={"old": _OLD, "new": _NEW}),
    )
    assert "+    return 2;\n" in session.function_diff(match_id).pseudocode.unified()
    saved = _view(session, match_id)
    assert saved["old"]["pseudocode"] is None
    assert saved["new"]["pseudocode"] is None


def test_pseudocode_does_not_attach_to_replaced_view(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path)
    match_id = _match_id(session)

    def decompile(*args: object, **kwargs: object) -> dict[str, dict[str, str]]:
        view = _view(session, match_id)
        view["new"]["function"]["size"] += 1
        _store(session, match_id, view)
        return {"old": _OLD, "new": _NEW}

    monkeypatch.setattr(_function_views, "load_pseudocode", decompile)
    with pytest.raises(PatchLensError, match="changed during pseudocode") as caught:
        session.function_diff(match_id).pseudocode.unified()
    assert caught.value.exit_code == 5
    assert _view(session, match_id)["new"]["pseudocode"] is None


def test_unchanged_function_and_invalid_lookup(tmp_path: Path) -> None:
    session = _session(tmp_path, unchanged=True)
    match_id = _match_id(session)
    diff = session.function_diff(match_id)
    assert (
        not diff.blocks.added and not diff.blocks.removed and not diff.blocks.modified
    )
    assert not diff.insns and not diff.edges
    assert diff.pseudocode.unified() == ""
    with pytest.raises(PatchLensError, match="positive") as invalid:
        session.function_diff(True)
    with pytest.raises(PatchLensError, match="Unknown") as missing:
        session.function_diff(100)
    assert invalid.value.exit_code == 1
    assert missing.value.exit_code == 2


def test_added_function_only_requests_its_existing_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path, case="integer-overflow-check")
    added = next(
        item for item in session.candidates() if item.new.name == "RtlULongAdd"
    )
    assert added.old.name is None
    loader = Mock(return_value={"new": _NEW})
    monkeypatch.setattr(_function_views, "load_pseudocode", loader)
    diff = session.function_diff(added)
    assert diff.blocks.added
    assert "+    return 2;\n" in diff.pseudocode.unified()
    assert loader.call_args.args[2] == {"new": added.new.rva}
    with pytest.raises(PatchLensError, match="does not describe") as mismatch:
        session.function_diff(replace(added, old=CandidateEndpoint("other", 0)))
    assert mismatch.value.exit_code == 2
