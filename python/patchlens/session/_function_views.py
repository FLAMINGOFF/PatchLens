"""Read function views and save pseudocode resolved from their local projects."""

import json
import sqlite3
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import zstandard

from patchlens.errors import PatchLensError
from patchlens.session import (
    _SCHEMA_VERSION,
    Candidate,
    CandidateEndpoint,
    Session,
    _invalid,
    _read_database,
)
from patchlens.session._pseudocode_projects import (
    PROJECTS_KEY,
    collect_project_requests,
    decompile_project_requests,
    load_pseudocode,
)
from patchlens.session._views import decode_function_view
from patchlens.session.function_diff import FunctionDiff, PseudocodeDiff, PseudocodeSide

_SIDES = ("old", "new")
_STATUS = frozenset({"ok", "timeout", "error"})
_LOCAL_ONLY = {sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_PERM}
_View = dict[str, Any]
_Code = dict[str, str | None]
_CodePair = tuple[PseudocodeSide, PseudocodeSide]


@dataclass(frozen=True, slots=True)
class _Endpoint:
    fid: int
    rva: int
    name: str | None


@dataclass(frozen=True, slots=True)
class _Snapshot:
    pair_id: int
    ends: dict[str, _Endpoint]
    kind: str
    changed: bool
    identity: tuple[object, ...]
    payload: bytes | None
    view: _View


def read_function_diff(
    path: Path,
    match: Candidate | int,
    *,
    cache_dir: Path | None,
    install_dir: Path | None,
) -> FunctionDiff:
    """Return the current structural view and an optional lazy pseudocode loader."""
    match_id = _match_id(match)
    original = read_stored_view(path, match_id)
    if isinstance(match, Candidate):
        _check_candidate(match, original)

    if original.payload is None or not _missing(original):
        return FunctionDiff.from_view(match_id, original.view, source_path=path)

    def pseudocode() -> _CodePair:
        try:
            with _read_database(path) as db:
                current = _refresh(db, path, match_id, original)
            missing = _missing(current)
            if not missing:
                return _code_pair(current.view)
            resolved = load_pseudocode(
                path,
                current.pair_id,
                missing,
                cache_dir=cache_dir,
                install_dir=install_dir,
            )
            if resolved.keys() - missing.keys():
                raise _invalid(
                    path, "pseudocode response includes an unrequested function"
                )
            for item in resolved.values():
                _validate_code(path, item)
            return _save(path, match_id, current, resolved)
        except PatchLensError as error:
            if error.exit_code == 2:
                raise _invalid(
                    path, "function view became unavailable during pseudocode retrieval"
                ) from error
            raise

    return FunctionDiff.from_view(
        match_id, original.view, load_pseudocode=pseudocode, source_path=path
    )


def read_stored_view(path: Path, match_id: int) -> _Snapshot:
    """Read a snapshot without fetching or updating pseudocode."""
    match_id = _match_id(match_id)
    with _read_database(path) as db:
        return _snapshot(db, path, match_id)


def stored_pseudocode(snapshot: _Snapshot) -> PseudocodeDiff:
    """Build a pseudocode diff with no loader using the snapshot alone."""
    return PseudocodeDiff(
        *_code_pair(snapshot.view),
        old_present="old" in snapshot.ends,
        new_present="new" in snapshot.ends,
    )


def read_report_diffs(
    session: Session, candidates: Sequence[Candidate], *, pseudocode: bool
) -> list[FunctionDiff]:
    """Read report views in candidate order and optionally resolve local pseudocode."""
    if not candidates:
        return []
    path = session.path
    originals: dict[int, _Snapshot] = {}
    match_ids: list[int] = []
    with _read_database(path) as db:
        for candidate in candidates:
            match_id = _match_id(candidate)
            if match_id not in originals:
                originals[match_id] = _snapshot(db, path, match_id)
            _check_candidate(candidate, originals[match_id])
            match_ids.append(match_id)
        missing = {
            match_id: _missing(snapshot)
            for match_id, snapshot in originals.items()
            if pseudocode and snapshot.payload is not None
        }
        requests = (
            collect_project_requests(
                path,
                db,
                (
                    (originals[match_id].pair_id, side, rva)
                    for match_id, sides in missing.items()
                    for side, rva in sides.items()
                ),
            )
            if pseudocode
            else {}
        )

    views = {
        match_id: FunctionDiff.from_view(match_id, snapshot.view, source_path=path)
        for match_id, snapshot in originals.items()
    }
    if requests:
        try:
            decoded = decompile_project_requests(
                requests, cache_dir=session.cache_dir, install_dir=session.install_dir
            )
            resolved: dict[int, dict[str, _Code]] = {}
            for match_id, sides in missing.items():
                for side, rva in sides.items():
                    code = decoded.get((originals[match_id].pair_id, side, rva))
                    if code is not None:
                        _validate_code(path, code)
                        resolved.setdefault(match_id, {})[side] = code
            latest = _save_views(path, originals, resolved)
        except PatchLensError as error:
            if error.exit_code == 2:
                raise _invalid(
                    path, "function view became unavailable during pseudocode retrieval"
                ) from error
            raise
        for match_id, snapshot in latest.items():
            views[match_id] = replace(
                views[match_id],
                pseudocode=stored_pseudocode(snapshot),
            )
    return [views[match_id] for match_id in match_ids]


def _match_id(match: Candidate | int) -> int:
    match_id = match.match_id if isinstance(match, Candidate) else match
    if type(match_id) is not int or not 0 < match_id < (1 << 63):
        raise PatchLensError(
            "A function match ID must be a positive SQLite integer", exit_code=1
        )
    return match_id


def _check_candidate(match: Candidate, snapshot: _Snapshot) -> None:
    for name, candidate in (("old", match.old), ("new", match.new)):
        end = snapshot.ends.get(name)
        stored = (
            CandidateEndpoint(end.name, end.rva)
            if end
            else CandidateEndpoint(None, None)
        )
        if candidate != stored:
            raise PatchLensError(
                "Candidate does not describe this function match", exit_code=2
            )


def _endpoint(path: Path, fid: object, rva: object, name: object) -> _Endpoint | None:
    if fid is None and rva is None and name is None:
        return None
    if (
        type(fid) is not int
        or fid <= 0
        or type(rva) is not int
        or rva < 0
        or (name is not None and not isinstance(name, str))
    ):
        raise _invalid(path, "invalid function match endpoint")
    return _Endpoint(fid, rva, name)


def _snapshot(db: sqlite3.Connection, path: Path, match_id: int) -> _Snapshot:
    row = db.execute(
        """SELECT fm.pair_id, fm.kind, fm.changed, fm.old_fid, fm.old_rva,
                  fm.old_name, fm.new_fid, fm.new_rva, fm.new_name, fv.view_zst
           FROM function_match AS fm LEFT JOIN function_view AS fv ON fv.match_id = fm.id
           WHERE fm.id = ?""",
        (match_id,),
    ).fetchone()
    if row is None:
        raise PatchLensError(f"Unknown function match ID {match_id}", exit_code=2)
    (
        pair_id,
        kind,
        changed,
        old_id,
        old_rva,
        old_name,
        new_id,
        new_rva,
        new_name,
        data,
    ) = row
    old = _endpoint(path, old_id, old_rva, old_name)
    new = _endpoint(path, new_id, new_rva, new_name)
    ends = {
        name: end
        for name, end in zip(_SIDES, (old, new), strict=True)
        if end is not None
    }
    expected_sides = {
        "added": {"new"},
        "removed": {"old"},
        "matched": {"old", "new"},
        "inlined": {"old", "new"},
        "extracted": {"old", "new"},
        "merged": {"old", "new"},
    }
    if (
        type(pair_id) is not int
        or type(changed) is not int
        or changed not in (0, 1)
        or kind not in expected_sides
        or ends.keys() != expected_sides[kind]
    ):
        raise _invalid(path, f"invalid relation for match {match_id}")

    if data is None and kind == "matched" and changed == 0:
        view = {"old": {"pseudocode": None}, "new": {"pseudocode": None}, "diff": None}
        return _Snapshot(pair_id, ends, kind, False, (), None, view)
    if not isinstance(data, bytes):
        raise _invalid(path, f"missing or invalid function view for match {match_id}")
    view = decode_function_view(data)
    for name in _SIDES:
        side = view[name]
        end = ends.get(name)
        valid = side is None if end is None else _side_matches(side, end)
        if not valid:
            raise _invalid(
                path, f"function view {name} does not match relation {match_id}"
            )
        if side is not None and side["pseudocode"] is not None:
            _validate_code(path, side["pseudocode"])

    created_at, projects = db.execute(
        """SELECT (SELECT value FROM meta WHERE key = 'created_at'),
                  (SELECT value FROM meta WHERE key = ?)""",
        (PROJECTS_KEY,),
    ).fetchone()
    sources = db.execute(
        "SELECT side, sha256, plx_path, program_json FROM side WHERE pair_id = ? ORDER BY side",
        (pair_id,),
    ).fetchall()
    if not created_at or [source[0] for source in sources] != ["new", "old"]:
        raise _invalid(path, f"missing session provenance for match {match_id}")
    return _Snapshot(
        pair_id, ends, kind, bool(changed), (created_at, projects, *sources), data, view
    )


def _side_matches(side: object, end: _Endpoint) -> bool:
    if not isinstance(side, dict) or "pseudocode" not in side:
        return False
    function = side.get("function")
    return (
        isinstance(function, dict)
        and type(function.get("id")) is int
        and function.get("id") == end.fid
        and type(function.get("entry_rva")) is int
        and function.get("entry_rva") == end.rva
        and function.get("name") == end.name
    )


def _validate_code(path: Path, code: object) -> None:
    if not isinstance(code, dict) or code.keys() != {"status", "text"}:
        raise _invalid(path, "invalid pseudocode record")
    status, text = code["status"], code["text"]
    if (
        not isinstance(status, str)
        or status not in _STATUS
        or (text is not None and (status != "ok" or not isinstance(text, str)))
    ):
        raise _invalid(path, "invalid pseudocode status or text")


def _structure(view: _View) -> tuple[object, ...]:
    return (
        view["diff"],
        *(
            None
            if side is None
            else {key: value for key, value in side.items() if key != "pseudocode"}
            for side in (view["old"], view["new"])
        ),
    )


def _refresh(
    db: sqlite3.Connection, path: Path, match_id: int, original: _Snapshot
) -> _Snapshot:
    latest = _snapshot(db, path, match_id)
    if (
        latest.identity != original.identity
        or latest.pair_id != original.pair_id
        or latest.ends != original.ends
        or latest.kind != original.kind
        or latest.changed != original.changed
        or (
            latest.payload != original.payload
            and _structure(latest.view) != _structure(original.view)
        )
    ):
        raise _invalid(path, "function view changed during pseudocode retrieval")
    return latest


def _missing(snapshot: _Snapshot) -> dict[str, int]:
    return {
        name: end.rva
        for name, end in snapshot.ends.items()
        if (code := snapshot.view[name]["pseudocode"]) is None
        or (code["status"] == "ok" and code["text"] is None)
    }


def _code_pair(view: _View) -> _CodePair:
    old, new = view["old"], view["new"]
    return PseudocodeSide.from_view(
        None if old is None else old["pseudocode"]
    ), PseudocodeSide.from_view(None if new is None else new["pseudocode"])


def _merge(snapshot: _Snapshot, resolved: dict[str, _Code]) -> bool:
    changed = False
    for name in _missing(snapshot):
        if name in resolved:
            snapshot.view[name]["pseudocode"] = resolved[name]
            changed = True
    return changed


def _authorize_view_update(
    action: int,
    table: str | None,
    column: str | None,
    database: str | None,
    trigger: str | None,
) -> int:
    if trigger is None and (
        action
        in (sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION)
        or (
            action == sqlite3.SQLITE_UPDATE
            and (table, column, database) == ("function_view", "view_zst", "main")
        )
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _save(
    path: Path, match_id: int, original: _Snapshot, resolved: dict[str, _Code]
) -> _CodePair:
    latest = _save_views(
        path, {match_id: original}, {match_id: resolved} if resolved else {}
    )
    return _code_pair(latest[match_id].view)


def _save_views(
    path: Path,
    originals: Mapping[int, _Snapshot],
    resolved: Mapping[int, dict[str, _Code]],
) -> dict[int, _Snapshot]:
    try:
        if resolved:
            with (
                closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db,
                db,
            ):
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("BEGIN IMMEDIATE")
                if db.execute("PRAGMA user_version").fetchone() != (_SCHEMA_VERSION,):
                    raise _invalid(
                        path, "session version changed during pseudocode retrieval"
                    )
                latest = {
                    match_id: _refresh(db, path, match_id, original)
                    for match_id, original in originals.items()
                }
                compressor = zstandard.ZstdCompressor(level=3)
                db.set_authorizer(_authorize_view_update)
                for match_id, codes in resolved.items():
                    snapshot = latest[match_id]
                    if not _merge(snapshot, codes):
                        continue
                    payload = compressor.compress(
                        json.dumps(
                            snapshot.view,
                            ensure_ascii=False,
                            allow_nan=False,
                            separators=(",", ":"),
                            sort_keys=True,
                        ).encode("utf-8")
                    )
                    result = db.execute(
                        "UPDATE function_view SET view_zst = ? WHERE match_id = ? AND view_zst = ?",
                        (payload, match_id, snapshot.payload),
                    )
                    if result.rowcount != 1:
                        raise _invalid(
                            path, "function view changed during pseudocode persistence"
                        )
                return latest
    except sqlite3.DatabaseError as error:
        if (getattr(error, "sqlite_errorcode", 0) & 0xFF) not in _LOCAL_ONLY:
            raise _invalid(path, f"could not save pseudocode: {error}") from error
    except (ValueError, zstandard.ZstdError) as error:
        raise _invalid(path, f"could not encode pseudocode: {error}") from error

    with _read_database(path) as db:
        latest = {
            match_id: _refresh(db, path, match_id, original)
            for match_id, original in originals.items()
        }
    for match_id, codes in resolved.items():
        _merge(latest[match_id], codes)
    return latest
