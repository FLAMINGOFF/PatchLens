"""Evaluate local rule evidence and read or write a session's rankings."""

import json
import math
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from itertools import chain, groupby
from os import PathLike
from pathlib import Path, PureWindowsPath
from typing import Any

from patchlens import _core
from patchlens.advisory import Advisory, load_advisory
from patchlens.advisory.matching import (
    AdvisoryTerms,
    advisory_terms,
    combine,
    match_parts,
)
from patchlens.errors import PatchLensError
from patchlens.rules import load_rules
from patchlens.rules.evaluator import evaluate
from patchlens.rules.loader import load_rule
from patchlens.rules.model import Rule, RuleHit
from patchlens.session import (
    Candidate,
    CandidateEndpoint,
    _has_noise_analysis,
    _invalid,
    _read_database,
)
from patchlens.session._views import decode_function_view
from patchlens.weights import load_weights

_MARKER = "scoring_version"
_SCORING_VERSION = "1"
_SCORE_TERMS = ("rules", "magnitude", "reach", "advisory", "noise")
_NOISE_TAGS = frozenset({"stack_cookie", "cfg_check", "spectre_fence", "wil_telemetry"})
_EXPORT = 64

_Record = dict[str, Any]
_Identity = tuple[str, list[tuple[int, str, str]]]
_Rules = str | Path | Iterable[Rule] | None


@dataclass(frozen=True, slots=True)
class _EndpointStats:
    blocks: int
    insns: int
    flags: int


@dataclass(frozen=True, slots=True)
class CandidateBlocks:
    added: int
    removed: int
    modified: int


@dataclass(frozen=True, slots=True)
class CandidateDetails:
    blocks: CandidateBlocks | None
    module: str | None


def triage_session(
    path: Path,
    *,
    advisory: str | PathLike[str] | Advisory | None = None,
    rules: _Rules = None,
    limit: int = -1,
    cache_dir: Path | None = None,
    scoring: Mapping[str, float] | None = None,
) -> list[Candidate]:
    """Evaluate the current function views and atomically replace their rankings.

    Without an advisory, the advisory saved by an earlier triage run is reused.
    """
    selected = _choose_rules(rules)
    chosen = (
        load_advisory(advisory, cache_dir=cache_dir) if advisory is not None else None
    )
    with _read_database(path) as db:
        try:
            identity = _identity(db, path)
            if chosen is None:
                chosen = _stored_advisory(db)
            terms = advisory_terms(chosen) if chosen is not None else None
            snapshot: dict[str, object] = {
                "created_at": identity[0],
                "sides": identity[1],
                "candidates": _score_inputs(db, selected, terms),
            }
            if chosen is not None:
                snapshot["advisory"] = _advisory_record(chosen)
            payload = json.dumps(snapshot, allow_nan=False)
        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            RecursionError,
        ) as error:
            raise _invalid(path, f"invalid scoring input: {error}") from error

    try:
        _core.score_session(
            str(path),
            payload,
            json.dumps(dict(load_weights().scoring if scoring is None else scoring)),
        )
    except (OSError, ValueError) as error:
        raise _invalid(path, f"could not update scores: {error}") from error

    _drop_stale_llm_rank(path)
    try:
        with _read_database(path) as db:
            if _identity(db, path) != identity or not _has_scores(db, path):
                raise _invalid(path, "session was replaced during triage")
            return _candidate_rows(db, path, limit)
    except PatchLensError as error:
        if error.exit_code == 2:
            raise _invalid(path, "session became unavailable during triage") from error
        raise


def _drop_stale_llm_rank(path: Path) -> None:
    """Clear a model order whose candidates are no longer the top in that order."""
    from patchlens.llm._rerank import META_KEY

    with _read_database(path) as db:
        row = db.execute("SELECT value FROM meta WHERE key = ?", (META_KEY,)).fetchone()
        if row is None:
            if (
                db.execute(
                    "SELECT 1 FROM finding WHERE llm_rank IS NOT NULL LIMIT 1"
                ).fetchone()
                is None
            ):
                return
            basis = None
        else:
            try:
                record = json.loads(row[0])
                basis = record["basis"] if isinstance(record, dict) else None
            except (TypeError, ValueError, KeyError, RecursionError):
                basis = None
        if isinstance(basis, list):
            current = [
                match_id
                for (match_id,) in db.execute(
                    "SELECT match_id FROM finding ORDER BY rank, match_id LIMIT ?",
                    (len(basis),),
                )
            ]
            if current == basis:
                return
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db, db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("UPDATE finding SET llm_rank = NULL WHERE llm_rank IS NOT NULL")
            db.execute("DELETE FROM meta WHERE key = ?", (META_KEY,))
    except sqlite3.Error as error:
        raise _invalid(path, f"could not clear the model ranking: {error}") from error


def read_candidates(path: Path, top: int) -> list[Candidate]:
    """Return a limited view of the saved ranking, scoring on first use."""
    if type(top) is not int or top < 0:
        raise PatchLensError(
            "The candidate limit must be a nonnegative integer", exit_code=1
        )
    if top == 0:
        return []
    limit = min(top, (1 << 63) - 1)
    with _read_database(path) as db:
        if _has_scores(db, path):
            return _candidate_rows(db, path, limit)
    return triage_session(path, limit=limit)


def read_candidate(path: Path, match_id: int) -> Candidate | None:
    """Return the saved candidate of one function relation, without scoring."""
    if type(match_id) is not int or not 1 <= match_id < 1 << 63:
        raise PatchLensError(
            "A function match ID must be a positive SQLite integer", exit_code=1
        )
    with _read_database(path) as db:
        if not _has_scores(db, path):
            return None
        found = _candidate_rows(db, path, 1, match_id=match_id)
    return found[0] if found else None


def read_saved_candidates(
    path: Path, *, offset: int, limit: int
) -> tuple[bool, int, list[Candidate], dict[int, CandidateDetails]]:
    """Read a page and its display metadata in the same database snapshot."""
    with _read_database(path) as db:
        if not _has_scores(db, path):
            return False, 0, [], {}
        (total,) = db.execute("SELECT count(*) FROM finding").fetchone()
        candidates = _candidate_rows(db, path, limit, offset=offset)
        details = {}
        if candidates:
            placeholders = ",".join("?" for _ in candidates)
            rows = db.execute(
                f"""SELECT fm.id, ds.match_id, ds.blocks_added, ds.blocks_removed,
                           ds.blocks_modified, p.path, n.file_name, o.file_name
                    FROM function_match AS fm
                    LEFT JOIN diff_summary AS ds ON ds.match_id = fm.id
                    LEFT JOIN pair AS p ON p.id = fm.pair_id
                    LEFT JOIN side AS n ON n.pair_id = p.id AND n.side = 'new'
                    LEFT JOIN side AS o ON o.pair_id = p.id AND o.side = 'old'
                    WHERE fm.id IN ({placeholders})""",
                tuple(candidate.match_id for candidate in candidates),
            )
            try:
                for (
                    match_id,
                    summary,
                    added,
                    removed,
                    modified,
                    pair_path,
                    new,
                    old,
                ) in rows:
                    blocks = (
                        CandidateBlocks(
                            _nonnegative(added, "added block count"),
                            _nonnegative(removed, "removed block count"),
                            _nonnegative(modified, "modified block count"),
                        )
                        if summary is not None
                        else None
                    )
                    details[match_id] = CandidateDetails(
                        blocks,
                        _basename(pair_path) or _basename(new) or _basename(old),
                    )
            except ValueError as error:
                raise _invalid(path, str(error)) from error
        return True, total, candidates, details


def _basename(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    # A session can come from another OS. Parse both slash styles without accessing disk.
    name = PureWindowsPath(value).name
    return name if name not in ("", ".", "..") and name.isprintable() else None


def _choose_rules(rules: _Rules) -> tuple[Rule, ...]:
    if rules is None:
        return load_rules()
    if isinstance(rules, (str, Path)):
        path = Path(rules).expanduser()
        return (load_rule(path),) if path.is_file() else load_rules(path)
    try:
        selected = tuple(rules)
    except TypeError as error:
        raise PatchLensError(
            "Expected a local rule path or an iterable of rules", exit_code=1
        ) from error
    if not all(isinstance(rule, Rule) for rule in selected):
        raise PatchLensError(
            "Expected a local rule path or an iterable of rules", exit_code=1
        )
    if len({rule.id for rule in selected}) != len(selected):
        raise PatchLensError("Rule IDs must be unique", exit_code=1)
    return tuple(sorted(selected, key=lambda rule: rule.id))


def _identity(db: sqlite3.Connection, path: Path) -> _Identity:
    row = db.execute("SELECT value FROM meta WHERE key = 'created_at'").fetchone()
    if row is None or not isinstance(row[0], str) or not row[0]:
        raise _invalid(path, "missing session creation timestamp")
    sides = db.execute(
        "SELECT pair_id, side, sha256 FROM side ORDER BY pair_id, side"
    ).fetchall()
    return row[0], sides


def _has_scores(db: sqlite3.Connection, path: Path) -> bool:
    row = db.execute("SELECT value FROM meta WHERE key = ?", (_MARKER,)).fetchone()
    if row is None:
        return False
    if row[0] != _SCORING_VERSION:
        raise _invalid(path, f"unsupported scoring version {row[0]!r}")
    return True


def _nonnegative(value: object, field: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"expected a nonnegative integer for {field}")
    return value


def _finite(value: object, field: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):
        raise ValueError(f"expected a finite number for {field}")
    return float(value)


def _side_stats(side: _Record | None, fid: int | None) -> _EndpointStats:
    if fid is None and side is None:
        return _EndpointStats(0, 0, 0)
    if fid is None or side is None or side["function"]["id"] != fid:
        raise ValueError("function view endpoint does not match its relation")
    function = side["function"]
    return _EndpointStats(
        _nonnegative(function["n_blocks"], "n_blocks"),
        _nonnegative(function["n_insns"], "n_insns"),
        _nonnegative(function["flags"], "function flags"),
    )


def _entry_maps(db: sqlite3.Connection) -> dict[tuple[int, str], dict[str, int]]:
    """Read entry distances, falling back to export distances in older sessions."""
    result = {}
    for pair, side, data in db.execute("SELECT pair_id, side, program_json FROM side"):
        program = json.loads(data)
        if not isinstance(program, dict):
            raise ValueError("invalid program metadata")
        key = next(
            (key for key in ("entry_distances", "export_distances") if key in program),
            None,
        )
        if key is None:
            continue
        distances = program[key]
        if not isinstance(distances, dict):
            raise ValueError(f"invalid {key} metadata")
        result[pair, side] = {
            fid: _nonnegative(distance, "entry distance")
            for fid, distance in distances.items()
        }
    return result


def _file_names(db: sqlite3.Connection) -> dict[int, tuple[str | None, ...]]:
    names: dict[int, tuple[str | None, ...]] = {}
    for pair, pair_path, file_name in db.execute(
        """SELECT p.id, p.path, s.file_name FROM pair AS p
           LEFT JOIN side AS s ON s.pair_id = p.id ORDER BY p.id, s.side"""
    ):
        names[pair] = (*names.get(pair, (_basename(pair_path),)), _basename(file_name))
    return names


def _stored_advisory(db: sqlite3.Connection) -> Advisory | None:
    rows = db.execute(
        "SELECT id, source, title, impact, cwe, component, raw_json FROM advisory"
        " ORDER BY id LIMIT 2"
    ).fetchall()
    if len(rows) != 1:
        return None
    identifier, source, title, impact, cwe, component, raw = rows[0]
    try:
        return Advisory.from_json(json.loads(raw))
    except (PatchLensError, TypeError, ValueError, RecursionError):
        pass
    # Rows written by other tools keep only the columns.
    return Advisory.from_json(
        {
            "schema": "patchlens.advisory/v1",
            "id": identifier,
            "source": source,
            "title": title,
            "impact": impact,
            "cwe": [] if cwe is None else json.loads(cwe),
            "component": component,
        },
        "stored in the session",
    )


def _advisory_record(advisory: Advisory) -> dict[str, object]:
    return {
        "id": advisory.id,
        "source": advisory.source,
        "title": advisory.title,
        "impact": advisory.impact,
        "cwe": list(advisory.cwe),
        "component": advisory.component,
        "raw_json": json.dumps(advisory.to_json(), sort_keys=True, allow_nan=False),
    }


def _score_inputs(
    db: sqlite3.Connection, rules: tuple[Rule, ...], terms: AdvisoryTerms | None
) -> list[_Record]:
    entries = _entry_maps(db)
    files = _file_names(db) if terms is not None else {}
    noise_measured = _has_noise_analysis(db)
    result = []
    rows = db.execute(
        """SELECT fm.id, fm.pair_id, fm.old_fid, fm.new_fid, fm.old_name, fm.new_name,
                  ds.match_id, fv.view_zst
           FROM function_match AS fm
           LEFT JOIN diff_summary AS ds ON ds.match_id = fm.id
           LEFT JOIN function_view AS fv ON fv.match_id = fm.id
           WHERE fm.changed = 1 ORDER BY fm.id"""
    )
    for (
        match_id,
        pair,
        old_fid,
        new_fid,
        old_name,
        new_name,
        summary_id,
        payload,
    ) in rows:
        if summary_id is None:
            raise ValueError(f"missing summary for match {match_id}")
        if payload is None:
            view = None
            # The scorer can approximate size from the legacy block rows.
            old = new = _EndpointStats(0, 0, 0)
        else:
            if not isinstance(payload, bytes):
                raise ValueError(f"invalid function view for match {match_id}")
            view = decode_function_view(payload)
            old = _side_stats(view["old"], old_fid)
            new = _side_stats(view["new"], new_fid)
        side, fid, flags = (
            ("new", new_fid, new.flags)
            if new_fid is not None
            else ("old", old_fid, old.flags)
        )
        distances = entries.get((pair, side))
        distance = (
            (0 if flags & _EXPORT else None)
            if distances is None
            else distances.get(str(fid))
        )
        hits = []
        hit_cwes: list[tuple[str, ...]] = []
        if view is not None:
            for rule in rules:
                when = evaluate(rule, view, noise_sites=noise_measured)
                if when is not None:
                    hit_cwes.append(rule.cwe)
                    hits.append(
                        {
                            "rule_id": when.rule_id,
                            "weight": rule.weight,
                            "strength": when.strength,
                            "cwe": rule.cwe,
                            "evidence": when.evidence,
                        }
                    )
        match = 0.0
        if terms is not None:
            match = combine(
                match_parts(
                    terms,
                    names=(old_name, new_name),
                    hit_cwes=hit_cwes,
                    file_names=files.get(pair, ()),
                )
            )
        result.append(
            {
                "match_id": match_id,
                "old_blocks": old.blocks,
                "new_blocks": new.blocks,
                "old_insns": old.insns,
                "new_insns": new.insns,
                "entry_distance": distance,
                "advisory": match,
                "noise": 0.0
                if view is None or noise_measured
                else _noise_fraction(view),
                "hits": hits,
            }
        )
    return result


def _noise_fraction(view: _Record) -> float:
    """Estimate the fraction of changed instruction sites covered by local noise tags."""
    sides = {name: view[name] for name in ("old", "new") if view[name] is not None}
    tagged = {
        (name, tag["block_id"])
        for name, side in sides.items()
        for tag in side["tags"]
        if tag["tag"] in _NOISE_TAGS and tag["block_id"] is not None
    }
    if not tagged:
        return 0.0
    diff = view["diff"]
    if diff is not None:
        sites = {
            (name, row["block"], row["rva"])
            for edit in diff["insns"]
            for name in sides
            if (row := edit[name]) is not None
        }
    elif len(sides) == 1:
        name, side = next(iter(sides.items()))
        sites = {(name, row["block_id"], row["rva"]) for row in side["instructions"]}
    else:
        # Related functions without an alignment have no localized edit evidence.
        return 0.0
    return (
        sum((name, block) in tagged for name, block, _ in sites) / len(sites)
        if sites
        else 0.0
    )


def _candidate_rows(
    db: sqlite3.Connection,
    path: Path,
    limit: int,
    *,
    offset: int = 0,
    match_id: int | None = None,
) -> list[Candidate]:
    db.row_factory = sqlite3.Row
    rows = db.execute(
        """WITH ranked AS (
               SELECT f.id, f.rank, f.score, f.match_id, f.breakdown, f.cwe, f.llm_rank,
                      fm.old_name, fm.old_rva, fm.new_name, fm.new_rva, ds.noise_ratio,
                      p.path AS pair_path
               FROM finding AS f JOIN function_match AS fm ON fm.id = f.match_id
               LEFT JOIN diff_summary AS ds ON ds.match_id = fm.id
               LEFT JOIN pair AS p ON p.id = fm.pair_id
               WHERE :match_id IS NULL OR f.match_id = :match_id
               ORDER BY f.rank, f.match_id LIMIT :limit OFFSET :offset
           )
           SELECT ranked.*, rh.rule_id, rh.strength, rh.evidence
           FROM ranked LEFT JOIN rule_hit AS rh ON rh.finding_id = ranked.id
           ORDER BY ranked.rank, ranked.match_id, rh.rule_id""",
        {"match_id": match_id, "limit": limit, "offset": offset},
    )
    candidates = []
    try:
        noise_measured = _has_noise_analysis(db)
        for _, group in groupby(rows, key=lambda row: row["id"]):
            first = next(group)
            hits = tuple(
                _rule_hit(row)
                for row in chain((first,), group)
                if row["rule_id"] is not None
            )
            breakdown = json.loads(first["breakdown"])
            if not isinstance(breakdown, dict) or breakdown.keys() != set(_SCORE_TERMS):
                raise ValueError("invalid score breakdown")
            cwe = [] if first["cwe"] is None else json.loads(first["cwe"])
            if not isinstance(cwe, list) or not all(
                isinstance(item, str) for item in cwe
            ):
                raise ValueError("invalid finding CWE list")
            noise_ratio = None
            if noise_measured and first["noise_ratio"] is not None:
                noise_ratio = _finite(first["noise_ratio"], "noise ratio")
                if not 0 <= noise_ratio <= 1:
                    raise ValueError("noise ratio must be between zero and one")
            file = first["pair_path"]
            if file is not None and not isinstance(file, str):
                raise ValueError("invalid file pair path")
            llm_rank = first["llm_rank"]
            if llm_rank is not None and (type(llm_rank) is not int or llm_rank < 1):
                raise ValueError("invalid model rank")
            candidates.append(
                Candidate(
                    rank=first["rank"],
                    score=_finite(first["score"], "score"),
                    match_id=first["match_id"],
                    old=CandidateEndpoint(first["old_name"], first["old_rva"]),
                    new=CandidateEndpoint(first["new_name"], first["new_rva"]),
                    rules=hits,
                    cwe=tuple(sorted(set(cwe))),
                    breakdown={
                        term: _finite(breakdown[term], term) for term in _SCORE_TERMS
                    },
                    noise_ratio=noise_ratio,
                    file=file,
                    llm_rank=llm_rank,
                )
            )
    except (TypeError, ValueError, OverflowError, RecursionError) as error:
        raise _invalid(path, f"invalid stored ranking: {error}") from error
    return candidates


def _rule_hit(row: sqlite3.Row) -> RuleHit:
    evidence = json.loads(row["evidence"])
    if not isinstance(evidence, list) or not all(
        isinstance(item, dict) for item in evidence
    ):
        raise ValueError("invalid stored rule evidence")
    return RuleHit(
        row["rule_id"], _finite(row["strength"], "rule strength"), tuple(evidence)
    )
