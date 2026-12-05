"""Compare two directory trees and write every changed binary pair to one session."""

import filecmp
import json
import os
import sqlite3
import stat
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from patchlens import _core
from patchlens.api import (
    _analyze,
    _compare,
    _executable,
    _Input,
    _path,
    _projects,
    _snapshot_directory,
    core_config,
)
from patchlens.config import ConfigError, Settings, resolve_settings
from patchlens.errors import PatchLensError
from patchlens.session import Session, open_session
from patchlens.session._pseudocode_projects import PROJECTS_KEY

Status = Literal["changed", "same", "added", "removed"]
MAX_DEFAULT_JOBS = 4
# Windows marks symbolic links and junctions as name-surrogate reparse points.
_NAME_SURROGATE = 0x20000000
# Tables whose rows are copied from each pair's session, with pair_id and
# match_id moved past the rows already written.
_COPIED = (
    "side",
    "function_match",
    "block_match",
    "edge_change",
    "insn_edit",
    "ast_edit",
    "diff_summary",
    "function_view",
)
# A comparison writes no rows to these tables; triage and review fill them later.
_UNUSED = ("advisory", "finding", "rule_hit", "hypothesis", "annotation")
_META = frozenset(
    {
        "schema_version",
        "patchlens_version",
        "matcher_version",
        "created_at",
        "config_json",
        "noise_version",
        "noise_summary",
        PROJECTS_KEY,
    }
)


@dataclass(frozen=True, slots=True)
class TreeFile:
    """One relative path found in either directory and its row in the session."""

    pair_id: int
    path: str
    status: Status
    compared: bool


@dataclass(frozen=True, slots=True)
class TreeResult:
    session: Session
    files: tuple[TreeFile, ...]
    ignored: int

    def summary(self) -> dict[str, int]:
        """Count files by status, compared pairs and ignored directory entries."""
        counts = dict.fromkeys(("changed", "same", "added", "removed"), 0)
        for item in self.files:
            counts[item.status] += 1
        return {
            **counts,
            "compared": sum(item.compared for item in self.files),
            "ignored": self.ignored,
        }


@dataclass(frozen=True, slots=True)
class _Pair:
    file: TreeFile
    old: Path
    new: Path


def default_jobs() -> int:
    return max(1, min(MAX_DEFAULT_JOBS, os.cpu_count() or 1))


def diff_tree(
    old: str | Path,
    new: str | Path,
    *,
    out: str | Path,
    backend: str | None = None,
    symbols: str | Path | None = None,
    config: str | Path | Mapping[str, object] | None = None,
    jobs: int | None = None,
) -> Session:
    """Compare two directory trees and return the session that holds every pair."""
    try:
        settings = resolve_settings(config=config, backend=backend, symbols=symbols)
    except ConfigError as error:
        raise PatchLensError(str(error), exit_code=1) from error
    return diff_tree_files(old, new, settings, out=out, jobs=jobs).session


def diff_tree_files(
    old: str | Path,
    new: str | Path,
    settings: Settings,
    *,
    out: str | Path,
    jobs: int | None = None,
    progress: Callable[[TreeFile], None] | None = None,
) -> TreeResult:
    """Pair files by relative path and compare each changed ELF or PE pair.

    Unchanged files are not analyzed. Every file found in either directory gets
    a pair row with its relative path and status; compared pairs also get their
    sides and function relations. `progress` is called after each comparison.
    """
    workers = default_jobs() if jobs is None else jobs
    if type(workers) is not int or workers < 1:
        raise PatchLensError("The number of jobs must be at least 1", exit_code=1)
    roots = (_directory(old), _directory(new))
    try:
        output = _path(out).resolve()
        config_json = json.dumps(
            core_config(settings.core), sort_keys=True, allow_nan=False
        )
    except (ValueError, TypeError, OSError, RuntimeError) as error:
        if isinstance(error, PatchLensError):
            raise
        raise PatchLensError(
            f"Invalid session options: {error}", exit_code=1
        ) from error
    if any(output.is_relative_to(root) for root in roots):
        raise PatchLensError("Write the session outside both directories", exit_code=1)
    if output.is_dir():
        raise PatchLensError(f"{output} is a directory", exit_code=1)

    (old_files, old_ignored), (new_files, new_ignored) = map(_scan, roots)
    files, pairs = _classify(old_files, new_files)
    with TemporaryDirectory(dir=_parent(output), prefix=".patchlens-tree-") as work:
        scratch = Path(work)
        parts = _compare_pairs(pairs, settings, config_json, scratch, workers, progress)
        _write_session(output, scratch / "session.pldb", files, parts, config_json)
    session = open_session(
        output, cache_dir=settings.cache_dir, install_dir=settings.ghidra_install_dir
    )
    return TreeResult(session, files, old_ignored + new_ignored)


def _directory(value: str | Path) -> Path:
    path = _path(value)
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise PatchLensError(
            f"Cannot read directory {path}: {error}", exit_code=2
        ) from error
    if not resolved.is_dir():
        raise PatchLensError(f"{path} is not a directory", exit_code=2)
    return resolved


def _parent(output: Path) -> Path:
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise PatchLensError(
            f"Cannot create {output.parent}: {error}", exit_code=10
        ) from error
    return output.parent


def _scan(root: Path) -> tuple[dict[str, Path], int]:
    """List regular files by relative POSIX path without following links."""
    files: dict[str, Path] = {}
    ignored = 0
    pending = [(root, "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except OSError as error:
            raise PatchLensError(
                f"Cannot read directory {directory}: {error}", exit_code=2
            ) from error
        for entry in entries:
            relative = prefix + entry.name
            try:
                # SQLite and JSON text must be valid UTF-8.
                relative.encode("utf-8")
                status = entry.stat(follow_symlinks=False)
            except (UnicodeError, OSError):
                ignored += 1
                continue
            if getattr(status, "st_reparse_tag", 0) & _NAME_SURROGATE:
                ignored += 1
            elif stat.S_ISDIR(status.st_mode):
                pending.append((Path(entry.path), relative + "/"))
            elif stat.S_ISREG(status.st_mode):
                files[relative] = Path(entry.path)
            else:
                ignored += 1
    return files, ignored


def _classify(
    old: dict[str, Path], new: dict[str, Path]
) -> tuple[tuple[TreeFile, ...], list[_Pair]]:
    files = []
    pairs = []
    for pair_id, path in enumerate(sorted(old.keys() | new.keys()), 1):
        before, after = old.get(path), new.get(path)
        status: Status
        if before is None:
            status = "added"
        elif after is None:
            status = "removed"
        else:
            status = "same" if _same(before, after) else "changed"
        compared = (
            status == "changed"
            and before is not None
            and after is not None
            and _is_binary(before)
            and _is_binary(after)
        )
        item = TreeFile(pair_id, path, status, compared)
        files.append(item)
        if compared and before is not None and after is not None:
            pairs.append(_Pair(item, before, after))
    return tuple(files), pairs


def _same(old: Path, new: Path) -> bool:
    try:
        return filecmp.cmp(old, new, shallow=False)
    except OSError as error:
        raise PatchLensError(
            f"Cannot compare {old} and {new}: {error}", exit_code=2
        ) from error


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as source:
            return _executable(source)
    except OSError as error:
        raise PatchLensError(f"Cannot read {path}: {error}", exit_code=2) from error


def _compare_pairs(
    pairs: Sequence[_Pair],
    settings: Settings,
    config_json: str,
    scratch: Path,
    jobs: int,
    progress: Callable[[TreeFile], None] | None,
) -> list[tuple[int, Path]]:
    """Compare pairs in parallel and return each pair's session by pair ID."""
    if not pairs:
        return []

    def compare(pair: _Pair) -> Path:
        output = scratch / f"pair-{pair.file.pair_id}.pldb"
        try:
            _compare_pair(pair, settings, config_json, output)
        except PatchLensError as error:
            raise PatchLensError(
                f"{pair.file.path}: {error}", exit_code=error.exit_code
            ) from error
        return output

    pool = ThreadPoolExecutor(
        max_workers=min(jobs, len(pairs)), thread_name_prefix="patchlens-tree"
    )
    futures: dict[Future[Path], _Pair] = {}
    try:
        futures = {pool.submit(compare, pair): pair for pair in pairs}
        for future in as_completed(futures):
            if future.exception() is not None:
                break
            if progress is not None:
                progress(futures[future].file)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    # Report the failure of the first path, whatever order the threads ended in.
    for future in futures:
        if not future.cancelled() and (error := future.exception()) is not None:
            raise error
    return [(pair.file.pair_id, future.result()) for future, pair in futures.items()]


def _compare_pair(
    pair: _Pair, settings: Settings, config_json: str, output: Path
) -> None:
    sides = (
        _Input(pair.old.resolve(strict=True), is_plx=False),
        _Input(pair.new.resolve(strict=True), is_plx=False),
    )
    with ExitStack() as stack:
        # Pin both analyses so that a concurrent cache refresh cannot change them.
        directory = _snapshot_directory(settings.cache_dir, stack)
        old_plx = _analyze(sides[0], settings, snapshot=directory / "old.plx")
        new_plx = _analyze(sides[1], settings, snapshot=directory / "new.plx")
        projects = _projects(
            settings, (("old", sides[0], old_plx), ("new", sides[1], new_plx))
        )
        _compare(old_plx, new_plx, output, config_json, projects)


def _write_session(
    output: Path,
    staged: Path,
    files: Sequence[TreeFile],
    parts: Sequence[tuple[int, Path]],
    config_json: str,
) -> None:
    try:
        with closing(sqlite3.connect(staged.as_uri(), uri=True)) as db:
            db.isolation_level = None
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            db.executescript(_core._PLDB_V1_SQL)
            _check_tables(db)
            db.execute("BEGIN")
            db.executemany(
                "INSERT INTO pair (id, path, status) VALUES (?, ?, ?)",
                ((item.pair_id, item.path, item.status) for item in files),
            )
            db.execute("COMMIT")
            meta = _Meta(config_json)
            offset = 0
            for pair_id, part in parts:
                offset = _append(db, part, pair_id, offset, meta)
            db.execute("BEGIN")
            (created_at,) = db.execute(
                "SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"
            ).fetchone()
            db.executemany(
                "INSERT INTO meta (key, value) VALUES (?, ?)",
                sorted(meta.rows(created_at).items()),
            )
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise RuntimeError("The merged session fails its foreign key check")
            db.execute("COMMIT")
        os.replace(staged, output)
    except (OSError, sqlite3.Error) as error:
        raise PatchLensError(
            f"Could not write session {output}: {error}", exit_code=10
        ) from error


def _check_tables(db: sqlite3.Connection) -> None:
    tables = {
        name
        for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
    }
    expected = {"meta", "pair", *_COPIED, *_UNUSED}
    if tables != expected:
        raise RuntimeError(
            "The directory comparison does not know how to combine tables "
            + ", ".join(sorted(tables ^ expected))
        )


class _Meta:
    """Combine the metadata that each pair's session records."""

    def __init__(self, config_json: str) -> None:
        version = _core.version()
        self.shared = {
            "schema_version": "1",
            "patchlens_version": version,
            "matcher_version": version,
            "config_json": config_json,
            "noise_version": "1",
        }
        self.first = True
        self.covered = 0
        self.total = 0
        self.tags: set[str] = set()
        self.projects: dict[str, object] = {}

    def add(self, pair_id: int, rows: dict[str, str]) -> None:
        if not rows.keys() <= _META or not _META - {PROJECTS_KEY} <= rows.keys():
            raise RuntimeError(
                f"Unexpected metadata keys in a pair session: {sorted(rows)}"
            )
        shared = {key: rows[key] for key in self.shared}
        if self.first:
            self.shared, self.first = shared, False
        elif shared != self.shared:
            raise RuntimeError("Pair sessions disagree on their shared metadata")
        noise = json.loads(rows["noise_summary"])
        self.covered += noise["covered"]
        self.total += noise["total"]
        self.tags.update(noise.get("tags", ()))
        if PROJECTS_KEY in rows:
            self.projects[str(pair_id)] = json.loads(rows[PROJECTS_KEY])["1"]

    def rows(self, created_at: str) -> dict[str, str]:
        noise = {
            "covered": self.covered,
            "total": self.total,
            "tags": sorted(self.tags),
        }
        rows = {
            **self.shared,
            "created_at": created_at,
            "noise_summary": json.dumps(noise, separators=(",", ":")),
        }
        if self.projects:
            rows[PROJECTS_KEY] = json.dumps(self.projects, sort_keys=True)
        return rows


def _append(
    db: sqlite3.Connection, part: Path, pair_id: int, offset: int, meta: _Meta
) -> int:
    """Copy one pair's session into the tree session and return the next offset."""
    db.execute("ATTACH DATABASE ? AS part", (f"{part.as_uri()}?mode=ro",))
    try:
        db.execute("BEGIN")
        if db.execute("SELECT id FROM part.pair").fetchall() != [(1,)]:
            raise RuntimeError(f"{part.name} must hold exactly one file pair")
        for table in _UNUSED:
            if db.execute(f"SELECT 1 FROM part.{table} LIMIT 1").fetchone():
                raise RuntimeError(f"{part.name} has unexpected {table} rows")
        meta.add(pair_id, dict(db.execute("SELECT key, value FROM part.meta")))
        (last,) = db.execute(
            "SELECT coalesce(max(id), 0) FROM part.function_match"
        ).fetchone()
        if type(last) is not int:
            raise RuntimeError(f"{part.name} has an invalid function relation ID")
        for table in _COPIED:
            columns = [
                name
                for (name,) in db.execute(
                    "SELECT name FROM pragma_table_info(?) ORDER BY cid", (table,)
                )
            ]
            values = [
                f"{name} + :pairs"
                if name == "pair_id"
                else f"{name} + :matches"
                if name == "match_id" or (table == "function_match" and name == "id")
                else name
                for name in columns
            ]
            db.execute(
                f"INSERT INTO main.{table} ({', '.join(columns)}) "
                f"SELECT {', '.join(values)} FROM part.{table}",
                {"pairs": pair_id - 1, "matches": offset},
            )
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.execute("DETACH DATABASE part")
    return offset + last
