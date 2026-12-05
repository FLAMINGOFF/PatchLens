"""High-level analysis and comparison of local artifacts."""

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, Protocol

from patchlens import _core
from patchlens.backends.base import SymbolConfig
from patchlens.backends.binexport import BinExportBackend
from patchlens.backends.binexport.backend import is_binexport
from patchlens.backends.binja import BinjaBackend
from patchlens.backends.ghidra import GhidraBackend
from patchlens.backends.ida import IdaBackend
from patchlens.config import ConfigError, Settings, resolve_settings
from patchlens.errors import PatchLensError
from patchlens.plx.cache import file_sha256, snapshot_plx
from patchlens.session import Session, open_session
from patchlens.session._pseudocode_projects import (
    PROJECTS_KEY,
    ProjectReference,
    capture_project,
)
from patchlens.weights import load_weights

_SQLITE_HEADER = b"SQLite format 3\0"


class _CachedBackend(Protocol):
    def export_cached(
        self,
        binary: Path,
        *,
        symbols: SymbolConfig,
        timeout_s: int,
        snapshot: Path | None = None,
    ) -> Path: ...


@dataclass(frozen=True)
class _Input:
    path: Path
    is_plx: bool
    is_binexport: bool = False


def _backend(settings: Settings, backend: str | None = None) -> _CachedBackend:
    name = settings.backend if backend is None else backend
    if name == "binexport":
        return BinExportBackend(settings.cache_dir)
    if name == "ida":
        return IdaBackend(settings.cache_dir)
    if name == "binja":
        return BinjaBackend(settings.cache_dir)
    if name != "ghidra":
        raise PatchLensError(f"Unsupported analysis backend: {name}", exit_code=1)
    return GhidraBackend(settings.cache_dir, install_dir=settings.ghidra_install_dir)


def _path(value: str | Path) -> Path:
    try:
        if "\0" in os.fspath(value):
            raise ValueError("file path contains a null byte")
        return Path(value).expanduser()
    except (TypeError, ValueError, RuntimeError) as error:
        raise PatchLensError(
            f"Invalid file path {value!r}: {error}", exit_code=1
        ) from error


def _identify(value: str | Path) -> _Input:
    path = _path(value)
    try:
        path = path.resolve(strict=True)
        if not path.is_file():
            raise PatchLensError(f"Input is not a regular file: {path}", exit_code=2)
        with path.open("rb") as source:
            if _executable(source):
                return _Input(path, is_plx=False)
            source.seek(0)
            header = source.read(64)
    except (OSError, RuntimeError) as error:
        if isinstance(error, PatchLensError):
            raise
        raise PatchLensError(
            f"Cannot read input {path}: {error}", exit_code=2
        ) from error
    is_sqlite = header.startswith(_SQLITE_HEADER)
    if is_binexport(path) and not is_sqlite:
        return _Input(path, is_plx=False, is_binexport=True)
    if path.suffix.lower() == ".plx":
        if is_sqlite:
            return _Input(path, is_plx=True)
        raise PatchLensError(
            f"Invalid PLX {path}: expected a SQLite database", exit_code=5
        )
    if is_sqlite and _has_plx_tables(path):
        return _Input(path, is_plx=True)
    raise PatchLensError(f"Unsupported input format: {path}", exit_code=2)


def _executable(source: BinaryIO) -> bool:
    """Return whether a stream starts with an ELF or PE header."""
    header = source.read(64)
    if header.startswith(b"\x7fELF"):
        return True
    if header.startswith(b"MZ") and len(header) == 64:
        offset = int.from_bytes(header[60:64], "little")
        if offset >= 64:
            source.seek(offset)
            return source.read(4) == b"PE\0\0"
    return False


def _has_plx_tables(path: Path) -> bool:
    # Allow PLX files with arbitrary names while distinguishing other SQLite databases.
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as database:
            database.execute("PRAGMA trusted_schema = OFF")
            return (
                database.execute(
                    "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'program'"
                ).fetchone()
                is not None
            )
    except sqlite3.Error:
        return False


def _validate_plx(path: Path, *, exported: bool) -> None:
    try:
        issues = _core.validate_plx(str(path))
    except ValueError as error:
        raise PatchLensError(
            f"{path}: {error}", exit_code=5 if exported else 2
        ) from error
    except OSError as error:
        if not path.is_file():
            code = 3 if exported else 2
        else:
            code = 5
        raise PatchLensError(
            f"Cannot read PLX {path}: {error}", exit_code=code
        ) from error
    if issues:
        raise PatchLensError(f"Invalid PLX {path}: {issues[0]}", exit_code=5)


def _analyze(
    source: _Input,
    settings: Settings,
    backend: str | None = None,
    *,
    snapshot: Path | None = None,
) -> Path:
    if source.is_plx:
        _validate_plx(source.path, exported=False)
        return source.path
    # A BinExport file already holds the disassembly, whatever backend is set.
    exporter = (
        BinExportBackend(settings.cache_dir)
        if source.is_binexport
        else _backend(settings, backend)
    )
    try:
        output = exporter.export_cached(
            source.path,
            symbols=_symbol_config(settings),
            timeout_s=settings.analysis_timeout_s,
            snapshot=snapshot,
        )
    except (OSError, sqlite3.Error) as error:
        raise PatchLensError(
            f"Cannot cache analysis for {source.path}: {error}", exit_code=10
        ) from error
    _validate_plx(output, exported=True)
    return output


def _symbol_config(settings: Settings) -> SymbolConfig:
    if settings.symbols == "auto":
        return SymbolConfig()
    if settings.symbols == "none":
        return SymbolConfig(enabled=False)
    return SymbolConfig(directory=Path(settings.symbols))


def analyze_file(
    binary: str | Path, settings: Settings, *, backend: str | None = None
) -> Path:
    """Produce or reuse a PLX for a local binary, or validate an existing PLX."""
    return _analyze(_identify(binary), settings, backend)


def _uses_cache_entry(source: _Input, plx: Path, cache_dir: Path) -> bool:
    if source.is_plx:
        return False
    cache_root = cache_dir.resolve() / "plx"
    if plx.parent.parent != cache_root or plx.suffix.lower() != ".plx":
        return False
    try:
        digest = file_sha256(source.path)
    except OSError as error:
        raise PatchLensError(
            f"Cannot read input {source.path}: {error}", exit_code=2
        ) from error
    return plx == cache_root / digest[:2] / f"{digest}.plx"


def _snapshot_directory(cache_dir: Path, stack: ExitStack) -> Path:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        directory = stack.enter_context(
            TemporaryDirectory(dir=cache_dir, prefix=".patchlens-diff-")
        )
    except OSError as error:
        raise PatchLensError(
            f"Cannot stage analysis snapshots: {error}", exit_code=10
        ) from error
    return Path(directory)


def _pin_explicit_plx(plx: Path, destination: Path) -> Path:
    _validate_plx(plx, exported=False)
    try:
        return snapshot_plx(plx, destination)
    except OSError as error:
        raise PatchLensError(
            f"Cannot preserve PLX input {plx}: {error}", exit_code=10
        ) from error


def _session_path(old: Path, new: Path, settings: Settings, config_json: str) -> Path:
    key = json.dumps([_core.version(), file_sha256(old), file_sha256(new), config_json])
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return settings.cache_dir / "sessions" / f"{digest}.pldb"


def _compare(
    old: Path,
    new: Path,
    output: Path,
    config_json: str,
    projects: dict[str, ProjectReference],
) -> dict[str, object]:
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        if not projects:
            return _core.match_and_diff(str(old), str(new), str(output), config_json)
        with TemporaryDirectory(
            dir=output.parent, prefix=".patchlens-session-"
        ) as scratch:
            staged = Path(scratch) / "session.pldb"
            stats = _core.match_and_diff(str(old), str(new), str(staged), config_json)
            with closing(sqlite3.connect(staged)) as db, db:
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    (PROJECTS_KEY, json.dumps({"1": projects}, sort_keys=True)),
                )
            staged.replace(output)
            return stats
    except ValueError as error:
        detail = str(error)
        if detail.startswith("unsupported PLX schema version"):
            code = 2
        elif detail.startswith(("Invalid old PLX:", "Invalid new PLX:")):
            code = 5
        else:
            code = 1
        raise PatchLensError(detail, exit_code=code) from error
    except (OSError, RuntimeError, sqlite3.Error) as error:
        raise PatchLensError(
            f"Could not write session {output}: {error}", exit_code=10
        ) from error


def _projects(
    settings: Settings, sides: Iterable[tuple[str, _Input, Path]]
) -> dict[str, ProjectReference]:
    """Remember the saved analysis project of each side, when there is one."""
    projects: dict[str, ProjectReference] = {}
    for side, source, plx in sides:
        try:
            reference = capture_project(
                None if source.is_plx or source.is_binexport else source.path,
                plx,
                cache_dir=settings.cache_dir,
                install_dir=settings.ghidra_install_dir,
                symbols=_symbol_config(settings),
            )
        except sqlite3.Error as error:
            raise PatchLensError(
                f"Cannot read analysis project metadata for {plx}: {error}",
                exit_code=5,
            ) from error
        if reference is not None:
            projects[side] = reference
    return projects


def core_config(core: Mapping[str, object]) -> dict[str, object]:
    """Add the shipped confidence weights under any configured ones."""
    matcher = core.get("matcher", {})
    if not isinstance(matcher, Mapping):
        return dict(core)
    configured = matcher.get("confidence", {})
    if not isinstance(configured, Mapping):
        return dict(core)
    confidence = {**load_weights().confidence, **configured}
    return {**core, "matcher": {**matcher, "confidence": confidence}}


def _can_export_in_parallel(
    previous: _Input, current: _Input, settings: Settings
) -> bool:
    if previous == current or previous.is_plx or current.is_plx:
        return False
    # The licensed backends may only have one local seat available.
    if settings.backend not in {"ghidra", "binexport"} and not (
        previous.is_binexport and current.is_binexport
    ):
        return False
    try:
        with previous.path.open("rb") as old, current.path.open("rb") as new:
            if os.fstat(old.fileno()).st_size != os.fstat(new.fileno()).st_size:
                return True
            # Identical binaries share a cache slot even when their local symbols
            # differ. Keep their old-then-new cache publication order.
            while chunk := old.read(64 * 1024):
                if chunk != new.read(len(chunk)):
                    return True
            return bool(new.read(1))
    except OSError:
        # Let ordinary analysis report input errors in side order.
        return False


def _diff_analyses(
    previous: _Input,
    current: _Input,
    settings: Settings,
    old_snapshot: Path | None,
    new_snapshot: Path | None,
) -> tuple[Path, Path]:
    if _can_export_in_parallel(previous, current, settings):
        with ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="patchlens-export"
        ) as pool:
            old = pool.submit(_analyze, previous, settings, snapshot=old_snapshot)
            new = pool.submit(_analyze, current, settings, snapshot=new_snapshot)
            # Read results in side order. The executor joins both workers before
            # the caller can clean up their snapshots, even if one fails.
            return old.result(), new.result()

    pinned_new = None
    if (
        new_snapshot is not None
        and current.is_plx
        and _uses_cache_entry(previous, current.path, settings.cache_dir)
    ):
        pinned_new = _pin_explicit_plx(current.path, new_snapshot)
    if (
        old_snapshot is not None
        and previous.is_plx
        and _uses_cache_entry(current, previous.path, settings.cache_dir)
    ):
        old_plx = _pin_explicit_plx(previous.path, old_snapshot)
    else:
        old_plx = _analyze(previous, settings, snapshot=old_snapshot)
    if previous == current:
        return old_plx, old_plx
    if pinned_new is not None:
        return old_plx, pinned_new
    return old_plx, _analyze(current, settings, snapshot=new_snapshot)


def diff_files(
    old: str | Path,
    new: str | Path,
    settings: Settings,
    *,
    out: str | Path | None = None,
) -> tuple[Session, dict[str, object]]:
    """Analyze two local inputs, write a session, and return it with native timings."""
    previous, current = _identify(old), _identify(new)
    try:
        config_json = json.dumps(
            core_config(settings.core), sort_keys=True, allow_nan=False
        )
        output = _path(out).resolve() if out is not None else None
    except (ValueError, TypeError, OSError, RuntimeError) as error:
        if isinstance(error, PatchLensError):
            raise
        raise PatchLensError(
            f"Invalid session options: {error}", exit_code=1
        ) from error
    if output is not None and (
        output in (previous.path, current.path)
        or any(
            _uses_cache_entry(item, output, settings.cache_dir)
            for item in (previous, current)
        )
    ):
        raise PatchLensError(
            "The session destination must differ from both inputs and cached analyses",
            exit_code=1,
        )

    with ExitStack() as stack:
        old_snapshot, new_snapshot = None, None
        if not (previous.is_plx and current.is_plx):
            directory = _snapshot_directory(settings.cache_dir, stack)
            old_snapshot, new_snapshot = directory / "old.plx", directory / "new.plx"
        old_plx, new_plx = _diff_analyses(
            previous, current, settings, old_snapshot, new_snapshot
        )
        if output is None:
            try:
                output = _session_path(old_plx, new_plx, settings, config_json)
            except OSError as error:
                raise PatchLensError(
                    f"Cannot read PLX input: {error}", exit_code=2
                ) from error
        projects = _projects(
            settings, (("old", previous, old_plx), ("new", current, new_plx))
        )
        stats = _compare(old_plx, new_plx, output, config_json, projects)
    try:
        session = open_session(
            output,
            cache_dir=settings.cache_dir,
            install_dir=settings.ghidra_install_dir,
        )
    except PatchLensError as error:
        if error.exit_code != 2:
            raise
        code = 5 if output.is_file() else 10
        raise PatchLensError(str(error), exit_code=code) from error
    return session, stats


def diff(
    old: str | Path,
    new: str | Path,
    *,
    backend: str | None = None,
    symbols: str | Path | None = None,
    out: str | Path | None = None,
    config: str | Path | Mapping[str, object] | None = None,
) -> Session:
    """Compare local binaries or PLX exports and return the written session."""
    try:
        settings = resolve_settings(config=config, backend=backend, symbols=symbols)
    except ConfigError as error:
        raise PatchLensError(str(error), exit_code=1) from error
    session, _ = diff_files(old, new, settings, out=out)
    return session
