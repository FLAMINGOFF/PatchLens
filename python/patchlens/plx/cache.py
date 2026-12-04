"""Content-addressed caching for structural PLX exports."""

import hashlib
import json
import os
import shutil
import sqlite3
from collections.abc import Callable, Mapping
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.backends.base import (
    DEFAULT_ANALYSIS_TIMEOUT_S,
    Backend,
    BackendError,
    SymbolConfig,
)


def file_sha256(path: Path) -> str:
    """Read a file in chunks and return its lowercase SHA-256 digest."""
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def cache_metadata(
    binary: Path,
    digest: str,
    backend: Backend,
    symbols: SymbolConfig,
    analysis_options: Mapping[str, object] | None,
) -> str:
    """Describe the inputs that determine a structural export."""
    pdb = symbols.local_pdb(binary)
    dwarf = symbols.local_dwarf(binary)
    directory = symbols.directory if symbols.enabled else None
    return (
        json.dumps(
            {
                "analysis_options": dict(analysis_options or {}),
                "backend": backend.name,
                "backend_version": backend.version(),
                "binary_sha256": digest,
                "symbols": {
                    "directory": str(directory.resolve())
                    if directory is not None
                    else None,
                    "enabled": symbols.enabled,
                    "pdb_sha256": file_sha256(pdb) if pdb is not None else None,
                    "dwarf_sha256": file_sha256(dwarf.path)
                    if dwarf is not None
                    else None,
                    "dwarf_lookup_path": dwarf.lookup_path.as_posix()
                    if dwarf is not None
                    else None,
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


def _matches(plx: Path, sidecar: Path, metadata: str) -> bool:
    try:
        return plx.is_file() and sidecar.read_text(encoding="utf-8") == metadata
    except (FileNotFoundError, UnicodeDecodeError):
        return False


def snapshot_plx(source: Path, destination: Path) -> Path:
    """Keep the current PLX at a fresh path while its source may be replaced."""
    try:
        os.link(source, destination)
    except FileExistsError:
        raise
    except OSError:
        with source.open("rb") as data:
            snapshot = destination.open("xb")
            try:
                with snapshot:
                    shutil.copyfileobj(data, snapshot)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise
    return destination


def export_cached(
    binary: Path,
    cache_dir: Path,
    backend: Backend,
    *,
    symbols: SymbolConfig = SymbolConfig(),
    analysis_options: Mapping[str, object] | None = None,
    timeout_s: int = DEFAULT_ANALYSIS_TIMEOUT_S,
    snapshot: Path | None = None,
    _exporter: Callable[[Path, Path], None] | None = None,
) -> Path:
    """Return the cached PLX or pin it at a fresh snapshot path under the lock."""
    if timeout_s <= 0:
        raise ValueError("Analysis timeout must be positive")
    binary = binary.resolve(strict=True)
    digest = file_sha256(binary)
    directory = cache_dir.resolve() / "plx" / digest[:2]
    directory.mkdir(parents=True, exist_ok=True)
    plx = directory / f"{digest}.plx"
    sidecar = plx.with_suffix(".json")

    # An SQLite reserved lock synchronizes processes on all supported platforms.
    with closing(sqlite3.connect(plx.with_suffix(".lock"), timeout=timeout_s)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        metadata = cache_metadata(binary, digest, backend, symbols, analysis_options)
        if not _matches(plx, sidecar, metadata):
            with TemporaryDirectory(
                dir=directory, prefix=".patchlens-export-"
            ) as scratch:
                staged = Path(scratch) / plx.name
                if _exporter is None:
                    backend.export(binary, staged, symbols=symbols, timeout_s=timeout_s)
                else:
                    _exporter(binary, staged)
                if not staged.is_file():
                    raise BackendError("Backend did not produce a PLX file")
                if (
                    file_sha256(binary) != digest
                    or cache_metadata(
                        binary, digest, backend, symbols, analysis_options
                    )
                    != metadata
                ):
                    raise BackendError("Analysis inputs changed during export")
                staged_sidecar = staged.with_suffix(".json")
                staged_sidecar.write_text(metadata, encoding="utf-8", newline="\n")

                # A failed publication must leave a miss rather than stale metadata.
                sidecar.unlink(missing_ok=True)
                staged.replace(plx)
                staged_sidecar.replace(sidecar)

        return plx if snapshot is None else snapshot_plx(plx, snapshot)
