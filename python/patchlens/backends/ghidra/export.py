"""Export the structural analysis of a local binary in an isolated worker."""

import argparse
import hashlib
import json
import shutil
import sqlite3
import sys
import tomllib
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Any

from patchlens import _core
from patchlens.backends.base import DwarfFile, SymbolConfig
from patchlens.backends.ghidra._launcher import start_headless
from patchlens.backends.ghidra._structure import Structure
from patchlens.backends.ghidra.backend import (
    ANALYSIS_OPTIONS_PATH,
    STRUCTURAL_EXPORT_REVISION,
)
from patchlens.plx import create_plx
from patchlens.plx.cache import file_sha256
from patchlens.plx.tagger import tag_plx

_PROGRAM_PATH = "/program"
_SETTINGS_PROPERTY = "PatchLens Analysis Options"
_DWARF_LOCK = Lock()


class PlxValidationError(RuntimeError):
    """The staged export did not pass native PLX validation."""


@contextmanager
def _dwarf_lookup(dwarf: DwarfFile | None) -> Iterator[None]:
    """Limit Ghidra external debug lookup to a single selected local file."""
    from ghidra.app.util.bin.format.dwarf.external import (  # type: ignore[import-not-found]
        BuildIdDebugFileProvider,
        LocalDirDebugInfoDProvider,
        LocalDirDebugLinkProvider,
    )
    from java.io import File  # type: ignore[import-not-found]
    from java.lang import System  # type: ignore[import-not-found]

    with TemporaryDirectory(prefix="patchlens-dwarf-") as directory:
        root = Path(directory)
        if ";" in str(root):
            raise ValueError(
                "Ghidra external debug search paths cannot contain semicolons"
            )
        if dwarf is not None:
            staged = root / dwarf.lookup_path
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dwarf.path, staged)

        storage = LocalDirDebugInfoDProvider(File(str(root)))
        if dwarf is not None and dwarf.kind == "build-id":
            provider = BuildIdDebugFileProvider(File(str(root / ".build-id")))
        else:
            provider = LocalDirDebugLinkProvider(File(str(root)))
        settings = {
            "ExternalDebugFiles.storage": storage.getName(),
            "ExternalDebugFiles.providers": provider.getName(),
        }
        # Ghidra reads these JVM properties before consulting user preferences.
        with _DWARF_LOCK:
            previous = {key: System.getProperty(key) for key in settings}
            try:
                for key, value in settings.items():
                    System.setProperty(key, value)
                yield
            finally:
                for key, value in previous.items():
                    if value is None:
                        System.clearProperty(key)
                    else:
                        System.setProperty(key, value)


@contextmanager
def _analyzed_program(
    binary: Path,
    digest: str,
    pdb: Path | None,
    dwarf: DwarfFile | None,
    project_dir: Path,
    analyzers: dict[str, bool],
    settings: str,
) -> Iterator[tuple[Any, str]]:
    pyghidra = import_module("pyghidra")

    start_headless(pyghidra)

    from ghidra.app.plugin.core.analysis import (  # type: ignore[import-not-found]
        PdbUniversalAnalyzer,
    )
    from ghidra.framework import Application  # type: ignore[import-not-found]
    from java.io import File

    version = str(Application.getApplicationVersion())
    project_settings = f"{version}\n{settings}"
    project_dir.mkdir(parents=True, exist_ok=True)
    monitor = pyghidra.task_monitor()
    with pyghidra.open_project(
        project_dir.resolve(), "analysis", create=True
    ) as project:
        if project.getProjectData().getFile(_PROGRAM_PATH) is None:
            loader = (
                pyghidra.program_loader()
                .project(project)
                .source(str(binary.resolve()))
                .name(_PROGRAM_PATH[1:])
            )
            with loader.load() as loaded:
                loaded.save(monitor)

        with pyghidra.program_context(project, _PROGRAM_PATH) as program:
            if str(program.getExecutableSHA256()).lower() != digest:
                raise ValueError("The Ghidra project belongs to a different binary")
            info = pyghidra.program_info(program)
            previous_settings = info.getString(_SETTINGS_PROPERTY, "")
            if previous_settings and str(previous_settings) != project_settings:
                raise ValueError("The Ghidra project uses different analysis settings")
            if not previous_settings:
                with pyghidra.transaction(program, "Configure structural analysis"):
                    analysis = pyghidra.analysis_properties(program)
                    for name, enabled in analyzers.items():
                        if analysis.contains(name):
                            analysis.setBoolean(name, enabled)
                    if pdb is not None and analyzers.get("PDB Universal", False):
                        PdbUniversalAnalyzer.setPdbFileOption(program, File(str(pdb)))
                with _dwarf_lookup(dwarf):
                    pyghidra.analyze(program)
                with pyghidra.transaction(
                    program, "Record structural analysis settings"
                ):
                    info.setString(_SETTINGS_PROPERTY, project_settings)
                program.save("PatchLens structural analysis", monitor)
            yield program, version


def export_plx(
    binary: Path,
    out_plx: Path,
    project_dir: Path,
    *,
    symbols_dir: Path | None = None,
    use_symbols: bool = True,
    analysis_options: Path = ANALYSIS_OPTIONS_PATH,
    project_cache_key: str | None = None,
) -> None:
    """Export a PLX snapshot, reusing the JVM and the supplied keyed project directory."""
    binary = binary.resolve(strict=True)
    digest = file_sha256(binary)
    symbols = SymbolConfig(directory=symbols_dir, enabled=use_symbols)
    pdb = symbols.local_pdb(binary)
    if pdb is not None:
        pdb = pdb.resolve()
    dwarf = symbols.local_dwarf(binary)

    options_bytes = analysis_options.read_bytes()
    analyzers = tomllib.loads(options_bytes.decode("utf-8")).get("analyzers")
    if not isinstance(analyzers, dict) or not all(
        isinstance(enabled, bool) for enabled in analyzers.values()
    ):
        raise ValueError(
            "Analysis options must contain an [analyzers] table of booleans"
        )
    analyzers["PDB Universal"] = pdb is not None and analyzers.get(
        "PDB Universal", True
    )
    analyzers["DWARF"] = use_symbols and analyzers.get("DWARF", True)
    options = json.dumps(
        {
            "analyzers": analyzers,
            "configuration_sha256": hashlib.sha256(options_bytes).hexdigest(),
            "dwarf_sha256": file_sha256(dwarf.path) if dwarf is not None else None,
            "pdb_sha256": file_sha256(pdb) if pdb is not None else None,
            "symbols": use_symbols,
        },
        sort_keys=True,
        separators=(",", ":"),
    )

    out_plx.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(
        prefix=".patchlens-export-", dir=out_plx.parent
    ) as directory:
        staged = Path(directory) / "export.plx"
        with (
            _analyzed_program(
                binary, digest, pdb, dwarf, project_dir, analyzers, options
            ) as (
                program,
                ghidra_version,
            ),
            create_plx(staged) as connection,
        ):
            _write_export(connection, program, binary, digest, ghidra_version, options)
            if project_cache_key is not None:
                connection.execute(
                    "INSERT INTO meta (key, value) VALUES ('project_cache_key', ?)",
                    (project_cache_key,),
                )
        try:
            issues = _core.validate_plx(str(staged))
        except (OSError, ValueError) as error:
            raise PlxValidationError(str(error)) from error
        if issues:
            raise PlxValidationError("\n".join(issues))
        staged.replace(out_plx)


def _write_export(
    connection: sqlite3.Connection,
    program: Any,
    binary: Path,
    digest: str,
    ghidra_version: str,
    options: str,
) -> None:
    connection.executemany(
        "INSERT INTO meta (key, value) VALUES (?, ?)",
        [
            ("schema_version", "1"),
            ("backend", "ghidra"),
            ("backend_version", ghidra_version),
            ("structural_export_revision", str(STRUCTURAL_EXPORT_REVISION)),
            ("analysis_options", options),
            ("patchlens_version", _core.version()),
            ("created_at", datetime.now(UTC).isoformat()),
        ],
    )
    structure = Structure(program)
    structure.write_program(connection, binary, digest)
    structure.write_functions(connection)
    tag_plx(connection)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--project-dir", type=Path, required=True)
    parser.add_argument("--analysis-options", type=Path, default=ANALYSIS_OPTIONS_PATH)
    parser.add_argument("--project-cache-key", help=argparse.SUPPRESS)
    symbol_options = parser.add_mutually_exclusive_group()
    symbol_options.add_argument("--symbols", type=Path)
    symbol_options.add_argument("--no-symbols", action="store_true")
    args = parser.parse_args(argv)
    try:
        export_plx(
            args.binary,
            args.out,
            args.project_dir,
            symbols_dir=args.symbols,
            use_symbols=not args.no_symbols,
            analysis_options=args.analysis_options,
            project_cache_key=args.project_cache_key,
        )
    except PlxValidationError as error:
        print(f"PLX validation failed: {error}", file=sys.stderr)
        return 5
    except (FileNotFoundError, ValueError) as error:
        print(f"Invalid Ghidra export input: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"Ghidra export failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
