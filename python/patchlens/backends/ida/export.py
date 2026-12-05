"""Export the structural analysis of a local binary with idalib in a worker.

The parent process runs ``python -m patchlens.backends.ida.export`` so that an
idalib crash or timeout cannot take PatchLens down. The worker analyzes a copy
of the binary in a scratch folder, writes the PLX, and saves the IDA database
for later decompilation.
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from patchlens import _core
from patchlens.backends.base import SymbolConfig
from patchlens.backends.binexport._import import BinExportInputError, write_export
from patchlens.backends.binexport._layout import read_layout
from patchlens.backends.ida.backend import SIDECAR_FILE, STRUCTURAL_EXPORT_REVISION
from patchlens.plx.cache import file_sha256


class PlxValidationError(RuntimeError):
    """The staged export did not pass native PLX validation."""


def _idapro() -> Any:
    # idalib must be imported before any other IDA module.
    import idapro  # type: ignore[import-not-found]

    return idapro


def ida_version() -> str:
    _idapro()
    import ida_kernwin  # type: ignore[import-not-found]

    return str(ida_kernwin.get_kernel_version())


def open_database(path: Path, *, analyze: bool, output: Path | None = None) -> None:
    idapro = _idapro()
    arguments = f'-o"{output}"' if output is not None else None
    status = idapro.open_database(str(path), analyze, arguments)
    if status:
        raise RuntimeError(f"idalib cannot open {path.name} (status {status})")


def _debug_names(
    pdb: Path | None, dwarf: bool, image: bytes, use_symbols: bool
) -> str | None:
    if not use_symbols:
        return None
    if pdb is not None:
        return "pdb"
    layout = read_layout(image)
    if (
        layout is not None
        and layout.format == "elf"
        and (dwarf or layout.has_debug_info)
    ):
        return "dwarf"
    return None


def export_plx(
    binary: Path,
    out_plx: Path,
    database: Path,
    *,
    symbols_dir: Path | None = None,
    use_symbols: bool = True,
    project_cache_key: str | None = None,
) -> None:
    """Analyze a copy of `binary`, write its PLX and save the IDA database."""
    binary = binary.resolve(strict=True)
    digest = file_sha256(binary)
    symbols = SymbolConfig(directory=symbols_dir, enabled=use_symbols)
    pdb = symbols.local_pdb(binary)
    dwarf = symbols.local_dwarf(binary)
    version = ida_version()
    options: dict[str, object] = {
        "dwarf_sha256": file_sha256(dwarf.path) if dwarf is not None else None,
        "ida_version": version,
        "pdb_sha256": file_sha256(pdb) if pdb is not None else None,
        "symbols": use_symbols,
    }
    out_plx.parent.mkdir(parents=True, exist_ok=True)
    database.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="patchlens-ida-") as directory:
        root = Path(directory)
        work = root / binary.name
        shutil.copyfile(binary, work)
        if pdb is not None:
            shutil.copyfile(pdb, work.with_suffix(".pdb"))
        if dwarf is not None:
            staged = root / dwarf.lookup_path
            staged.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dwarf.path, staged)
        # Look for symbol files only next to the copy, never on a server.
        os.environ["_NT_SYMBOL_PATH"] = str(root)
        staged_database = root / "analysis.i64"
        open_database(work, analyze=True, output=staged_database)
        idapro = _idapro()
        try:
            import ida_auto  # type: ignore[import-not-found]

            from patchlens.backends.ida._ida import IdaReader

            ida_auto.auto_wait()
            export = IdaReader().read(binary.name, digest).build()
        finally:
            idapro.close_database(True)
        if not staged_database.is_file():
            raise RuntimeError("idalib did not save the analysis database")

        staged_plx = root / "export.plx"
        image = binary.read_bytes()
        write_export(
            export,
            staged_plx,
            binary=binary,
            image=image,
            digest=digest,
            backend="ida",
            backend_version=version,
            revision=STRUCTURAL_EXPORT_REVISION,
            options=options,
            meta=(
                {"project_cache_key": project_cache_key}
                if project_cache_key is not None
                else None
            ),
            debug_names=_debug_names(pdb, dwarf is not None, image, use_symbols),
        )
        try:
            issues = _core.validate_plx(str(staged_plx))
        except (OSError, ValueError) as error:
            raise PlxValidationError(str(error)) from error
        if issues:
            raise PlxValidationError("\n".join(issues))
        # Decompilation opens the database only for the same analysis options,
        # and turns RVAs into IDA addresses with the PLX image base.
        with closing(sqlite3.connect(staged_plx)) as connection:
            (analysis_options,) = connection.execute(
                "SELECT value FROM meta WHERE key = 'analysis_options'"
            ).fetchone()
            (image_base,) = connection.execute(
                "SELECT image_base FROM program"
            ).fetchone()
        shutil.move(staged_database, database)
        database.with_name(SIDECAR_FILE).write_text(
            json.dumps(
                {"analysis_options": analysis_options, "image_base": image_base}
            ),
            encoding="utf-8",
        )
        shutil.move(staged_plx, out_plx)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--project-cache-key", help=argparse.SUPPRESS)
    parser.add_argument("--version", action="store_true")
    symbol_options = parser.add_mutually_exclusive_group()
    symbol_options.add_argument("--symbols", type=Path)
    symbol_options.add_argument("--no-symbols", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.version:
            print(json.dumps({"version": ida_version()}))
            return 0
        if args.binary is None or args.out is None or args.database is None:
            parser.error("give a binary, --out and --database")
        export_plx(
            args.binary,
            args.out,
            args.database,
            symbols_dir=args.symbols,
            use_symbols=not args.no_symbols,
            project_cache_key=args.project_cache_key,
        )
    except PlxValidationError as error:
        print(f"PLX validation failed: {error}", file=sys.stderr)
        return 5
    except (FileNotFoundError, ValueError, BinExportInputError) as error:
        print(f"Invalid IDA export input: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"IDA export failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
