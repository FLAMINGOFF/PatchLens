"""Export the structural analysis of a local binary with Binary Ninja in a worker.

The parent process runs ``python -m patchlens.backends.binja.export`` so that
a crash or hang in Binary Ninja cannot take PatchLens down. The worker
analyzes a copy of the binary in a scratch folder without user settings or
plugins, symbol servers or debuginfod, and writes the PLX.
"""

import argparse
import json
import os
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from patchlens import _core
from patchlens.backends._worker import debug_names
from patchlens.backends.base import SymbolConfig
from patchlens.backends.binexport._import import BinExportInputError, write_export
from patchlens.backends.binja.backend import STRUCTURAL_EXPORT_REVISION
from patchlens.plx.cache import file_sha256


class PlxValidationError(RuntimeError):
    """The staged export did not pass native PLX validation."""


def _binaryninja() -> Any:
    # User settings and plugins could change the analysis.
    for name in (
        "BN_DISABLE_USER_SETTINGS",
        "BN_DISABLE_USER_PLUGINS",
        "BN_DISABLE_REPOSITORY_PLUGINS",
    ):
        os.environ[name] = "True"
    # A symbol path could name a symbol server or another local store.
    os.environ.pop("_NT_SYMBOL_PATH", None)
    import binaryninja  # type: ignore[import-not-found]

    return binaryninja


def binja_version() -> str:
    version = _binaryninja().core_version()
    if not version:
        raise RuntimeError("Binary Ninja did not report its version")
    return str(version)


def check_syntax(binaryninja: Any, view: Any) -> None:
    """Refuse AT&T syntax, whose operands come in the opposite order."""
    arch = view.arch
    if arch is None or str(arch.name) not in ("x86", "x86_64"):
        return
    syntax = binaryninja.Settings().get_string("arch.x86.disassembly.syntax")
    if syntax == "AT&T":
        raise RuntimeError(
            "PatchLens reads Intel operand order; set the Binary Ninja setting "
            "arch.x86.disassembly.syntax to BN_INTEL"
        )


def load_options(
    *, debug_info: bool, dwarf: Path | None, symbol_store: Path
) -> dict[str, object]:
    """Binary Ninja settings for a reproducible analysis of local files only."""
    options: dict[str, object] = {
        # Analyze every function, as Ghidra does, however large or slow.
        "analysis.limits.maxFunctionSize": 0,
        "analysis.limits.maxFunctionAnalysisTime": 0,
        "analysis.limits.maxFunctionUpdateCount": 0,
        "analysis.debugInfo.internal": debug_info,
        "analysis.debugInfo.loadSiblingDebugFiles": False,
        "analysis.debugInfo.enableDebugDirectories": False,
        "network.enableDebuginfod": False,
        "network.pdbAutoDownload": False,
        "pdb.files.symbolServerList": [],
        "pdb.files.localStoreAbsolute": str(symbol_store),
        "pdb.files.localStoreCache": False,
    }
    if dwarf is not None:
        options["analysis.debugInfo.external"] = str(dwarf)
    return options


def export_plx(
    binary: Path,
    out_plx: Path,
    *,
    symbols_dir: Path | None = None,
    use_symbols: bool = True,
) -> None:
    """Analyze a copy of `binary` and write its PLX."""
    binary = binary.resolve(strict=True)
    digest = file_sha256(binary)
    symbols = SymbolConfig(directory=symbols_dir, enabled=use_symbols)
    pdb = symbols.local_pdb(binary)
    dwarf = symbols.local_dwarf(binary)
    image = binary.read_bytes()
    names = debug_names(pdb, dwarf is not None, image, use_symbols)
    binaryninja = _binaryninja()
    version = binja_version()
    options: dict[str, object] = {
        "binja_version": version,
        "dwarf_sha256": file_sha256(dwarf.path) if dwarf is not None else None,
        "pdb_sha256": file_sha256(pdb) if pdb is not None else None,
        "symbols": use_symbols,
    }
    out_plx.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="patchlens-binja-") as directory:
        root = Path(directory)
        work = root / "input" / binary.name
        work.parent.mkdir()
        shutil.copyfile(binary, work)
        # The PDB loader looks for <stem>.pdb next to the binary.
        if pdb is not None:
            shutil.copyfile(pdb, work.with_suffix(".pdb"))
        staged_dwarf = None
        if dwarf is not None:
            staged_dwarf = root / "debug" / dwarf.path.name
            staged_dwarf.parent.mkdir()
            shutil.copyfile(dwarf.path, staged_dwarf)
        store = root / "symbols"
        store.mkdir()
        settings = load_options(
            debug_info=names is not None, dwarf=staged_dwarf, symbol_store=store
        )
        view = binaryninja.load(str(work), update_analysis=True, options=settings)
        if view is None:
            raise RuntimeError(f"Binary Ninja cannot open {binary.name}")
        try:
            from patchlens.backends.binja._reader import BinjaReader

            check_syntax(binaryninja, view)
            view.update_analysis_and_wait()
            reader = BinjaReader(view)
            export = reader.read(binary.name, digest).build()
            summaries = dict(reader.ir)
        finally:
            view.file.close()

        staged_plx = root / "export.plx"
        write_export(
            export,
            staged_plx,
            binary=binary,
            image=image,
            digest=digest,
            backend="binja",
            backend_version=version,
            revision=STRUCTURAL_EXPORT_REVISION,
            options=options,
            debug_names=names,
            ir_summaries=summaries,
        )
        try:
            issues = _core.validate_plx(str(staged_plx))
        except (OSError, ValueError) as error:
            raise PlxValidationError(str(error)) from error
        if issues:
            raise PlxValidationError("\n".join(issues))
        shutil.move(staged_plx, out_plx)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--version", action="store_true")
    symbol_options = parser.add_mutually_exclusive_group()
    symbol_options.add_argument("--symbols", type=Path)
    symbol_options.add_argument("--no-symbols", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.version:
            print(json.dumps({"version": binja_version()}))
            return 0
        if args.binary is None or args.out is None:
            parser.error("give a binary and --out")
        export_plx(
            args.binary,
            args.out,
            symbols_dir=args.symbols,
            use_symbols=not args.no_symbols,
        )
    except PlxValidationError as error:
        print(f"PLX validation failed: {error}", file=sys.stderr)
        return 5
    except (FileNotFoundError, ValueError, BinExportInputError) as error:
        print(f"Invalid Binary Ninja export input: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"Binary Ninja export failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
