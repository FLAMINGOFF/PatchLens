"""Export a benchmark pair with Ghidra's independently installed BinExport extension."""

import argparse
import json
from importlib import import_module
from pathlib import Path

from patchlens.backends.base import SymbolConfig
from patchlens.backends.ghidra.export import _analyzed_program
from patchlens.plx.cache import file_sha256


def _export(binary: Path, output: Path, project: Path) -> int:
    symbols = SymbolConfig()
    pdb = symbols.local_pdb(binary)
    dwarf = symbols.local_dwarf(binary)
    with _analyzed_program(
        binary,
        file_sha256(binary),
        pdb,
        dwarf,
        project,
        {"PDB Universal": pdb is not None},
        "BinExport baseline",
    ) as (program, _version):
        jclass = import_module("jpype").JClass
        try:
            exporter = jclass("com.google.security.binexport.BinExportExporter")()
        except TypeError as exc:
            raise RuntimeError(
                "Install the BinExport extension for this Ghidra version"
            ) from exc
        file = jclass("java.io.File")(str(output.resolve()))
        monitor = jclass("ghidra.util.task.TaskMonitor").DUMMY

        # The exporter can temporarily promote undefined functions during export.
        transaction = program.startTransaction("Export with BinExport")
        try:
            if not exporter.export(file, program, program.getMemory(), monitor):
                raise RuntimeError(f"BinExport could not export {output}")
        finally:
            program.endTransaction(transaction, False)
        return int(program.getImageBase().getOffset()) & ((1 << 64) - 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("work_dir", type=Path)
    options = parser.parse_args()

    bases = {
        side: _export(
            binary, options.work_dir / f"{side}.BinExport", options.work_dir / side
        )
        for side, binary in (("old", options.old), ("new", options.new))
    }
    (options.work_dir / "image-bases.json").write_text(
        json.dumps(bases) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
