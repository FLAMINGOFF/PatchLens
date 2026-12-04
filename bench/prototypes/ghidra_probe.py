"""Measure PyGhidra's structure on a generated backend comparison sample."""

from collections.abc import Collection, Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Any, TypedDict

from bench.prototypes.compare import FunctionMeasurement


class GhidraProbe(TypedDict):
    functions: list[FunctionMeasurement]
    pdb_symbol_names: list[str]
    pdb_loaded: bool
    elapsed_seconds: float
    image_base: int
    version: str


@contextmanager
def analyzed_program(
    binary: Path, pdb: Path | None, project_dir: Path
) -> Iterator[tuple[Any, float]]:
    """Import and analyze one sample in a fresh project, then share the live program."""
    import pyghidra

    if not pyghidra.started():
        pyghidra.start()

    from ghidra.app.plugin.core.analysis import PdbUniversalAnalyzer
    from java.io import File

    project_dir.mkdir(parents=True, exist_ok=True)
    with (
        TemporaryDirectory(prefix="ghidra-", dir=project_dir) as scratch,
        pyghidra.open_project(scratch, "SyntheticProbe", create=True) as project,
    ):
        source = str(binary.resolve())
        loader = pyghidra.program_loader().project(project).source(source)
        with loader.load() as loaded:
            loaded.save(pyghidra.task_monitor())

        with pyghidra.program_context(project, f"/{binary.name}") as program:
            if binary.suffix.lower() == ".dll":
                with pyghidra.transaction(program, "Configure local PDB"):
                    options = pyghidra.analysis_properties(program)
                    options.setBoolean("PDB Universal", pdb is not None)
                    if pdb is not None:
                        pdb_file = File(str(pdb.resolve()))
                        PdbUniversalAnalyzer.setPdbFileOption(program, pdb_file)

            started = perf_counter()
            pyghidra.analyze(program)
            yield program, perf_counter() - started


def measure_ghidra(program: Any, expected_pdb_symbols: Collection[str]) -> GhidraProbe:
    """Count recovered function bodies and blocks and measure PDB name coverage."""
    import pyghidra
    from ghidra.app.util.pdb import PdbProgramAttributes
    from ghidra.framework import Application
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.program.model.symbol import SourceType

    started = perf_counter()
    image_base = program.getImageBase()
    block_model = BasicBlockModel(program)
    monitor = pyghidra.task_monitor()
    pdb_loaded = bool(PdbProgramAttributes(program).isPdbLoaded())
    matched_symbols = set()
    functions: list[FunctionMeasurement] = []
    for function in program.getFunctionManager().getFunctions(True):
        body = function.getBody()
        blocks = block_model.getCodeBlocksContaining(body, monitor)
        block_count = 0
        while blocks.hasNext():
            blocks.next()
            block_count += 1

        name = str(function.getName())
        if (
            pdb_loaded
            and name in expected_pdb_symbols
            and function.getSymbol().getSource() == SourceType.IMPORTED
        ):
            matched_symbols.add(name)
        functions.append(
            {
                "entry_rva": int(function.getEntryPoint().subtract(image_base)),
                "end_rva": int(body.getMaxAddress().subtract(image_base)) + 1,
                "block_count": block_count,
                "name": name,
            }
        )

    return {
        "functions": sorted(functions, key=lambda row: row["entry_rva"]),
        "pdb_symbol_names": sorted(matched_symbols),
        "pdb_loaded": pdb_loaded,
        "elapsed_seconds": perf_counter() - started,
        "image_base": int(image_base.getOffset()),
        "version": str(Application.getApplicationVersion()),
    }
