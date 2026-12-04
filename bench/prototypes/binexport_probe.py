"""Measure the official BinExport Ghidra exporter on synthetic samples."""

from importlib import import_module
from pathlib import Path
from time import perf_counter
from typing import Any, TypedDict

from bench.prototypes.compare import FunctionMeasurement


class BinExportProbe(TypedDict):
    name: str
    functions: list[FunctionMeasurement]
    extraction_seconds: float
    decode_seconds: float
    flow_graphs_without_entry: int


def write_binexport(program: Any, output: Path) -> None:
    """Run the installed extension against the already analyzed Ghidra program."""
    jclass = import_module("jpype").JClass
    exporter = jclass("com.google.security.binexport.BinExportExporter")()
    file = jclass("java.io.File")(str(output.resolve()))
    monitor = jclass("ghidra.util.task.TaskMonitor").DUMMY

    # The official exporter may promote undefined functions during its export.
    transaction = program.startTransaction("Export synthetic fixture with BinExport")
    try:
        if not exporter.export(file, program, program.getMemory(), monitor):
            raise RuntimeError(f"The BinExport extension could not export {output}")
    finally:
        program.endTransaction(transaction, False)


def _instruction_spans(probe: Any) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for instruction in probe.instruction:
        if instruction.HasField("address"):
            start = int(instruction.address)
        elif spans:
            start = spans[-1][1]
        else:
            raise ValueError("BinExport has no address for its first instruction")
        spans.append((start, start + len(instruction.raw_bytes)))
    return spans


def _block_spans(probe: Any) -> list[tuple[int, int]]:
    instructions = _instruction_spans(probe)
    spans = []
    for block in probe.basic_block:
        starts: list[int] = []
        ends: list[int] = []
        for interval in block.instruction_index:
            begin = int(interval.begin_index)
            end = (
                int(interval.end_index) if interval.HasField("end_index") else begin + 1
            )
            if not 0 <= begin < end <= len(instructions):
                raise ValueError("BinExport has an invalid instruction range")
            starts.append(instructions[begin][0])
            ends.append(instructions[end - 1][1])
        if not starts:
            raise ValueError("BinExport has a basic block without instructions")
        spans.append((starts[0], max(ends)))
    return spans


def read_binexport(
    path: Path, image_base: int
) -> tuple[list[FunctionMeasurement], int]:
    """Read per-function summaries from the extension's serialized output."""
    probe = import_module("binexport2_pb2").BinExport2()
    probe.ParseFromString(path.read_bytes())
    names = {
        int(vertex.address): str(vertex.demangled_name or vertex.mangled_name)
        for vertex in probe.call_graph.vertex
        if vertex.HasField("address")
    }
    blocks = _block_spans(probe)

    functions: list[FunctionMeasurement] = []
    without_entry = 0
    for flow in probe.flow_graph:
        if not flow.HasField("entry_basic_block_index"):
            without_entry += 1
            continue
        indices = [int(index) for index in flow.basic_block_index]
        entry_index = int(flow.entry_basic_block_index)
        if entry_index not in indices or any(
            not 0 <= index < len(blocks) for index in indices
        ):
            raise ValueError("BinExport has an invalid basic block index")
        entry = blocks[entry_index][0]
        functions.append(
            {
                "entry_rva": entry - image_base,
                "end_rva": max(blocks[index][1] for index in indices) - image_base,
                "block_count": len(indices),
                "name": names.get(entry, ""),
            }
        )
    functions.sort(key=lambda function: function["entry_rva"])
    return functions, without_entry


def measure_binexport(program: Any, output: Path) -> BinExportProbe:
    """Measure export and readback separately for a fixture's analyzed program."""
    image_base = int(program.getImageBase().getOffset())
    start = perf_counter()
    write_binexport(program, output)
    extracted = perf_counter()
    functions, without_entry = read_binexport(output, image_base)
    return {
        "name": "BinExport (Ghidra extension)",
        "functions": functions,
        "extraction_seconds": extracted - start,
        "decode_seconds": perf_counter() - extracted,
        "flow_graphs_without_entry": without_entry,
    }
