"""Compare structural measurements from two exports of one synthetic program."""

from collections.abc import Sequence
from typing import TypedDict


class FunctionMeasurement(TypedDict):
    entry_rva: int
    end_rva: int
    block_count: int
    name: str


class StructureComparison(TypedDict):
    common_entries: int
    equal_function_ends: int
    equal_block_counts: int
    only_ghidra_entries: list[int]
    only_binexport_entries: list[int]
    ghidra_blocks: int
    binexport_blocks: int


def compare_structure(
    ghidra: Sequence[FunctionMeasurement], binexport: Sequence[FunctionMeasurement]
) -> StructureComparison:
    ghidra_by_entry = {function["entry_rva"]: function for function in ghidra}
    export_by_entry = {function["entry_rva"]: function for function in binexport}
    if len(ghidra_by_entry) != len(ghidra) or len(export_by_entry) != len(binexport):
        raise ValueError("A backend reported duplicate function entry RVAs")

    shared = ghidra_by_entry.keys() & export_by_entry.keys()
    return {
        "common_entries": len(shared),
        "equal_function_ends": sum(
            ghidra_by_entry[rva]["end_rva"] == export_by_entry[rva]["end_rva"]
            for rva in shared
        ),
        "equal_block_counts": sum(
            ghidra_by_entry[rva]["block_count"] == export_by_entry[rva]["block_count"]
            for rva in shared
        ),
        "only_ghidra_entries": sorted(ghidra_by_entry.keys() - export_by_entry.keys()),
        "only_binexport_entries": sorted(
            export_by_entry.keys() - ghidra_by_entry.keys()
        ),
        "ghidra_blocks": sum(function["block_count"] for function in ghidra),
        "binexport_blocks": sum(function["block_count"] for function in binexport),
    }
