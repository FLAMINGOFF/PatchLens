import pytest

from bench.prototypes.compare import FunctionMeasurement, compare_structure


def function(entry: int, end: int, blocks: int) -> FunctionMeasurement:
    return {
        "entry_rva": entry,
        "end_rva": end,
        "block_count": blocks,
        "name": f"sample_{entry}",
    }


def test_compare_reports_disagreements_by_entry() -> None:
    ghidra = [function(8, 12, 2), function(24, 28, 1), function(32, 36, 1)]
    binexport = [function(24, 28, 1), function(12, 16, 3), function(8, 11, 1)]

    assert compare_structure(ghidra, binexport) == {
        "common_entries": 2,
        "equal_function_ends": 1,
        "equal_block_counts": 1,
        "only_ghidra_entries": [32],
        "only_binexport_entries": [12],
        "ghidra_blocks": 4,
        "binexport_blocks": 5,
    }


def test_compare_rejects_duplicate_entries() -> None:
    duplicate = function(8, 12, 2)

    with pytest.raises(ValueError, match="duplicate function entry"):
        compare_structure([duplicate, duplicate], [])
