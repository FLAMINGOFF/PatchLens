import pytest
from patchlens.errors import PatchLensError
from patchlens.session.function_diff import (
    BlockChange,
    BlockChanges,
    Edge,
    EdgeChange,
    FunctionDiff,
    InstructionEdit,
    InstructionView,
    OperandEdit,
    PseudocodeDiff,
    PseudocodeSide,
    PseudocodeStatus,
)


def _edge(src: int, dst: int) -> dict[str, object]:
    return {"src_block": src, "dst_block": dst, "kind": "jump", "case_idx": -1}


def _insn(block: int, rva: int, value: int) -> dict[str, object]:
    return {
        "block": block,
        "rva": rva,
        "mnemonic": "mov",
        "text": f"mov eax, {value}",
        "normalized": f"mov eax 0x{value:x}",
    }


def test_parses_paired_structural_changes_as_typed_values() -> None:
    diff = FunctionDiff.from_view(
        7,
        {
            "old": {"pseudocode": None},
            "new": {"pseudocode": None},
            "diff": {
                "blocks": [
                    {"old": 0, "new": 9, "status": "unchanged", "cost": 0.0},
                    {"old": None, "new": 12, "status": "added", "cost": 0.38},
                    {"old": -3, "new": -10, "status": "modified", "cost": 0.25},
                    {"old": 4, "new": None, "status": "removed", "cost": 0.38},
                    {"old": None, "new": 13, "status": "added", "cost": 0.38},
                ],
                "edges": [
                    {"kind": "retargeted", "old": _edge(0, -3), "new": _edge(9, 12)}
                ],
                "insns": [
                    {
                        "kind": "modified",
                        "old": _insn(-3, 0x18, 1),
                        "new": _insn(-10, 0x28, 2),
                        "operands": [
                            {
                                "kind": "modified",
                                "old_index": 1,
                                "new_index": 1,
                                "old": "0x1",
                                "new": "0x2",
                            }
                        ],
                    }
                ],
            },
        },
    )
    assert diff.match_id == 7
    assert diff.blocks.added == (
        BlockChange(None, 12, "added", 0.38),
        BlockChange(None, 13, "added", 0.38),
    )
    assert diff.blocks.removed == (BlockChange(4, None, "removed", 0.38),)
    assert diff.blocks.modified == (BlockChange(-3, -10, "modified", 0.25),)
    assert diff.blocks.unchanged == (BlockChange(0, 9, "unchanged", 0.0),)
    assert diff.edges == (
        EdgeChange("retargeted", Edge(0, -3, "jump", -1), Edge(9, 12, "jump", -1)),
    )
    assert diff.insns == (
        InstructionEdit(
            "modified",
            InstructionView(-3, 0x18, "mov", "mov eax, 1", "mov eax 0x1"),
            InstructionView(-10, 0x28, "mov", "mov eax, 2", "mov eax 0x2"),
            (OperandEdit("modified", 1, 1, "0x1", "0x2"),),
        ),
    )


def test_unified_uses_saved_text_and_honors_context_without_loading() -> None:
    def unexpected_load() -> tuple[PseudocodeSide, PseudocodeSide]:
        raise AssertionError("pseudocode was already stored for both sides")

    diff = FunctionDiff.from_view(
        5,
        {
            "old": {
                "pseudocode": {
                    "status": "ok",
                    "text": "int count(int n) {\r\n    return n + 1;\r\n}\r\n",
                }
            },
            "new": {
                "pseudocode": {
                    "status": "ok",
                    "text": "int count(int n) {\n    return n + 2;\n}",
                }
            },
            "diff": None,
        },
        load_pseudocode=unexpected_load,
    )
    assert diff.pseudocode.unified() == (
        "--- old\n+++ new\n@@ -1,3 +1,3 @@\n int count(int n) {\n"
        "-    return n + 1;\n+    return n + 2;\n }\n"
    )
    assert diff.pseudocode.unified(context=0) == (
        "--- old\n+++ new\n@@ -2 +2 @@\n-    return n + 1;\n+    return n + 2;\n"
    )
    with pytest.raises(ValueError, match="nonnegative integer"):
        diff.pseudocode.unified(context=-1)


def test_pseudocode_is_lazy_and_cached_and_preserves_available_text() -> None:
    loads = 0

    def load() -> tuple[PseudocodeSide, PseudocodeSide]:
        nonlocal loads
        loads += 1
        return PseudocodeSide("ok", "unused"), PseudocodeSide("ok", "return 4;\n")

    diff = FunctionDiff.from_view(
        9,
        {
            "old": {"pseudocode": {"status": "ok", "text": "return 3;\n"}},
            "new": {"pseudocode": {"status": "ok", "text": None}},
            "diff": None,
        },
        load_pseudocode=load,
    )
    assert diff.blocks == BlockChanges()
    assert diff.insns == ()
    assert loads == 0
    assert diff.pseudocode.new == PseudocodeSide("ok", "return 4;\n")
    assert diff.pseudocode.old == PseudocodeSide("ok", "return 3;\n")
    assert diff.pseudocode.unified() == (
        "--- old\n+++ new\n@@ -1 +1 @@\n-return 3;\n+return 4;\n"
    )
    assert loads == 1


@pytest.mark.parametrize("status", ["timeout", "error", "unavailable"])
def test_failure_of_an_existing_endpoint_does_not_look_like_a_whole_function_edit(
    status: PseudocodeStatus,
) -> None:
    complete = PseudocodeSide("ok", "return 1;\n")
    failed = PseudocodeSide(status)
    assert PseudocodeDiff(complete, failed).unified() == ""
    assert PseudocodeDiff(failed, complete).unified() == ""


def test_a_lazy_timeout_remains_a_timeout_on_repeated_reads() -> None:
    loads = 0

    def load() -> tuple[PseudocodeSide, PseudocodeSide]:
        nonlocal loads
        loads += 1
        return PseudocodeSide("ok", "return 1;"), PseudocodeSide("timeout")

    diff = PseudocodeDiff(
        PseudocodeSide("unavailable"),
        PseudocodeSide("unavailable"),
        load_pseudocode=load,
    )
    assert diff.unified() == ""
    assert diff.new.status == "timeout"
    assert diff.new.text is None
    assert diff.old.text == "return 1;"
    assert loads == 1


@pytest.mark.parametrize("kind", ["added", "removed"])
def test_one_sided_views_expose_structural_and_pseudocode_additions_or_removals(
    kind: str,
) -> None:
    added = kind == "added"
    block_id = -(1 << 63) if added else (1 << 63) - 1
    side = {
        "blocks": [{"id": block_id}],
        "edges": [_edge(block_id, block_id)],
        "instructions": [
            {
                "block_id": block_id,
                "rva": 24,
                "mnemonic": "mov",
                "operands": "eax, 2",
                "norm": "mov eax 0x2",
            },
        ],
        "pseudocode": {"status": "ok", "text": "return 2;"},
    }
    diff = FunctionDiff.from_view(
        1,
        {"old": None if added else side, "new": side if added else None, "diff": None},
    )
    if added:
        assert diff.blocks.added == (BlockChange(None, block_id, "added"),)
        assert diff.blocks.removed == ()
        assert diff.edges == (
            EdgeChange("added", None, Edge(block_id, block_id, "jump", -1)),
        )
        assert diff.insns == (
            InstructionEdit(
                "added",
                None,
                InstructionView(block_id, 24, "mov", "mov eax, 2", "mov eax 0x2"),
            ),
        )
        assert (
            diff.pseudocode.unified() == "--- old\n+++ new\n@@ -0,0 +1 @@\n+return 2;\n"
        )
    else:
        assert diff.blocks.removed == (BlockChange(block_id, None, "removed"),)
        assert diff.blocks.added == ()
        assert diff.edges == (
            EdgeChange("removed", Edge(block_id, block_id, "jump", -1), None),
        )
        assert diff.insns == (
            InstructionEdit(
                "removed",
                InstructionView(block_id, 24, "mov", "mov eax, 2", "mov eax 0x2"),
                None,
            ),
        )
        assert (
            diff.pseudocode.unified() == "--- old\n+++ new\n@@ -1 +0,0 @@\n-return 2;\n"
        )


def test_identical_text_needs_no_hunk() -> None:
    assert (
        PseudocodeDiff(
            PseudocodeSide("ok", "same\r\n"), PseudocodeSide("ok", "same")
        ).unified()
        == ""
    )


@pytest.mark.parametrize(
    "cost",
    [None, False, -1, float("inf"), 2**2000],
    ids=["null", "bool", "negative", "infinite", "oversized"],
)
def test_invalid_structural_rows_report_view_validation_failure(cost: object) -> None:
    with pytest.raises(PatchLensError, match="invalid block cost") as failure:
        FunctionDiff.from_view(
            2,
            {
                "old": {},
                "new": {},
                "diff": {
                    "blocks": [
                        {"old": 1, "new": 3, "status": "unchanged", "cost": cost}
                    ],
                    "edges": [],
                    "insns": [],
                },
            },
        )
    assert failure.value.exit_code == 5


def test_unknown_pseudocode_status_is_a_validation_error() -> None:
    with pytest.raises(PatchLensError, match="invalid pseudocode status") as failure:
        PseudocodeSide.from_view({"status": "unknown", "text": None})
    assert failure.value.exit_code == 5


@pytest.mark.parametrize(
    "spans",
    [
        [{"line": 0, "min_rva": 1, "max_rva": 1}],
        [{"line": 2, "min_rva": 1, "max_rva": 1}],
        [{"line": 1, "min_rva": 2, "max_rva": 1}],
        [{"line": 1, "min_rva": 0, "max_rva": 2**63}],
        [{"line": 1, "min_rva": 1, "max_rva": 2}] * 2,
    ],
)
def test_invalid_pseudocode_line_spans_fail_validation(spans: object) -> None:
    with pytest.raises(PatchLensError, match="pseudocode"):
        PseudocodeSide.from_view({"status": "ok", "text": "return;\n", "lines": spans})
