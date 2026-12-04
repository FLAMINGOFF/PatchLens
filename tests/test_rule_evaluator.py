import json
from typing import Any

from patchlens.rules.evaluator import evaluate
from patchlens.rules.model import Predicate, Rule

_Row = dict[str, Any]


def _instruction(
    block: int, rva: int, mnemonic: str, operands: str = "", norm: str = ""
) -> _Row:
    return {
        "block_id": block,
        "rva": rva,
        "mnemonic": mnemonic,
        "operands": operands,
        "norm": norm or f"{mnemonic} {operands.lower().replace(',', ' ')}".strip(),
    }


def _side(
    instructions: list[_Row],
    *,
    edges: tuple[tuple[int, str, int], ...] = (),
    calls: tuple[int, ...] = (),
) -> _Row:
    return {
        "blocks": [
            {"id": block} for block in sorted({r["block_id"] for r in instructions})
        ],
        "instructions": instructions,
        "edges": [
            {"src_block": a, "kind": kind, "dst_block": b} for a, kind, b in edges
        ],
        "calls": [
            {"site_index": index, "site_rva": rva} for index, rva in enumerate(calls)
        ],
        "tags": [],
    }


def _view(
    old: _Row,
    new: _Row,
    blocks: tuple[tuple[int | None, int, str], ...],
    *,
    added: tuple[tuple[int, str], ...] = (),
    removed: tuple[tuple[int, str], ...] = (),
) -> _Row:
    return {
        "old": old,
        "new": new,
        "diff": {
            "changed": True,
            "blocks": [
                {"old": a, "new": b, "status": status} for a, b, status in blocks
            ],
            "insns": [
                {"old": None, "new": {"rva": row["rva"]}} for row in new["instructions"]
            ],
            "summary": {
                "calls_added": [
                    {"rva": rva, "target": target} for rva, target in added
                ],
                "calls_removed": [
                    {"rva": rva, "target": target} for rva, target in removed
                ],
            },
        },
    }


def _rule(
    predicate: str, options: object, *evidence: str, noise: tuple[str, ...] = ()
) -> Rule:
    return Rule(
        "synthetic.check",
        "Synthetic rule",
        (),
        0.5,
        (Predicate(predicate, options),),
        (Predicate("noise", noise),) if noise else (),
        evidence or (predicate,),
        {},
    )


def _guard_view() -> _Row:
    old = _side([_instruction(1, 0, "ret")])
    new = _side(
        [
            _instruction(10, 100, "cmp", "EDI,0x20"),
            _instruction(10, 104, "ja", "error", "ja bb:2"),
            _instruction(11, 108, "ret"),
            _instruction(12, 112, "mov", "RAX,0xffffffffffffffea", "mov rax imm"),
            _instruction(12, 118, "ret"),
        ],
        edges=((10, "true", 12), (10, "false", 11)),
    )
    return _view(
        old, new, ((1, 10, "modified"), (None, 11, "added"), (None, 12, "added"))
    )


def test_new_guard_in_modified_block_checks_conventional_error_destination() -> None:
    view = _guard_view()
    options = {
        "compares_with": ("const", "field"),
        "comparison": "bounds",
        "branches_to": "error_return",
    }
    rule = _rule(
        "check_added", options, "check_added", "compare_operands", "branches_to"
    )
    hit = evaluate(rule, view)
    assert hit is not None
    assert hit.strength == 1.0
    assert [row["kind"] for row in hit.evidence] == [
        "check_added",
        "compare_operands",
        "branches_to",
    ]
    assert hit.evidence[0]["rva"] == 100
    assert hit.evidence[1]["operands"] == ["edi", "0x20"]
    assert hit.evidence[2]["target_block"] == 12
    assert evaluate(_rule("added_block", options), view) is None

    # The unchanged comparison cannot support a new check, even with a rewritten Jcc.
    view["old"]["instructions"] = [_instruction(1, 0, "cmp", "EDI,0x20")]
    view["diff"]["insns"][0]["old"] = {"rva": 0}
    assert evaluate(rule, view) is None


def test_unrelated_noise_does_not_suppress_a_clean_check() -> None:
    view = _guard_view()
    rule = _rule(
        "check_added",
        {"comparison": "bounds"},
        "compare_operands",
        noise=("stack_cookie",),
    )
    view["new"]["tags"] = [
        {"block_id": None, "tag": "stack_cookie"},
        {"block_id": 11, "tag": "stack_cookie"},
    ]
    assert evaluate(rule, view) is not None
    view["new"]["tags"].append({"block_id": 10, "tag": "stack_cookie"})
    assert evaluate(rule, view) is None


def _noise_site(block: int, rva: int, tag: str = "stack_cookie") -> _Row:
    return {
        "block_id": block,
        "tag": "noise_site",
        "detail": json.dumps({"tag": tag, "rva": rva}),
    }


def test_mitigation_in_a_shared_block_does_not_hide_a_length_check() -> None:
    view = _guard_view()
    rule = _rule(
        "check_added",
        {"comparison": "bounds", "branches_to": "error_return"},
        "compare_operands",
        "branches_to",
        noise=("stack_cookie", "cfg_check"),
    )
    view["new"]["instructions"].insert(
        0, _instruction(10, 96, "call", "__security_check_cookie")
    )
    view["diff"]["insns"].append({"old": None, "new": {"rva": 96}})
    view["new"]["tags"] = [
        {"block_id": None, "tag": "stack_cookie"},
        {"block_id": 10, "tag": "stack_cookie"},
    ]

    hit = evaluate(rule, view, noise_sites=True)
    assert hit is not None
    assert [item["rva"] for item in hit.evidence] == [100, 104]

    view["new"]["tags"].append(_noise_site(10, 96))
    assert evaluate(rule, view) == hit


def test_precise_noise_requires_attribution_for_the_compare_and_branch() -> None:
    view = _guard_view()
    rule = _rule(
        "check_added",
        {"comparison": "bounds"},
        "compare_operands",
        noise=("stack_cookie",),
    )
    tags = [_noise_site(10, 100), _noise_site(11, 104)]
    view["new"]["tags"] = tags
    assert evaluate(rule, view) is not None

    tags[1] = _noise_site(10, 104, "cfg_check")
    assert evaluate(rule, view) is not None

    tags[1] = _noise_site(10, 104)
    assert evaluate(rule, view) is None

    tags.append(_noise_site(10, 104, "feature_flag"))
    assert evaluate(rule, view) is not None


def test_zero_status_comparison_does_not_look_like_full_width_guard() -> None:
    view = _guard_view()
    view["new"]["instructions"][:2] = [
        _instruction(10, 100, "test", "RAX,RAX"),
        _instruction(10, 104, "jz", "error", "jz bb:2"),
    ]
    rule = _rule("check_added", {"comparison": "zero", "branches_to": "error_return"})
    assert evaluate(rule, view) is not None
    view["new"]["instructions"][0] = _instruction(10, 100, "test", "EAX,EAX")
    assert evaluate(rule, view) is None


def test_checked_call_tracks_the_result_through_a_register_copy() -> None:
    old = _side([_instruction(1, 1, "ret")])
    new = _side(
        [
            _instruction(2, 100, "call", "synthetic_checked_add"),
            _instruction(2, 104, "mov", "EDX,EAX"),
            _instruction(2, 108, "mov", "EAX,0x0"),
            _instruction(2, 112, "test", "EDX,EDX"),
            _instruction(2, 116, "cmovz", "EAX,ECX"),
            _instruction(2, 120, "ret"),
        ],
        calls=(100,),
    )
    view = _view(
        old, new, ((1, 2, "modified"),), added=((100, "synthetic_checked_add"),)
    )
    rule = _rule("checked_call_added", {"targets": ("synthetic_checked_*",)})
    hit = evaluate(rule, view)
    assert hit is not None
    assert hit.evidence[0]["check_rva"] == 112
    assert hit.evidence[0]["branch_rva"] == 116

    view["new"]["instructions"][1] = _instruction(2, 104, "mov", "EDX,ECX")
    assert evaluate(rule, view) is None


def test_call_replacement_requires_corresponding_sites() -> None:
    old = _side(
        [_instruction(1, 1, "call", "old"), _instruction(1, 3, "call", "other")],
        calls=(1, 3),
    )
    new = _side(
        [_instruction(2, 8, "call", "new"), _instruction(2, 9, "call", "other")],
        calls=(8, 9),
    )
    rule = _rule("call_replaced", {"from": "old_*", "to": "new_*"})
    view = _view(
        old,
        new,
        ((1, 2, "modified"),),
        added=((8, "fixture!new_call"),),
        removed=((1, "old_call"),),
    )
    hit = evaluate(rule, view)
    assert hit is not None
    assert hit.evidence[0]["old_rva"] == 1
    assert hit.evidence[0]["rva"] == 8

    view["diff"]["summary"]["calls_added"][0]["rva"] = 9
    assert evaluate(rule, view) is None


def test_feature_flag_requires_own_annotation_and_retained_path() -> None:
    old = _side([_instruction(1, 0, "mov", "EAX,0x1"), _instruction(1, 4, "ret")])
    new = _side(
        [
            _instruction(2, 8, "call", "local_check"),
            _instruction(2, 12, "test", "EAX,EAX"),
            _instruction(2, 16, "jz", "legacy", "jz bb:1"),
            _instruction(3, 20, "mov", "EAX,0x1"),
            _instruction(3, 24, "ret"),
            _instruction(4, 28, "mov", "EAX,0x2"),
            _instruction(4, 32, "ret"),
        ],
        edges=((2, "true", 3), (2, "false", 4)),
        calls=(8,),
    )
    view = _view(
        old,
        new,
        ((None, 2, "added"), (1, 3, "unchanged"), (None, 4, "added")),
        added=((8, "local_check"),),
    )
    rule = _rule("feature_flag_added", True)
    tag = {"block_id": 2, "tag": "feature_flag", "detail": "call: unrelated_check"}
    new["tags"].append(tag)
    assert evaluate(rule, view) is None

    tag["detail"] = "call: local_check"
    hit = evaluate(rule, view)
    assert hit is not None
    assert hit.evidence[0]["branch_rva"] == 16

    new["edges"][1]["dst_block"] = 3
    assert evaluate(rule, view) is None


def test_direct_overflow_branch_accepts_only_a_recent_arithmetic_flag_source() -> None:
    old = _side([_instruction(1, 1, "ret")])
    new = _side(
        [
            _instruction(2, 8, "add", "EAX,0x1"),
            _instruction(2, 12, "jo", "end", "jo bb:1"),
        ]
    )
    view = _view(old, new, ((1, 2, "modified"),))
    rule = _rule("overflow_check_added", True)
    assert evaluate(rule, view) is not None

    new["instructions"].insert(1, _instruction(2, 10, "cmp", "EAX,ECX"))
    assert evaluate(rule, view) is None
