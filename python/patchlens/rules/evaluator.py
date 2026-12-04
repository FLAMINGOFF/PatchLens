"""Evaluate structural change rules against a single decoded function view."""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from patchlens.rules.model import Predicate, Rule, RuleHit

_Row = dict[str, Any]
_Evidence = dict[str, object]
_RANGE_BRANCHES = frozenset(
    "ja jae jb jbe jg jge jl jle jna jnae jnb jnbe jng jnge jnl jnle "
    "b.hi b.hs b.lo b.ls b.gt b.ge b.lt b.le b.cs b.cc".split()
)
_EQUAL_BRANCHES = frozenset({"je", "jz", "b.eq", "cbz"})
_UNEQUAL_BRANCHES = frozenset({"jne", "jnz", "b.ne", "cbnz"})
_ZERO_BRANCHES = _EQUAL_BRANCHES | _UNEQUAL_BRANCHES
_RETURN_OPS = frozenset({"ret", "retq", "retn"})
_FLAG_WRITES = frozenset(
    "cmp cmn test tst add sub inc dec neg and or xor shl shr sar mul imul "
    "adds subs ands adcs sbcs".split()
)
_REGISTER_WRITES = _FLAG_WRITES - {"cmp", "cmn", "test", "tst"} | {
    "lea",
    "ldr",
    "ldp",
    "pop",
    "mov",
    "movq",
    "movl",
    "movz",
    "movn",
    "movzx",
    "movsx",
}
_X86_REGISTERS = {
    spelling: group[0]
    for group in (
        ("rax", "eax", "ax", "al", "ah"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
        ("rsi", "esi", "si", "sil"),
        ("rdi", "edi", "di", "dil"),
        ("rsp", "esp", "sp", "spl"),
        ("rbp", "ebp", "bp", "bpl"),
    )
    for spelling in group
}
_X86_ARGS = frozenset({"rdi", "rsi", "rdx", "rcx", "r8", "r9"})
_ARM_ARGS = frozenset(f"x{index}" for index in range(8))
_RAW_OPERANDS = re.compile(r",\s*(?![^\[\]]*\])")
_NORM_OPERANDS = re.compile(r"\S*\[[^\]]*\]|\S+")
_FIELD_OFFSET = re.compile(r"(?:\+|-|,)\s*#?(?:0x[0-9a-f]+|[0-9]+)\b")
_FEATURE_NAME = re.compile(r"feature_[0-9]+__private_isenabled.*", re.IGNORECASE)
_SIGNED_CONDITIONS = frozenset("g ge l le ng nge nl nle gt lt".split())
_UNSIGNED_CONDITIONS = frozenset(
    "a ae b be na nae nb nbe c nc hi hs lo ls cs cc".split()
)
_CONDITIONAL_SELECTS = frozenset(
    "csel csinc csinv csneg cset csetm cinc cinv cneg ccmp ccmn fcsel".split()
)
_SIGN_EXTENSIONS = frozenset(
    "movsx movsxd movsbl movsbw movsbq movswl movswq movslq cbw cwde cdqe "
    "sxtb sxth sxtw sbfx sbfiz ldrsb ldrsh ldrsw ldursb ldursh ldursw".split()
)
_ZERO_EXTENSIONS = frozenset(
    "movzx movzbl movzbw movzbq movzwl movzwq uxtb uxth uxtw ubfx ubfiz".split()
)
_CALL_OPS = frozenset({"call", "bl", "blr"})
_ARM_FLAG_WRITES = frozenset("cmp cmn tst adds subs ands adcs sbcs".split())
_ARM_REGISTER = re.compile(r"[wx](?:[0-9]|[12][0-9]|30|zr)|w?sp")
_NOISE_SITE_TAGS = frozenset(
    {"stack_cookie", "cfg_check", "spectre_fence", "wil_telemetry", "feature_flag"}
)


@dataclass(frozen=True, slots=True)
class _Insn:
    block: int
    rva: int
    mnemonic: str
    normalized: str
    operands: tuple[str, ...]

    @classmethod
    def from_row(cls, row: _Row) -> "_Insn":
        normalized = str(row.get("norm", "")).strip().lower()
        mnemonic, _, tail = normalized.partition(" ")
        raw = str(row.get("operands", "")).strip().lower()
        operands = _RAW_OPERANDS.split(raw) if raw else _NORM_OPERANDS.findall(tail)
        return cls(
            row["block_id"],
            row["rva"],
            mnemonic or row["mnemonic"].lower(),
            normalized,
            tuple(part.strip() for part in operands),
        )

    def evidence(self, kind: str, **extra: object) -> _Evidence:
        return {
            "kind": kind,
            "block": self.block,
            "rva": self.rva,
            "operands": list(self.operands),
            **extra,
        }


class _Side:
    def __init__(self, side: _Row, changed_calls: list[_Row]) -> None:
        self.blocks: dict[int, list[_Insn]] = {
            row["id"]: [] for row in side.get("blocks", [])
        }
        self.instructions: dict[int, _Insn] = {}
        for row in sorted(side.get("instructions", []), key=lambda item: item["rva"]):
            instruction = _Insn.from_row(row)
            self.blocks.setdefault(instruction.block, []).append(instruction)
            self.instructions[instruction.rva] = instruction
        self.edges: dict[int, list[tuple[str, int]]] = defaultdict(list)
        for row in side.get("edges", []):
            self.edges[row["src_block"]].append((row["kind"], row["dst_block"]))
        self.calls: dict[int, list[int]] = defaultdict(list)
        self.call_targets: dict[int, str] = {}
        for row in sorted(side.get("calls", []), key=lambda item: item["site_index"]):
            rva = row["site_rva"]
            if (site_instruction := self.instructions.get(rva)) is not None:
                self.calls[site_instruction.block].append(rva)
            if isinstance(row.get("callee_ext"), str):
                self.call_targets[rva] = row["callee_ext"]
        for row in changed_calls:
            self.call_targets[row["rva"]] = row["target"]
        self.tags: list[_Row] = side.get("tags", [])

    def tagged_feature_call(self, block: int, target: str) -> bool:
        expected = f"call: {target.lower().removeprefix('__imp_').removeprefix('j_')}"
        return any(
            row["block_id"] == block
            and row["tag"] == "feature_flag"
            and isinstance(detail := row.get("detail"), str)
            and expected in detail.lower().split(", ")
            for row in self.tags
        )


class _Change:
    def __init__(self, view: _Row, diff: _Row) -> None:
        summary = diff.get("summary", {})
        self.added_calls: list[_Row] = sorted(
            summary.get("calls_added", []), key=_call_order
        )
        self.removed_calls: list[_Row] = sorted(
            summary.get("calls_removed", []), key=_call_order
        )
        # Newer views name every resolved call site, including unchanged ones.
        self.old = _Side(
            view["old"], [*summary.get("old_calls", []), *self.removed_calls]
        )
        self.new = _Side(
            view["new"], [*summary.get("new_calls", []), *self.added_calls]
        )
        self.blocks: list[_Row] = sorted(
            (row for row in diff.get("blocks", []) if row["new"] is not None),
            key=lambda row: row["new"],
        )
        self.old_blocks = {row["new"]: row["old"] for row in self.blocks}
        self.added_blocks = {
            row["new"] for row in self.blocks if row["status"] == "added"
        }
        self.edits: dict[int, int | None] = {}
        for row in diff.get("insns", []):
            if row["new"] is not None:
                self.edits[row["new"]["rva"]] = (
                    row["old"]["rva"] if row["old"] else None
                )

    def fresh(self, instruction: _Insn) -> bool:
        return instruction.block in self.added_blocks or instruction.rva in self.edits


def _call_order(row: _Row) -> tuple[int, str]:
    return int(row["rva"]), str(row["target"])


def _register(operand: str) -> str | None:
    if operand in _X86_REGISTERS:
        return _X86_REGISTERS[operand]
    if re.fullmatch(r"r(?:[89]|1[0-5])[dwb]?", operand):
        return operand.rstrip("dwb")
    if re.fullmatch(r"[wx](?:[0-9]|[12][0-9]|30)", operand):
        return f"x{operand[1:]}"
    return None


def _integer(operand: str) -> int | None:
    operand = operand.lstrip("#$")
    try:
        if operand.endswith("h") and re.fullmatch(r"[+-]?[0-9a-f]+h", operand):
            return int(operand[:-1], 16)
        if re.fullmatch(r"[+-]?(?:0x[0-9a-f]+|[0-9]+)", operand):
            return int(operand, 16 if "0x" in operand else 10)
    except ValueError:
        return None
    return None


def _full_width(operand: str) -> bool:
    if not operand.startswith(("r", "x", "qword")):
        return False
    return (
        _register(operand) == operand or operand.startswith("qword") and "[" in operand
    )


def _zero_operand(instruction: _Insn) -> str | None:
    match instruction.operands:
        case (operand, _) if instruction.mnemonic in {"cbz", "cbnz"}:
            return operand
        case (first, second) if (
            instruction.mnemonic in {"test", "tst"} and first == second
        ):
            return first
        case (first, second) if instruction.mnemonic == "cmp":
            if _integer(second) == 0:
                return first
            if _integer(first) == 0:
                return second
    return None


def _conditional(instruction: _Insn) -> bool:
    mnemonic = instruction.mnemonic
    return (
        mnemonic in _RANGE_BRANCHES | _ZERO_BRANCHES
        or mnemonic in {"jo", "jno", "jc", "jnc", "b.vs", "b.vc"}
        or mnemonic.startswith("cmov")
        or mnemonic == "csel"
    )


def _writes_flags(instruction: _Insn) -> bool:
    if instruction.mnemonic not in _FLAG_WRITES:
        return False
    # AArch64 data-processing instructions only set flags in their S forms.
    return instruction.mnemonic in _ARM_FLAG_WRITES or not (
        instruction.operands and _ARM_REGISTER.fullmatch(instruction.operands[0])
    )


def _consumer(instructions: list[_Insn], index: int) -> _Insn | None:
    compare = instructions[index]
    if compare.mnemonic in {"cbz", "cbnz"}:
        return compare
    for instruction in instructions[index + 1 :]:
        if _conditional(instruction):
            return instruction
        if _writes_flags(instruction) or instruction.mnemonic in {
            "call",
            "bl",
            "blr",
        }:
            break
    return None


def _operand_categories(instruction: _Insn, call_result: bool) -> set[str]:
    categories = {"ret"} if call_result else set()
    for operand in instruction.operands:
        register = _register(operand)
        if _integer(operand) is not None or operand == "imm":
            categories.add("const")
        elif (
            "[" in operand
            and _FIELD_OFFSET.search(operand)
            and not re.search(r"\b(?:rsp|esp|rbp|ebp|sp|fp)\b", operand)
        ):
            categories.add("field")
        elif register in _X86_ARGS | _ARM_ARGS and not call_result:
            categories.add("arg")
    return categories


def _patterns(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(item for item in value if isinstance(item, str))
    return ()


def _matches(target: str, patterns: tuple[str, ...]) -> bool:
    unqualified = target.rsplit("!", 1)[-1]
    return any(
        fnmatchcase(target, pattern) or fnmatchcase(unqualified, pattern)
        for pattern in patterns
    )


def _error_value(instruction: _Insn) -> bool:
    if (
        instruction.mnemonic not in {"mov", "movq", "movl", "movn"}
        or len(instruction.operands) != 2
    ):
        return False
    operand, literal = instruction.operands
    value = _integer(literal)
    if _register(operand) not in {"rax", "x0"} or value is None:
        return False
    if instruction.mnemonic == "movn":
        value = ~value
    status = value & 0xFFFFFFFF
    return status >= 0x80000000 and value in (
        status,
        status - 0x100000000,
        status | 0xFFFFFFFF00000000,
    )


def _failure_path(side: _Side, target: int, kind: str) -> bool:
    visited = set()
    returns_error = False
    while target not in visited:
        visited.add(target)
        instructions = side.blocks.get(target, [])
        for instruction in instructions:
            target_name = (
                side.call_targets.get(instruction.rva, "").rsplit("!", 1)[-1].lower()
            )
            if kind in {"fastfail", "error_return"} and target_name in {
                "__fastfail",
                "__fastfail2",
            }:
                return True
            if kind == "abort" and target_name in {"abort", "_abort"}:
                return True
            if instruction.mnemonic in _RETURN_OPS:
                return kind == "error_return" and returns_error
            if instruction.mnemonic in {"call", "bl", "blr"}:
                returns_error = False
            if (
                instruction.mnemonic in _REGISTER_WRITES
                and instruction.operands
                and _register(instruction.operands[0]) in {"rax", "x0"}
            ):
                returns_error = _error_value(instruction)
        successors = {block for _, block in side.edges.get(target, [])}
        if len(successors) != 1:
            return False
        (target,) = successors
    return False


def _branch_failure(
    side: _Side, branch: _Insn, kind: str, comparison: str
) -> int | None:
    outgoing = sorted(
        (edge_kind, block)
        for edge_kind, block in side.edges.get(branch.block, [])
        if edge_kind in {"true", "false"}
    )
    has_local_arms = {label for label, _ in outgoing} == {"true", "false"}
    external_arm = any(
        part.startswith(("fn:", "imp:")) for part in branch.normalized.split()
    )
    if not has_local_arms and not external_arm:
        return None
    if comparison == "zero":
        failure_arm = "true" if branch.mnemonic in _EQUAL_BRANCHES else "false"
        outgoing = [(label, block) for label, block in outgoing if label == failure_arm]
    return next(
        (block for _, block in outgoing if _failure_path(side, block, kind)), None
    )


def _comparison(instruction: _Insn, branch: _Insn, comparison: str) -> bool:
    if comparison == "zero":
        operand = _zero_operand(instruction)
        return (
            operand is not None
            and _full_width(operand)
            and branch.mnemonic in _ZERO_BRANCHES
        )
    if comparison == "bounds":
        return (
            instruction.mnemonic == "cmp"
            and branch.mnemonic in _RANGE_BRANCHES
            and not any(_integer(operand) == 0 for operand in instruction.operands)
        )
    return instruction.mnemonic == "cmp" or _zero_operand(instruction) is not None


def _check_evidence(change: _Change, predicate: Predicate) -> list[_Evidence]:
    options = predicate.value if isinstance(predicate.value, dict) else {}
    comparison = options.get("comparison", "")
    failure = options.get("branches_to")
    categories = set(_patterns(options.get("compares_with")))
    result: list[_Evidence] = []
    for block in change.blocks:
        block_id = block["new"]
        if (
            block["status"] == "unchanged"
            or predicate.name == "added_block"
            and block["status"] != "added"
        ):
            continue
        if predicate.name == "added_block" and not options:
            result.append({"kind": "added_block", "block": block_id})
            continue
        rows = change.new.blocks.get(block_id, [])
        for index, instruction in enumerate(rows):
            if instruction.mnemonic not in {
                "cmp",
                "test",
                "tst",
                "cbz",
                "cbnz",
            } or not change.fresh(instruction):
                continue
            branch = _consumer(rows, index)
            if branch is None or not _comparison(instruction, branch, comparison):
                continue
            old_rva = change.edits.get(instruction.rva)
            old = change.old.instructions.get(old_rva) if old_rva is not None else None
            if old is not None and old.mnemonic in {
                "cmp",
                "test",
                "tst",
                "cbz",
                "cbnz",
            }:
                continue
            older = change.old.blocks.get(block["old"], [])
            if any(item.normalized == instruction.normalized for item in older):
                continue
            call_result = any(
                _register(operand) in {"rax", "x0"} for operand in instruction.operands
            ) and any(
                item.rva in change.new.calls.get(block_id, []) for item in rows[:index]
            )
            if categories and not categories & _operand_categories(
                instruction, call_result
            ):
                continue
            target = (
                _branch_failure(change.new, branch, failure, comparison)
                if isinstance(failure, str)
                else None
            )
            if failure is not None and target is None:
                continue
            result.append(instruction.evidence(predicate.name, branch_rva=branch.rva))
            if predicate.name == "check_added" and block_id in change.added_blocks:
                result.append(
                    instruction.evidence("added_block", branch_rva=branch.rva)
                )
            result.append(instruction.evidence("compare_operands"))
            if target is not None:
                result.append(
                    branch.evidence("branches_to", target_block=target, target=failure)
                )
    return result


def _call_evidence(
    side: _Side, site: _Row, kind: str, *, old: bool = False
) -> _Evidence:
    instruction = side.instructions.get(site["rva"])
    extra = {"target": site["target"], "side": "old" if old else "new"}
    if instruction is not None:
        return instruction.evidence(kind, **extra)
    return {"kind": kind, "rva": site["rva"], **extra}


def _previous_call_site(change: _Change, after: _Insn) -> int | None:
    if (old_rva := change.edits.get(after.rva)) is not None:
        return old_rva
    old_block = change.old_blocks.get(after.block)
    if old_block is None:
        return None
    old_calls = change.old.calls.get(old_block, [])
    new_calls = change.new.calls.get(after.block, [])
    if len(old_calls) != len(new_calls) or new_calls.count(after.rva) != 1:
        return None
    old_rva = old_calls[new_calls.index(after.rva)]
    return old_rva if old_calls.count(old_rva) == 1 else None


def _replaced_call(change: _Change, value: object) -> list[_Evidence]:
    if not isinstance(value, dict):
        return []
    old_counts = Counter(row["rva"] for row in change.removed_calls)
    new_counts = Counter(row["rva"] for row in change.added_calls)
    removed = {
        row["rva"]: row
        for row in change.removed_calls
        if old_counts[row["rva"]] == 1
        and _matches(row["target"], _patterns(value.get("from")))
    }
    candidates = []
    for current in change.added_calls:
        if new_counts[current["rva"]] != 1 or not _matches(
            current["target"], _patterns(value.get("to"))
        ):
            continue
        after = change.new.instructions.get(current["rva"])
        old_rva = _previous_call_site(change, after) if after is not None else None
        if after is not None and old_rva is not None and old_rva in removed:
            before = change.old.instructions.get(old_rva)
            if before is not None:
                candidates.append((removed[old_rva], before, current, after))
    paired_old_counts = Counter(before.rva for _, before, _, _ in candidates)
    return [
        after.evidence(
            "call_replaced",
            old_block=before.block,
            old_rva=before.rva,
            old_target=previous["target"],
            target=current["target"],
        )
        for previous, before, current, after in candidates
        if paired_old_counts[before.rva] == 1
    ]


def _checked_result(side: _Side, call: _Insn) -> tuple[_Insn, _Insn] | None:
    instructions = side.blocks[call.block]
    aliases = {"x0"} if call.mnemonic in {"bl", "blr"} else {"rax"}
    for index, instruction in enumerate(instructions):
        if instruction.rva <= call.rva:
            continue
        if instruction.rva in side.calls.get(call.block, []):
            break
        operand = _zero_operand(instruction)
        if operand is not None and _register(operand) in aliases:
            consumer = _consumer(instructions, index)
            if consumer is not None and (
                consumer.mnemonic
                in _ZERO_BRANCHES | {"cmove", "cmovz", "cmovne", "cmovnz"}
                or consumer.mnemonic == "csel"
                and consumer.operands[-1:] in {("eq",), ("ne",)}
            ):
                return instruction, consumer
        if instruction.mnemonic not in _REGISTER_WRITES or not instruction.operands:
            continue
        destination = _register(instruction.operands[0])
        if destination is not None:
            source = (
                _register(instruction.operands[1])
                if len(instruction.operands) == 2
                else None
            )
            if instruction.mnemonic in {"mov", "movq", "movl"} and source in aliases:
                aliases.add(destination)
            else:
                aliases.discard(destination)
        if not aliases:
            break
    return None


def _checked_calls(change: _Change, value: object) -> list[_Evidence]:
    patterns = _patterns(value.get("targets")) if isinstance(value, dict) else ()
    result: list[_Evidence] = []
    for site in change.added_calls:
        call = change.new.instructions.get(site["rva"])
        if call is None or not _matches(site["target"], patterns):
            continue
        if (check := _checked_result(change.new, call)) is not None and any(
            change.fresh(row) for row in check
        ):
            compare, branch = check
            result.append(
                call.evidence(
                    "checked_call_added",
                    target=site["target"],
                    check_rva=compare.rva,
                    branch_rva=branch.rva,
                )
            )
            result.append(compare.evidence("compare_operands"))
    return result


def _overflow_checks(change: _Change) -> list[_Evidence]:
    result: list[_Evidence] = []
    for rows in change.new.blocks.values():
        for index, arithmetic in enumerate(rows):
            if arithmetic.mnemonic not in {"add", "sub", "imul", "mul", "adds", "subs"}:
                continue
            branch = _consumer(rows, index)
            if (
                branch is not None
                and branch.mnemonic
                in {
                    "jo",
                    "jno",
                    "jc",
                    "jnc",
                    "jb",
                    "jae",
                    "b.vs",
                    "b.vc",
                    "b.cs",
                    "b.cc",
                }
                and (change.fresh(arithmetic) or change.fresh(branch))
            ):
                result.append(
                    arithmetic.evidence("overflow_check_added", branch_rva=branch.rva)
                )
    return result


def _reachable(side: _Side, first: int, source: int) -> set[int]:
    seen = {source}
    pending = [first]
    while pending:
        block = pending.pop()
        if block not in seen:
            seen.add(block)
            pending.extend(target for _, target in side.edges.get(block, []))
    return seen - {source}


def _has_both_paths(change: _Change, branch: _Insn) -> bool:
    edges = [
        (kind, block)
        for kind, block in change.new.edges.get(branch.block, [])
        if kind in {"true", "false"}
    ]
    if len(edges) != 2 or {kind for kind, _ in edges} != {"true", "false"}:
        return False
    outgoing = dict(edges)
    left, right = (
        _reachable(change.new, outgoing[direction], branch.block)
        for direction in ("true", "false")
    )
    unchanged = {row["new"] for row in change.blocks if row["status"] == "unchanged"}
    removed = {row["rva"] for row in change.removed_calls}
    added = {row["rva"] for row in change.added_calls}
    had_retained_calls = any(
        rva not in removed for calls in change.old.calls.values() for rva in calls
    )

    def retained(blocks: set[int]) -> bool:
        return (
            bool(blocks & unchanged)
            or had_retained_calls
            and any(
                rva not in added
                for block in blocks
                for rva in change.new.calls.get(block, [])
            )
        )

    def alternate(blocks: set[int]) -> bool:
        return any(
            instruction.rva in added
            or change.fresh(instruction)
            and instruction.mnemonic not in _RETURN_OPS | {"jmp", "b", "nop"}
            for block in blocks
            for instruction in change.new.blocks.get(block, [])
        )

    return (retained(left - right) and alternate(right - left)) or (
        retained(right - left) and alternate(left - right)
    )


def _feature_flags(change: _Change) -> list[_Evidence]:
    result = []
    for site in change.added_calls:
        call = change.new.instructions.get(site["rva"])
        if call is None:
            continue
        target = site["target"].rsplit("!", 1)[-1]
        if not _FEATURE_NAME.fullmatch(target) and not change.new.tagged_feature_call(
            call.block, target
        ):
            continue
        if (check := _checked_result(change.new, call)) is not None and _has_both_paths(
            change, check[1]
        ):
            result.append(
                call.evidence(
                    "feature_flag_added", target=site["target"], branch_rva=check[1].rva
                )
            )
    return result


def _condition_class(instruction: _Insn) -> str | None:
    mnemonic = instruction.mnemonic
    if mnemonic.startswith("j") and mnemonic != "jmp":
        condition = mnemonic[1:]
    elif mnemonic.startswith("cmov"):
        condition = mnemonic[4:]
    elif mnemonic.startswith("set"):
        condition = mnemonic[3:]
    elif mnemonic.startswith("b."):
        condition = mnemonic[2:]
    elif mnemonic in _CONDITIONAL_SELECTS and instruction.operands:
        condition = instruction.operands[-1]
    else:
        return None
    if condition in _SIGNED_CONDITIONS:
        return "signed"
    if condition in _UNSIGNED_CONDITIONS:
        return "unsigned"
    return None


def _extension_class(instruction: _Insn) -> str | None:
    if instruction.mnemonic in _SIGN_EXTENSIONS:
        return "sign"
    if instruction.mnemonic in _ZERO_EXTENSIONS:
        return "zero"
    return None


def _counterparts(
    change: _Change, classify: Callable[[_Insn], str | None]
) -> list[tuple[_Insn, _Insn]]:
    """Pair classified instructions that changed within matched blocks."""
    pairs: list[tuple[_Insn, _Insn]] = []
    for block in change.blocks:
        if block["status"] != "modified" or block["old"] is None:
            continue
        new_rows = [
            row for row in change.new.blocks.get(block["new"], []) if classify(row)
        ]
        old_rows = [
            row for row in change.old.blocks.get(block["old"], []) if classify(row)
        ]
        paired = False
        for row in new_rows:
            old_rva = change.edits.get(row.rva)
            before = change.old.instructions.get(old_rva) if old_rva else None
            if before is not None and before.block == block["old"] and classify(before):
                pairs.append((before, row))
                paired = True
        # Without an instruction-level pairing, compare the block's classified
        # instructions in order when both sides keep the same number of them.
        if not paired and new_rows and len(new_rows) == len(old_rows):
            pairs.extend(
                (before, row)
                for before, row in zip(old_rows, new_rows, strict=True)
                if change.fresh(row)
            )
    return pairs


def _kind_changed(
    change: _Change, value: object, classify: Callable[[_Insn], str | None], kind: str
) -> list[_Evidence]:
    if not isinstance(value, dict):
        return []
    return [
        after.evidence(
            kind,
            old_block=before.block,
            old_rva=before.rva,
            old_mnemonic=before.mnemonic,
            mnemonic=after.mnemonic,
        )
        for before, after in _counterparts(change, classify)
        if classify(before) == value.get("from") and classify(after) == value.get("to")
    ]


def _zero_store(instruction: _Insn, zeroed: set[str]) -> bool:
    match instruction.mnemonic, instruction.operands:
        case ("mov" | "movq" | "movl" | "and", (target, source)) if "[" in target:
            return _integer(source) == 0 or _register(source) in zeroed
        case ("str" | "stur", (source, target)) if "[" in target:
            return source in {"xzr", "wzr"} or _register(source) in zeroed
    return False


def _zeroes(instruction: _Insn) -> bool:
    operands = instruction.operands
    if instruction.mnemonic in {"xor", "eor", "sub"}:
        return len(operands) >= 2 and len(set(operands)) == 1
    return (
        instruction.mnemonic in {"mov", "movq", "movl", "movz"}
        and len(operands) == 2
        and _integer(operands[1]) == 0
    )


def _null_stores(change: _Change, value: object) -> list[_Evidence]:
    patterns = _patterns(value)
    result: list[_Evidence] = []
    for rva, target in sorted(change.new.call_targets.items()):
        call = change.new.instructions.get(rva)
        if (
            call is None
            or call.mnemonic not in _CALL_OPS
            or not _matches(target, patterns)
        ):
            continue
        block, start = call.block, rva
        zeroed: set[str] = set()
        visited: set[int] = set()
        while block not in visited:
            visited.add(block)
            store = None
            for instruction in change.new.blocks.get(block, []):
                if instruction.rva <= start:
                    continue
                if instruction.mnemonic in _CALL_OPS | _RETURN_OPS:
                    break
                if _zero_store(instruction, zeroed):
                    store = instruction
                    break
                if instruction.mnemonic in _REGISTER_WRITES | {"eor"} and (
                    instruction.operands
                ):
                    register = _register(instruction.operands[0])
                    if register is not None and _zeroes(instruction):
                        zeroed.add(register)
                    else:
                        zeroed.discard(register or "")
            else:
                successors = {target for _, target in change.new.edges.get(block, [])}
                if len(successors) == 1:
                    (block,) = successors
                    start = -1
                    continue
            if store is not None and change.fresh(store):
                result.append(
                    store.evidence(
                        "store_null_after_call", target=target, call_rva=call.rva
                    )
                )
            break
    return result


def _error_values(side: _Side, block: int, start: _Insn) -> bool:
    """Follow a register holding an error status until the function returns."""
    (register,) = start.operands[:1] or ("",)
    carriers = {_register(register)} - {None}
    visited: set[int] = set()
    after = start.rva
    while carriers and block not in visited:
        visited.add(block)
        for instruction in side.blocks.get(block, []):
            if instruction.rva <= after:
                continue
            operands = [_register(operand) for operand in instruction.operands]
            if instruction.mnemonic in _RETURN_OPS:
                return bool(carriers & {"rax", "x0"})
            if instruction.mnemonic in _CALL_OPS:
                carriers.clear()
                break
            if not operands:
                continue
            destination, sources = operands[0], operands[1:]
            if destination is None:
                continue
            selected = instruction.mnemonic.startswith("cmov") or (
                instruction.mnemonic in _CONDITIONAL_SELECTS
            )
            if instruction.mnemonic in {"mov", "movq", "movl"} or selected:
                if carriers.intersection(sources):
                    carriers.add(destination)
                elif not selected:
                    carriers.discard(destination)
            elif instruction.mnemonic in _REGISTER_WRITES:
                carriers.discard(destination)
        else:
            successors = {target for _, target in side.edges.get(block, [])}
            if len(successors) != 1:
                return False
            (block,) = successors
            after = -1
            continue
        break
    return False


def _status_instruction(instruction: _Insn) -> bool:
    if len(instruction.operands) != 2 or _register(instruction.operands[0]) is None:
        return False
    alias = _Insn(
        instruction.block,
        instruction.rva,
        instruction.mnemonic,
        instruction.normalized,
        ("rax", instruction.operands[1]),
    )
    return _error_value(alias)


def _removed_for_error(change: _Change, value: object) -> list[_Evidence]:
    if not isinstance(value, dict):
        return []
    patterns = _patterns(value.get("targets"))
    removed = [row for row in change.removed_calls if _matches(row["target"], patterns)]
    if not removed:
        return []
    kind = value.get("branches_to", "error_return")
    paths: list[_Evidence] = []
    for row in change.blocks:
        block = row["new"]
        if row["status"] == "unchanged":
            continue
        for instruction in change.new.blocks.get(block, []):
            if not change.fresh(instruction):
                continue
            if kind == "error_return" and _status_instruction(instruction):
                found = _error_values(change.new, block, instruction)
            elif instruction.mnemonic in _CALL_OPS:
                name = change.new.call_targets.get(instruction.rva, "")
                found = _failure_path_call(name, str(kind))
            else:
                found = False
            if found:
                paths.append(instruction.evidence("call_removed_for_error"))
    if not paths:
        return []
    return [
        _call_evidence(change.old, row, "call_removed_for_error", old=True)
        for row in removed
    ] + paths


def _failure_path_call(target: str, kind: str) -> bool:
    name = target.rsplit("!", 1)[-1].lower()
    if kind in {"fastfail", "error_return"}:
        return name in {"__fastfail", "__fastfail2"}
    return kind == "abort" and name in {"abort", "_abort"}


def _tagged_sites(side: _Side) -> dict[int, set[str]]:
    sites: dict[int, set[str]] = defaultdict(set)
    for row in side.tags:
        if row.get("tag") != "noise_site" or not isinstance(
            detail := row.get("detail"), str
        ):
            continue
        try:
            site = json.loads(detail)
        except (ValueError, RecursionError):
            continue
        if not isinstance(site, dict):
            continue
        rva, tag = site.get("rva"), site.get("tag")
        block = row.get("block_id")
        if (
            type(rva) is int
            and type(block) is int
            and isinstance(tag, str)
            and tag in _NOISE_SITE_TAGS
            and (instruction := side.instructions.get(rva)) is not None
            and instruction.block == block
        ):
            sites[rva].add(tag)
    return sites


def _attributed_noise(
    sides: dict[str, _Side], evidence: list[_Evidence], tags: set[str]
) -> bool:
    locations: set[tuple[str, int]] = set()
    for row in evidence:
        name = row.get("side", "new")
        block, rva = row.get("block"), row.get("rva")
        if (
            not isinstance(name, str)
            or name not in sides
            or type(block) is not int
            or type(rva) is not int
            or (instruction := sides[name].instructions.get(rva)) is None
            or instruction.block != block
        ):
            return False
        locations.add((name, rva))
        for field in ("check_rva", "branch_rva", "old_rva"):
            if field in row:
                secondary = row[field]
                if type(secondary) is not int:
                    return False
                locations.add(("old" if field == "old_rva" else name, secondary))

    classified = {name: _tagged_sites(side) for name, side in sides.items()}
    for name, rva in locations:
        labels = classified[name].get(rva)
        if not labels or "feature_flag" in labels or tags.isdisjoint(labels):
            return False
    return bool(locations)


def _is_noise(
    change: _Change, evidence: list[_Evidence], value: object, noise_sites: bool
) -> bool:
    tags = set(_patterns(value))
    sides = {"old": change.old, "new": change.new}
    if noise_sites or any(
        row.get("tag") == "noise_site" for side in sides.values() for row in side.tags
    ):
        return _attributed_noise(sides, evidence, tags)

    # Older views only store function- or block-level noise labels.
    locations = {
        (row.get("side", "new"), row["block"])
        for row in evidence
        if isinstance(row.get("block"), int)
    }
    if not locations:
        return False
    for side_name, block in locations:
        side = change.old if side_name == "old" else change.new
        local = {
            row["block_id"]
            for row in side.tags
            if row["tag"] in tags and row["block_id"] is not None
        }
        if block not in local and (
            local
            or not any(
                row["tag"] in tags and row["block_id"] is None for row in side.tags
            )
        ):
            return False
    return True


def _predicate(change: _Change, predicate: Predicate) -> list[_Evidence]:
    match predicate.name:
        case "added_block" | "check_added":
            return _check_evidence(change, predicate)
        case "calls_added" | "calls_removed":
            old = predicate.name == "calls_removed"
            side = change.old if old else change.new
            calls = change.removed_calls if old else change.added_calls
            return [
                _call_evidence(side, site, predicate.name, old=old)
                for site in calls
                if _matches(site["target"], _patterns(predicate.value))
            ]
        case "call_replaced":
            return _replaced_call(change, predicate.value)
        case "checked_call_added":
            return _checked_calls(change, predicate.value)
        case "overflow_check_added" if predicate.value is True:
            return _overflow_checks(change)
        case "feature_flag_added" if predicate.value is True:
            return _feature_flags(change)
        case "jcc_changed":
            return _kind_changed(
                change, predicate.value, _condition_class, "jcc_changed"
            )
        case "ext_changed":
            return _kind_changed(
                change, predicate.value, _extension_class, "ext_changed"
            )
        case "store_null_after_call":
            return _null_stores(change, predicate.value)
        case "call_removed_for_error":
            return _removed_for_error(change, predicate.value)
        case _:
            return []


def evaluate(
    rule: Rule, view: dict[str, Any], *, noise_sites: bool = False
) -> RuleHit | None:
    """Return stable localized evidence when all rule conditions hold."""
    diff = view.get("diff")
    if (
        not isinstance(diff, dict)
        or not diff.get("changed")
        or view.get("old") is None
        or view.get("new") is None
    ):
        return None
    change = _Change(view, diff)
    evidence: list[_Evidence] = []
    for predicate in rule.when:
        items = _predicate(change, predicate)
        if not items:
            return None
        for item in items:
            if item not in evidence:
                evidence.append(item)
    if not evidence or any(
        _is_noise(change, evidence, predicate.value, noise_sites)
        if predicate.name == "noise"
        else _predicate(change, predicate)
        for predicate in rule.unless
    ):
        return None
    return RuleHit(
        rule.id, 1.0, tuple(row for row in evidence if row["kind"] in rule.evidence)
    )
