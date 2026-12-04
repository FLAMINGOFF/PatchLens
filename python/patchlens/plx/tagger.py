"""Annotate compiler and runtime noise from structural PLX rows."""

import json
import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from itertools import groupby, pairwise

_STACK_HELPERS = {
    "__security_check_cookie",
    "__security_cookie",
    "__report_gsfailure",
    "__stack_chk_fail",
    "__stack_chk_fail_local",
    "__stack_chk_guard",
}
_CFG_HELPER = re.compile(
    r"_{1,2}guard_(?:check|dispatch)_(?:xfg_)?icall(?:_fptr|_nop)?"
)
_FEATURE_HELPER = re.compile(r"feature_[0-9]+__private_isenabled[\w.]*")
_CLONE_SUFFIX = re.compile(r"\.(?:isra|constprop|part|cold)(?:\.|$)")
_TLS_GUARD = re.compile(r"(?:qwordptr)?fs:(?:\[0x28\]|0x28)")
_X64_STACK = re.compile(r"(?:qwordptr)?\[(?:rsp|rbp)(?:[+-](?:0x[0-9a-f]+|[0-9]+))?\]")
_X64_REGISTER = re.compile(r"r(?:ax|bx|cx|dx|si|di|[89]|1[0-5])")
_ARM_STACK = re.compile(r"\[(?:sp|x29)(?:,#?-?(?:0x[0-9a-f]+|[0-9]+))?\]")
_ARM_REGISTER = re.compile(r"x[0-9]{1,2}")
_OPERAND_COMMA = re.compile(r",(?![^\[]*\])")
_MISMATCH_BRANCHES = {"jne", "jnz", "b.ne"}
_TAGS = (
    "cfg_check",
    "feature_flag",
    "spectre_fence",
    "stack_cookie",
    "thunk",
    "wil_telemetry",
    "noise_site",
)

_Tags = dict[tuple[int, int | None, str], set[str]]


@dataclass(frozen=True)
class _Insn:
    block: int
    rva: int
    op: str
    args: tuple[str, ...]


def _symbol_name(value: str) -> str:
    name = value.split("(", 1)[0].rsplit("!", 1)[-1].rsplit("::", 1)[-1].strip().lower()
    name = name.removeprefix("__imp_").removeprefix("j_")
    return _CLONE_SUFFIX.split(name, maxsplit=1)[0]


def _symbol_tag(name: str) -> str | None:
    if name in _STACK_HELPERS:
        return "stack_cookie"
    if _CFG_HELPER.fullmatch(name):
        return "cfg_check"
    if name.startswith("wil_details_") or name == "reportusagetoservice":
        return "wil_telemetry"
    if _FEATURE_HELPER.fullmatch(name):
        return "feature_flag"
    return None


def _add_symbols(
    tags: _Tags,
    function: int,
    block: int | None,
    source: str,
    *names: str | None,
    rva: int | None = None,
) -> None:
    for raw in names:
        if raw and (tag := _symbol_tag(_symbol_name(raw))) is not None:
            detail = f"{source}: {_symbol_name(raw)}"
            tags[function, block, tag].add(detail)
            if block is not None and rva is not None:
                _site(tags, function, block, tag, rva)
            if source == "call" and tag == "stack_cookie":
                tags[function, None, tag].add(detail)


def _site(tags: _Tags, function: int, block: int, tag: str, rva: int) -> None:
    tags[function, block, "noise_site"].add(
        json.dumps({"tag": tag, "rva": rva}, separators=(",", ":"), sort_keys=True)
    )


def _same_block(*instructions: _Insn) -> bool:
    return len({instruction.block for instruction in instructions}) == 1


def _elf_x64_save(trace: list[_Insn], branch: int) -> tuple[_Insn, ...] | None:
    if branch < 2:
        return None
    load, check, jump = trace[branch - 2 : branch + 1]
    if (
        not _same_block(load, check, jump)
        or load.op != "mov"
        or len(load.args) != 2
        or len(check.args) != 2
    ):
        return None
    register, operand = load.args
    if check.args[0] != register or not _X64_REGISTER.fullmatch(register):
        return None
    if check.op in {"cmp", "sub", "xor"} and _TLS_GUARD.fullmatch(check.args[1]):
        stack_slot = operand
    elif check.op == "cmp" and _TLS_GUARD.fullmatch(operand):
        stack_slot = check.args[1]
    else:
        return None
    if not _X64_STACK.fullmatch(stack_slot):
        return None

    for guard, save in pairwise(trace[: branch - 2]):
        if (
            _same_block(guard, save)
            and guard.op == save.op == "mov"
            and len(guard.args) == 2
            and _X64_REGISTER.fullmatch(guard.args[0])
            and _TLS_GUARD.fullmatch(guard.args[1])
            and save.args == (stack_slot, guard.args[0])
        ):
            return guard, save
    return None


def _pe_x64_save(
    trace: list[_Insn], branch: int, globals_at: dict[int, set[str]]
) -> tuple[_Insn, ...] | None:
    if branch < 3:
        return None
    load, mix, check, jump = trace[branch - 3 : branch + 1]
    if (
        not _same_block(load, mix, check, jump)
        or (load.op, mix.op, check.op) != ("mov", "xor", "cmp")
        or len(load.args) != 2
        or len(check.args) != 2
        or not (guard_refs := globals_at.get(check.rva))
    ):
        return None
    register, stack_slot = load.args
    if (
        not _X64_REGISTER.fullmatch(register)
        or not _X64_STACK.fullmatch(stack_slot)
        or mix.args != (register, "rsp")
        or register not in check.args
    ):
        return None

    prologue = trace[: branch - 3]
    for guard, encode, save in zip(prologue, prologue[1:], prologue[2:]):
        if (
            _same_block(guard, encode, save)
            and (guard.op, encode.op, save.op) == ("mov", "xor", "mov")
            and len(guard.args) == 2
            and _X64_REGISTER.fullmatch(guard.args[0])
            and encode.args == (guard.args[0], "rsp")
            and save.args == (stack_slot, guard.args[0])
            and bool(globals_at.get(guard.rva, set()) & guard_refs)
        ):
            return guard, encode, save
    return None


def _arm64_save(
    trace: list[_Insn], branch: int, globals_at: dict[int, set[str]]
) -> tuple[_Insn, ...] | None:
    if branch < 2:
        return None
    load, check, jump = trace[branch - 2 : branch + 1]
    if (
        not _same_block(load, check, jump)
        or load.op not in {"ldr", "ldur"}
        or check.op != "cmp"
        or len(load.args) != 2
        or len(check.args) != 2
    ):
        return None
    register, stack_slot = load.args
    if register not in check.args or not _ARM_STACK.fullmatch(stack_slot):
        return None
    expected_register = check.args[1] if check.args[0] == register else check.args[0]
    if (
        expected_register == register
        or not _ARM_REGISTER.fullmatch(register)
        or not _ARM_REGISTER.fullmatch(expected_register)
    ):
        return None

    prologue = trace[: branch - 2]
    for index, (guard, save) in enumerate(pairwise(prologue)):
        if (
            not _same_block(guard, save)
            or guard.op != "ldr"
            or guard.args != (expected_register, f"[{expected_register}]")
            or guard.rva not in globals_at
            or save.op not in {"str", "stur"}
            or save.args != (expected_register, stack_slot)
        ):
            continue
        pointer = next(
            (
                item
                for item in reversed(prologue[:index])
                if item.block == guard.block
                and item.op == "ldr"
                and len(item.args) == 2
                and item.args[0] == expected_register
                and item.args[1].startswith(f"[{expected_register},")
                and item.rva in globals_at
            ),
            None,
        )
        if pointer is None:
            continue
        if not any(
            item.args
            and item.args[0] == expected_register
            and not item.op.startswith("st")
            for item in prologue[index + 2 :]
        ):
            return pointer, guard, save
    return None


def _guard_tags(
    connection: sqlite3.Connection,
    tags: _Tags,
    platform: tuple[str, str],
    globals_by_function: dict[int, dict[int, set[str]]],
    failure_blocks: set[int],
    failure_sites: dict[int, set[int]],
) -> None:
    mismatch_targets = {
        source: destination
        for source, destination in connection.execute(
            "SELECT src_block, dst_block FROM edge WHERE kind = 'true' ORDER BY src_block, dst_block"
        )
        if destination in failure_blocks
    }
    if not mismatch_targets:
        return
    instructions = connection.execute(
        """SELECT b.function_id, b.id, i.rva, i.mnemonic, i.operands
           FROM block b JOIN insn i ON i.block_id = b.id
           ORDER BY b.function_id, i.rva, b.id"""
    )
    for function, rows in groupby(instructions, key=lambda row: row[0]):
        trace = [
            _Insn(
                block,
                rva,
                op.lower(),
                tuple(
                    "".join(operand.split())
                    for operand in _OPERAND_COMMA.split(operands.lower())
                )
                if operands
                else (),
            )
            for _, block, rva, op, operands in rows
        ]
        globals_at = globals_by_function.get(function, {})
        for index, instruction in enumerate(trace):
            if (
                instruction.op not in _MISMATCH_BRANCHES
                or instruction.block not in mismatch_targets
            ):
                continue
            if platform == ("x86_64", "elf"):
                save = _elf_x64_save(trace, index)
                verification_start = index - 2
            elif platform == ("x86_64", "pe"):
                save = _pe_x64_save(trace, index, globals_at)
                verification_start = index - 3
            else:
                save = _arm64_save(trace, index, globals_at)
                verification_start = index - 2
            if save is not None:
                failure = mismatch_targets[instruction.block]
                tags[function, None, "stack_cookie"].add(
                    "verified guard instrumentation"
                )
                tags[function, save[-1].block, "stack_cookie"].add("guard save")
                tags[function, instruction.block, "stack_cookie"].add(
                    "guard verification"
                )
                tags[function, failure, "stack_cookie"].add("guard failure")
                for site in (*save, *trace[verification_start : index + 1]):
                    _site(tags, function, site.block, "stack_cookie", site.rva)
                for rva in failure_sites.get(failure, ()):
                    _site(tags, function, failure, "stack_cookie", rva)


def tag_plx(connection: sqlite3.Connection) -> None:
    """Refresh deterministic noise annotations inside the caller's transaction."""
    tags: _Tags = defaultdict(set)
    platform = connection.execute("SELECT arch, format FROM program").fetchone()
    for function, name, demangled, flags in connection.execute(
        "SELECT id, name, demangled, flags FROM function"
    ):
        _add_symbols(tags, function, None, "symbol", name, demangled)
        if flags & 1:
            tags[function, None, "thunk"].add("function flag")

    failure_blocks: set[int] = set()
    failure_sites: dict[int, set[int]] = defaultdict(set)
    trap_helpers: set[int] = set()
    for function, block, rva, count, mnemonic in connection.execute(
        """SELECT b.function_id, b.id, i.rva, f.n_insns, lower(i.mnemonic)
           FROM insn i JOIN block b ON b.id = i.block_id
           JOIN function f ON f.id = b.function_id
           WHERE lower(i.mnemonic) IN ('ud2', 'brk', 'int3', 'lfence', 'csdb', 'sb')"""
    ):
        if mnemonic == "lfence" or (
            platform in (("aarch64", "elf"), ("aarch64", "pe"))
            and mnemonic in {"csdb", "sb"}
        ):
            tags[function, block, "spectre_fence"].add(f"instruction: {mnemonic}")
            _site(tags, function, block, "spectre_fence", rva)
        elif mnemonic in {"ud2", "brk", "int3"}:
            failure_blocks.add(block)
            failure_sites[block].add(rva)
            if count == 1 and mnemonic != "int3":
                trap_helpers.add(function)

    for function, block, rva, callee, external, target, demangled in connection.execute(
        """SELECT c.caller_id, b.id, c.site_rva, c.callee_id, c.callee_ext, f.name, f.demangled
           FROM call c JOIN block b ON b.function_id = c.caller_id
             AND c.site_rva >= b.start_rva AND c.site_rva < b.end_rva
           LEFT JOIN function f ON f.id = c.callee_id"""
    ):
        _add_symbols(
            tags, function, block, "call", external, target, demangled, rva=rva
        )
        if callee in trap_helpers:
            failure_sites[block].add(rva)
        if callee in trap_helpers or (function, block, "stack_cookie") in tags:
            failure_blocks.add(block)

    globals_by_function: dict[int, dict[int, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    for function, block, rva, kind, value in connection.execute(
        """SELECT function_id, block_id, insn_rva, kind, value FROM ref
           WHERE kind IN ('global', 'import', 'func_ptr')"""
    ):
        _add_symbols(tags, function, block, "reference", value, rva=rva)
        if kind == "global":
            globals_by_function[function][rva].add(value)

    if failure_blocks and platform in (
        ("x86_64", "elf"),
        ("x86_64", "pe"),
        ("aarch64", "elf"),
    ):
        _guard_tags(
            connection,
            tags,
            platform,
            globals_by_function,
            failure_blocks,
            failure_sites,
        )

    connection.executemany("DELETE FROM tag WHERE tag = ?", ((tag,) for tag in _TAGS))
    connection.executemany(
        "INSERT INTO tag (function_id, block_id, tag, detail) VALUES (?, ?, ?, ?)",
        (
            (function, block, tag, detail)
            for (function, block, tag), details in sorted(
                tags.items(), key=lambda item: (item[0][0], item[0][1] or 0, item[0][2])
            )
            for detail in (
                sorted(details) if tag == "noise_site" else [", ".join(sorted(details))]
            )
        ),
    )
