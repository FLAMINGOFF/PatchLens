"""Generate pairs of tiny, invented PLX snapshots for the documentation gallery."""

import argparse
import hashlib
import sqlite3
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.plx import create_plx


@dataclass(frozen=True)
class Instruction:
    mnemonic: str
    code: bytes
    operands: str = ""
    target: str | int | None = None
    string: str | None = None


@dataclass(frozen=True)
class Function:
    name: str
    blocks: tuple[tuple[Instruction, ...], ...]
    rva: int = 0x100
    name_source: str = "dwarf"


def _immediate(mnemonic: str, value: int) -> Instruction:
    opcode = {"mov": b"\xb8", "add": b"\x05", "sub": b"\x2d", "xor": b"\x35"}
    return Instruction(
        mnemonic, opcode[mnemonic] + value.to_bytes(4, "little"), f"eax {value}"
    )


def _call(name: str) -> Instruction:
    return Instruction("call", b"\xe8\0\0\0\0", target=name)


def _jz(index: int) -> Instruction:
    return Instruction("jz", b"\x0f\x84\0\0\0\0", target=index)


def _string(value: str) -> Instruction:
    # The synthetic string reference is at RVA 0x900.
    return Instruction(
        "lea", bytes.fromhex("488d05f9070000"), "rax 0x900", string=value
    )


_RET = Instruction("ret", b"\xc3")
_BASE = Function("sample_value", ((_immediate("mov", 4), _RET),))
_HELPER = Function("blue_value", ((_immediate("mov", 32), _RET),), 0x200)
_EXTRA = Function("green_value", ((_immediate("mov", 64), _RET),), 0x300)
_CONSTANT = replace(_BASE, blocks=((_immediate("mov", 5), _RET),))
_ADD = replace(_BASE, blocks=((_immediate("mov", 4), _immediate("add", 2), _RET),))
_SUB = replace(_ADD, blocks=((_immediate("mov", 4), _immediate("sub", 2), _RET),))
_ECX = replace(
    _BASE,
    blocks=((_immediate("mov", 4), Instruction("mov", b"\x89\xc1", "ecx eax"), _RET),),
)
_EDX = replace(
    _BASE,
    blocks=((_immediate("mov", 4), Instruction("mov", b"\x89\xc2", "edx eax"), _RET),),
)
_CALL_BLUE = replace(_BASE, blocks=((_call(_HELPER.name), _RET),))
_CALL_GREEN = replace(_BASE, blocks=((_call(_EXTRA.name), _RET),))
_BRANCH = replace(
    _BASE,
    blocks=(
        (
            Instruction("mov", b"\x89\xf8", "eax edi"),
            Instruction("test", b"\x85\xc0", "eax eax"),
            _jz(2),
        ),
        (_immediate("add", 2),),
        (_immediate("xor", 3),),
        (_RET,),
    ),
)
_RETARGET = replace(
    _BRANCH, blocks=((*_BRANCH.blocks[0][:-1], _jz(3)), *_BRANCH.blocks[1:])
)

Pair = tuple[tuple[Function, ...], tuple[Function, ...]]
CASES: dict[str, Pair] = {
    "constant-update": ((_BASE,), (_CONSTANT,)),
    "arithmetic-update": ((_ADD,), (_SUB,)),
    "instruction-insertion": ((_BASE,), (_ADD,)),
    "instruction-removal": ((_ADD,), (_BASE,)),
    "operand-update": ((_ECX,), (_EDX,)),
    "add-helper": ((_BASE,), (_BASE, _HELPER)),
    "remove-helper": ((_BASE, _HELPER), (_BASE,)),
    "rename-helper": (
        (replace(_HELPER, name_source="inferred"),),
        (replace(_HELPER, name="accent_value", name_source="inferred"),),
    ),
    "move-entry": ((_BASE,), (replace(_BASE, rva=0x180),)),
    "reorder-functions": (
        (_BASE, _HELPER),
        (replace(_HELPER, rva=0x100), replace(_BASE, rva=0x200)),
    ),
    "add-local-call": ((_BASE, _HELPER), (_CALL_BLUE, _HELPER)),
    "remove-local-call": ((_CALL_BLUE, _HELPER), (_BASE, _HELPER)),
    "retarget-local-call": (
        (_CALL_BLUE, _HELPER, _EXTRA),
        (_CALL_GREEN, _HELPER, _EXTRA),
    ),
    "introduce-branch": ((_ADD,), (_BRANCH,)),
    "remove-branch": ((_BRANCH,), (_ADD,)),
    "branch-retarget": ((_BRANCH,), (_RETARGET,)),
    "add-fallthrough-block": (
        (_BASE,),
        (replace(_ADD, blocks=((_ADD.blocks[0][0],), _ADD.blocks[0][1:])),),
    ),
    "string-update": (
        (replace(_BASE, blocks=((_string("swatch-blue"), _RET),)),),
        (replace(_BASE, blocks=((_string("swatch-green"), _RET),)),),
    ),
    "metadata-only": ((_BASE,), (_BASE,)),
    "unchanged": ((_BASE,), (_BASE,)),
}


def _block_addresses(function: Function) -> list[int]:
    addresses = [function.rva]
    for block in function.blocks:
        addresses.append(addresses[-1] + sum(len(insn.code) for insn in block))
    return addresses


def _write_body(
    db: sqlite3.Connection,
    function_id: int,
    function: Function,
    targets: dict[str, tuple[int, int]],
) -> None:
    addresses = _block_addresses(function)
    first_id = function_id * 8
    for index, instructions in enumerate(function.blocks):
        db.execute(
            "INSERT INTO block VALUES (?, ?, ?, ?, ?, ?)",
            (
                first_id + index,
                function_id,
                addresses[index],
                addresses[index + 1],
                len(instructions),
                (1 if index == 0 else 0) | (2 if instructions[-1] == _RET else 0),
            ),
        )

    call_index = 0
    for index, instructions in enumerate(function.blocks):
        block_id = first_id + index
        rva = addresses[index]
        for position, insn in enumerate(instructions):
            code = insn.code
            operands = insn.operands
            norm = f"{insn.mnemonic} {operands}".strip()
            if isinstance(insn.target, str):
                callee, destination = targets[insn.target]
                operands, norm = hex(destination), f"call fn:{callee}"
                db.execute(
                    "INSERT INTO call VALUES (?, ?, ?, ?, NULL, 'direct')",
                    (function_id, call_index, rva, callee),
                )
                call_index += 1
                code = code[:-4] + (destination - rva - len(code)).to_bytes(
                    4, "little", signed=True
                )
            elif isinstance(insn.target, int):
                destination = addresses[insn.target]
                operands, norm = hex(destination), f"jz bb:{insn.target}"
                code = code[:-4] + (destination - rva - len(code)).to_bytes(
                    4, "little", signed=True
                )
                db.executemany(
                    "INSERT INTO edge (src_block, dst_block, kind) VALUES (?, ?, ?)",
                    [
                        (block_id, first_id + insn.target, "true"),
                        (block_id, block_id + 1, "false"),
                    ],
                )
            if insn.string is not None:
                digest = hashlib.sha256(insn.string.encode()).hexdigest()[:16]
                norm = f"lea rax str:{digest}"
                db.execute(
                    "INSERT INTO ref VALUES (?, ?, ?, 'string', ?)",
                    (function_id, block_id, rva, insn.string),
                )
            db.execute(
                "INSERT INTO insn VALUES (?, ?, ?, ?, ?, ?, ?)",
                (block_id, position, rva, code, insn.mnemonic, operands, norm),
            )
            rva += len(code)
        if instructions[-1].target is None and instructions[-1] != _RET:
            db.execute(
                "INSERT INTO edge (src_block, dst_block, kind) VALUES (?, ?, 'fallthrough')",
                (block_id, block_id + 1),
            )


def _write(
    path: Path, case_id: str, side: str, functions: tuple[Function, ...]
) -> None:
    identity = case_id if case_id == "unchanged" else f"{case_id}:{side}"
    digest = hashlib.sha256(identity.encode()).hexdigest()
    version = None
    if case_id == "metadata-only":
        version = '{"version":"1.0"}' if side == "old" else '{"version":"1.1"}'
    entries = list(enumerate(functions, start=1))
    targets = {function.name: (fid, function.rva) for fid, function in entries}
    with create_plx(path) as db:
        db.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            [
                ("schema_version", "1"),
                ("backend", "synthetic"),
                ("backend_version", "1"),
                ("analysis_options", "{}"),
                ("patchlens_version", "0.1.0"),
                ("created_at", "2000-01-01T00:00:00Z"),
            ],
        )
        db.execute(
            "INSERT INTO program VALUES (?, ?, 4096, 'raw', 'x86_64', 64, 'le', 0, NULL, 'none', NULL, ?)",
            (digest, f"{case_id}.bin", version),
        )
        for fid, function in entries:
            end = _block_addresses(function)[-1]
            db.execute(
                "INSERT INTO function VALUES (?, ?, ?, ?, NULL, ?, ?, ?, 0)",
                (
                    fid,
                    function.rva,
                    function.name,
                    function.name_source,
                    end - function.rva,
                    len(function.blocks),
                    sum(len(block) for block in function.blocks),
                ),
            )
            db.execute(
                "INSERT INTO function_chunk VALUES (?, ?, ?)", (fid, function.rva, end)
            )
        for fid, function in entries:
            _write_body(db, fid, function, targets)


def generate(case_id: str, out: Path) -> tuple[Path, Path]:
    """Write deterministic old.plx and new.plx without replacing existing files."""
    functions = CASES[case_id]
    out.mkdir(parents=True, exist_ok=True)
    old, new = out / "old.plx", out / "new.plx"
    for destination in (old, new):
        if destination.exists():
            raise FileExistsError(destination)
    with TemporaryDirectory(dir=out, prefix=".patchlens-gallery-") as directory:
        staging = Path(directory)
        for destination, side, items in zip(
            (old, new), ("old", "new"), functions, strict=True
        ):
            _write(staging / destination.name, case_id, side, items)
        published: list[Path] = []
        try:
            for destination in (old, new):
                with destination.open("xb") as stream:
                    published.append(destination)
                    stream.write((staging / destination.name).read_bytes())
        except BaseException:
            for destination in published:
                destination.unlink()
            raise
    return old, new


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=CASES)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        generate(args.case, args.out)
    except OSError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
