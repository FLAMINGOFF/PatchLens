"""Generate deterministic, local-only cached PLX inputs for the performance benchmark."""

import argparse
import hashlib
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

_SCHEMA = Path(__file__).resolve().parents[2] / "schemas/plx-v1.sql"
_ENTRY = 0x1000
_STRIDE = 256
_OPS = (("mov", 0xB8), ("xor", 0x35), ("add", 0x05), ("and", 0x25), ("sub", 0x2D))


@dataclass(frozen=True, slots=True)
class _Instruction:
    mnemonic: str
    code: bytes
    operands: str = ""
    norm: str = ""
    immediate: int | None = None


def _entry(function_id: int) -> int:
    return _ENTRY + (function_id - 1) * _STRIDE


def _tape(function_id: int, block: int, updated: bool) -> list[_Instruction]:
    tape = []
    width = 3 + (function_id + block) % 3
    for index in range(width):
        mnemonic, opcode = _OPS[(function_id + block + index) % len(_OPS)]
        if block == 0 and index < 2:
            # Keep a distinct, stable fingerprint even for inferred names.
            value = 1 + (function_id // (1024**index)) % 1024
        else:
            value = 1 + (function_id * 13 + block * 7 + index * 3) % 1024
        if updated and function_id % 8 == 0 and block == 0 and index == 2:
            value += 1
        tape.append(
            _Instruction(
                mnemonic,
                bytes((opcode,)) + value.to_bytes(4, "little"),
                f"eax, 0x{value:x}",
                f"{mnemonic} eax 0x{value:x}",
                value,
            )
        )
    return tape


def _body(
    database: sqlite3.Connection, function_id: int, functions: int, updated: bool
) -> tuple[int, int, int]:
    first = _entry(function_id)
    block_count = 3 + function_id % 3
    branched = function_id % 8 != 4 and function_id % 3 == 0
    branched = branched or (updated and function_id % 8 == 4)
    tapes = [_tape(function_id, block, updated) for block in range(block_count)]
    tapes[1].append(_Instruction("call", b"\xe8\0\0\0\0"))
    tapes[-1].append(_Instruction("ret", b"\xc3", norm="ret"))
    if branched:
        tapes[0].append(_Instruction("test", b"\x85\xc0", "eax, eax", "test eax eax"))
        tapes[0].append(_Instruction("jz", b"\x0f\x84\0\0\0\0"))

    starts = [first]
    for tape in tapes:
        starts.append(starts[-1] + sum(len(insn.code) for insn in tape))
    assert starts[-1] <= first + _STRIDE
    first_block = (function_id - 1) * 5 + 1
    reach = max(functions // 8, 1) if function_id % 4 == 0 else 1
    callee = (function_id - 1 + reach) % functions + 1
    name = f"routine_{function_id:05d}"
    if function_id % 7 == 0:
        name = f"sub_{first:x}"
    database.execute(
        """INSERT INTO function
           (id, entry_rva, name, name_source, size, n_blocks, n_insns, flags)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            function_id,
            first,
            name,
            "inferred" if function_id % 7 == 0 else "dwarf",
            starts[-1] - first,
            block_count,
            sum(map(len, tapes)),
            64 if function_id % 29 == 0 else 0,
        ),
    )
    database.execute(
        "INSERT INTO function_chunk VALUES (?, ?, ?)",
        (function_id, first, starts[-1]),
    )
    edges = []
    for index, tape in enumerate(tapes):
        block_id = first_block + index
        rva = starts[index]
        database.execute(
            "INSERT INTO block VALUES (?, ?, ?, ?, ?, ?)",
            (
                block_id,
                function_id,
                rva,
                starts[index + 1],
                len(tape),
                1 if index == 0 else 2 if index + 1 == block_count else 0,
            ),
        )
        records = []
        references = []
        for sequence, insn in enumerate(tape):
            code, operands, norm = insn.code, insn.operands, insn.norm
            if insn.mnemonic == "call":
                target = _entry(callee)
                code = code[:1] + (target - rva - len(code)).to_bytes(
                    4, "little", signed=True
                )
                operands, norm = f"0x{target:x}", f"call fn:{callee}"
            if insn.mnemonic == "jz":
                target = starts[2]
                code = code[:2] + (target - rva - len(code)).to_bytes(
                    4, "little", signed=True
                )
                operands, norm = f"0x{target:x}", "jz bb:2"
            if insn.immediate is not None:
                references.append(
                    (function_id, block_id, rva, "const", f"0x{insn.immediate:x}")
                )
            records.append(
                (block_id, sequence, rva, code, insn.mnemonic, operands, norm)
            )
            rva += len(code)
        database.executemany("INSERT INTO insn VALUES (?, ?, ?, ?, ?, ?, ?)", records)
        database.executemany("INSERT INTO ref VALUES (?, ?, ?, ?, ?)", references)
        if index + 1 < block_count:
            edges.append(
                (
                    block_id,
                    block_id + 1,
                    "false" if index == 0 and branched else "fallthrough",
                )
            )
        if index == 0 and branched:
            edges.append((block_id, block_id + 2, "true"))
    database.executemany(
        "INSERT INTO edge (src_block, dst_block, kind) VALUES (?, ?, ?)", edges
    )
    return function_id, starts[2] - len(tapes[1][-1].code), callee


def _write_plx(path: Path, functions: int, *, updated: bool) -> None:
    with closing(sqlite3.connect(path)) as database:
        database.executescript(_SCHEMA.read_text(encoding="utf-8"))
        database.execute("PRAGMA foreign_keys = ON")
        with database:
            database.execute("BEGIN")
            side = "new" if updated else "old"
            digest = hashlib.sha256(
                f"patchlens-performance-v1:{functions}:{side}".encode()
            ).hexdigest()
            database.executemany(
                "INSERT INTO meta VALUES (?, ?)",
                (
                    ("schema_version", "1"),
                    ("backend", "synthetic"),
                    ("backend_version", "1"),
                    ("analysis_options", "{}"),
                    ("patchlens_version", "0.1.0"),
                    ("created_at", "2000-01-01T00:00:00Z"),
                ),
            )
            database.execute(
                """INSERT INTO program (sha256, file_name, file_size, format, arch,
                                         bits, endian, image_base, symbol_source)
                   VALUES (?, ?, ?, 'elf', 'x86_64', 64, 'le', 0, 'dwarf')""",
                (digest, f"synthetic-{side}.so", _entry(functions + 1)),
            )
            calls = [
                _body(database, function_id, functions, updated)
                for function_id in range(1, functions + 1)
            ]
            database.executemany(
                """INSERT INTO call (caller_id, site_index, site_rva, callee_id, kind)
                   VALUES (?, 0, ?, ?, 'direct')""",
                calls,
            )


def generate(output: Path, functions: int = 30_000) -> tuple[Path, Path]:
    """Create two fresh snapshots without compiling or storing binaries."""
    if not 2 <= functions <= ((1 << 31) - _ENTRY) // _STRIDE:
        raise ValueError("Function count must fit the synthetic address layout")
    output.mkdir(parents=True, exist_ok=True)
    old, new = output / "old.plx", output / "new.plx"
    lock = output / ".patchlens-performance.lock"
    with lock.open("x"):
        pass
    try:
        if any(path.exists() or path.is_symlink() for path in (old, new)):
            raise FileExistsError("Output already contains a performance PLX")
        with TemporaryDirectory(
            prefix=".patchlens-performance-", dir=output
        ) as directory:
            scratch = Path(directory)
            _write_plx(scratch / old.name, functions, updated=False)
            _write_plx(scratch / new.name, functions, updated=True)
            (scratch / old.name).rename(old)
            try:
                (scratch / new.name).rename(new)
            except BaseException:
                old.unlink()
                raise
    finally:
        lock.unlink()
    return old, new


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--functions", type=int, default=30_000)
    options = parser.parse_args()
    try:
        old, new = generate(options.out, options.functions)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))
    print(old)
    print(new)


if __name__ == "__main__":
    main()
