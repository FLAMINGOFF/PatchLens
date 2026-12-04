import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing

import pytest
from patchlens._core import _PLX_V1_SQL
from patchlens.plx.tagger import tag_plx


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript(_PLX_V1_SQL)
        connection.execute(
            """INSERT INTO program (sha256, file_name, file_size, format, arch, bits,
                                    endian, image_base, symbol_source)
               VALUES (?, 'synthetic.so', 1, 'elf', 'x86_64', 64, 'le', 0, 'none')""",
            ("0" * 64,),
        )
        yield connection


def _function(
    db: sqlite3.Connection,
    function: int,
    name: str,
    *,
    demangled: str | None = None,
    flags: int = 0,
    count: int = 0,
) -> None:
    db.execute(
        """INSERT INTO function (id, entry_rva, name, name_source, demangled,
                                 size, n_blocks, n_insns, flags)
           VALUES (?, ?, ?, 'inferred', ?, ?, 0, ?, ?)""",
        (function, function * 0x100, name, demangled, count, count, flags),
    )


def _block(
    db: sqlite3.Connection,
    function: int,
    block: int,
    base: int,
    instructions: Sequence[tuple[str, str]],
) -> None:
    db.execute(
        """INSERT INTO block (id, function_id, start_rva, end_rva, n_insns)
           VALUES (?, ?, ?, ?, ?)""",
        (block, function, base, base + len(instructions), len(instructions)),
    )
    db.executemany(
        """INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm)
           VALUES (?, ?, ?, X'00', ?, ?, '')""",
        (
            (block, index, base + index, op, args)
            for index, (op, args) in enumerate(instructions)
        ),
    )


def _rows(db: sqlite3.Connection) -> list[tuple[int, int | None, str, str]]:
    return [
        (function, block, tag, detail)
        for function, block, tag, detail in db.execute(
            "SELECT function_id, block_id, tag, detail FROM tag ORDER BY function_id, block_id, tag, detail"
        )
    ]


def _sites(db: sqlite3.Connection) -> set[tuple[int, int | None, str, int]]:
    return {
        (fid, block, site["tag"], site["rva"])
        for fid, block, kind, detail in _rows(db)
        if kind == "noise_site"
        for site in (json.loads(detail),)
    }


def test_symbol_references_instructions_and_thunks_refresh_tags(
    db: sqlite3.Connection,
) -> None:
    _function(db, 1, "caller")
    _function(db, 2, "__stack_chk_fail.constprop.0")
    _function(db, 3, "wil_details_LocalTelemetry")
    _function(db, 4, "stub", demangled="sample::Feature_123__private_IsEnabledFast()")
    _function(db, 5, "thunk", flags=1)
    _function(db, 6, "not__stack_chk_fail")
    _function(db, 7, "Feature_fake__private_IsEnabled")
    _block(
        db,
        1,
        10,
        0x100,
        [("CALL", "target"), ("CALL", "guard"), ("LFENCE", ""), ("MFENCE", "")],
    )
    db.executemany(
        """INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind)
           VALUES (1, ?, ?, ?, ?, ?)""",
        [
            (0, 0x100, 2, None, "direct"),
            (1, 0x101, None, "sample!__imp___guard_dispatch_icall", "import"),
        ],
    )
    db.executemany(
        """INSERT INTO ref (function_id, block_id, insn_rva, kind, value)
           VALUES (1, 10, ?, ?, ?)""",
        [
            (0x101, "global", "__guard_check_icall_fptr"),
            (0x101, "global", "__guard_check_icall_fptr"),
            (0x102, "func_ptr", "sample!ReportUsageToService"),
            (0x103, "string", "__stack_chk_guard"),
        ],
    )
    db.execute(
        "INSERT INTO tag VALUES (6, NULL, 'cfg_incomplete', 'backend annotation')"
    )
    db.execute("INSERT INTO tag VALUES (1, 10, 'cfg_check', 'stale noise annotation')")

    tag_plx(db)
    first = _rows(db)
    tag_plx(db)
    assert _rows(db) == first
    assert [row for row in first if row[2] != "noise_site"] == [
        (1, None, "stack_cookie", "call: __stack_chk_fail"),
        (
            1,
            10,
            "cfg_check",
            "call: __guard_dispatch_icall, reference: __guard_check_icall_fptr",
        ),
        (1, 10, "spectre_fence", "instruction: lfence"),
        (1, 10, "stack_cookie", "call: __stack_chk_fail"),
        (1, 10, "wil_telemetry", "reference: reportusagetoservice"),
        (2, None, "stack_cookie", "symbol: __stack_chk_fail"),
        (3, None, "wil_telemetry", "symbol: wil_details_localtelemetry"),
        (4, None, "feature_flag", "symbol: feature_123__private_isenabledfast"),
        (5, None, "thunk", "function flag"),
        (6, None, "cfg_incomplete", "backend annotation"),
    ]
    assert _sites(db) == {
        (1, 10, "stack_cookie", 0x100),
        (1, 10, "cfg_check", 0x101),
        (1, 10, "spectre_fence", 0x102),
        (1, 10, "wil_telemetry", 0x102),
    }


@pytest.mark.parametrize(
    ("saved_slot", "checking_operand", "targets_failure", "tagged"),
    [
        ("0x18", "FS:[0x28]", True, True),
        ("0x10", "FS:[0x28]", True, False),
        ("0x18", "FS:[0x30]", True, False),
        ("0x18", "FS:[0x28]", False, False),
    ],
)
def test_stripped_tls_guard_needs_a_matching_check_and_failure_edge(
    db: sqlite3.Connection,
    saved_slot: str,
    checking_operand: str,
    targets_failure: bool,
    tagged: bool,
) -> None:
    _function(db, 1, "local_control")
    _function(db, 2, "inferred_handler", count=1)
    _block(
        db,
        1,
        10,
        0x100,
        [
            ("MOV", "RAX, qword ptr FS:[0x28]"),
            ("MOV", f"qword ptr [RSP + {saved_slot}], RAX"),
            ("ADD", "EDI, 1"),
            ("MOV", "RDX, qword ptr [RSP + 0x18]"),
            ("SUB", f"RDX, qword ptr {checking_operand}"),
            ("JNZ", "branch"),
        ],
    )
    _block(db, 1, 11, 0x110, [("RET", "")])
    _block(db, 1, 12, 0x120, [("CALL", "handler")])
    _block(db, 2, 20, 0x200, [("UD2", "")])
    db.execute("INSERT INTO call VALUES (1, 0, 0x120, 2, NULL, 'direct')")
    db.execute(
        "INSERT INTO edge (src_block, dst_block, kind) VALUES (10, ?, 'true')",
        (12 if targets_failure else 11,),
    )

    tag_plx(db)
    assert [row for row in _rows(db) if row[2] != "noise_site"] == (
        [
            (1, None, "stack_cookie", "verified guard instrumentation"),
            (1, 10, "stack_cookie", "guard save, guard verification"),
            (1, 12, "stack_cookie", "guard failure"),
        ]
        if tagged
        else []
    )
    assert _sites(db) == (
        {(1, 10, "stack_cookie", rva) for rva in (0x100, 0x101, 0x103, 0x104, 0x105)}
        | {(1, 12, "stack_cookie", 0x120)}
        if tagged
        else set()
    )


@pytest.mark.parametrize("same_global", [True, False])
def test_stripped_pe_guard_checks_the_same_global(
    db: sqlite3.Connection, same_global: bool
) -> None:
    db.execute("UPDATE program SET format = 'pe'")
    _function(db, 1, "local_control")
    _block(
        db,
        1,
        10,
        0x100,
        [
            ("MOV", "RAX, qword ptr [0x3000]"),
            ("XOR", "RAX, RSP"),
            ("MOV", "qword ptr [RSP + 0x30], RAX"),
            ("MOV", "RCX, qword ptr [RSP + 0x30]"),
            ("XOR", "RCX, RSP"),
            ("CMP", f"RCX, qword ptr [{0x3000 if same_global else 0x3020:#x}]"),
            ("JNZ", "branch"),
        ],
    )
    _block(db, 1, 11, 0x110, [("INT3", "")])
    db.execute("INSERT INTO edge (src_block, dst_block, kind) VALUES (10, 11, 'true')")
    db.executemany(
        "INSERT INTO ref VALUES (1, 10, ?, 'global', ?)",
        [(0x100, "DAT_3000"), (0x105, "DAT_3000" if same_global else "DAT_3020")],
    )

    tag_plx(db)
    assert bool(_rows(db)) == same_global


@pytest.mark.parametrize("overwrite_guard", [False, True])
def test_stripped_arm64_guard_checks_the_saved_register(
    db: sqlite3.Connection, overwrite_guard: bool
) -> None:
    db.execute("UPDATE program SET arch = 'aarch64'")
    _function(db, 1, "local_control")
    _function(db, 2, "inferred_handler", count=1)
    _block(
        db,
        1,
        10,
        0x100,
        [
            ("adrp", "x8, 0x1000"),
            ("ldr", "x8, [x8, #0x28]"),
            ("ldr", "x8, [x8]"),
            ("stur", "x8, [x29, #-0x8]"),
            ("mov", "x8, x0") if overwrite_guard else ("nop", ""),
            ("ldur", "x9, [x29, #-0x8]"),
            ("cmp", "x8, x9"),
            ("b.ne", "branch"),
        ],
    )
    _block(db, 1, 11, 0x110, [("bl", "handler")])
    _block(db, 2, 20, 0x200, [("brk", "0x1")])
    db.execute("INSERT INTO call VALUES (1, 0, 0x110, 2, NULL, 'direct')")
    db.execute("INSERT INTO edge (src_block, dst_block, kind) VALUES (10, 11, 'true')")
    db.executemany(
        "INSERT INTO ref VALUES (1, 10, ?, 'global', ?)",
        [(0x101, "PTR_DAT_1028"), (0x102, "DAT_2010")],
    )

    tag_plx(db)
    assert bool(_rows(db)) == (not overwrite_guard)
