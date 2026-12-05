"""Build a PLX from records and from a simulated IDA database."""

import hashlib
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from patchlens import _core
from patchlens.backends import _model as m
from patchlens.backends.binexport._import import write_export
from patchlens.backends.ida._ida import IdaReader

from tests.test_binexport_import import _BASE, _pe

# 0x1000 test ecx, ecx; jz 0x1007; xor eax, eax; ret
# 0x1007 mov eax, dword ptr [rbp - 0x14]; ret
# 0x1010 call 0x1000; mov eax, dword ptr [rax + rcx*4 + 8];
#        call qword ptr [rip + 0xfe1] (the import at 0x2000); ret
_CODE = bytes.fromhex(
    "85c9740331c0c38b45ecc3" + "90" * 5 + "e8ebffffff8b448808ff15e10f0000c3"
)


def _rows(plx: Path, query: str) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(plx)) as db:
        return db.execute(query).fetchall()


def write_plx(
    export: Any,
    tmp_path: Path,
    *,
    backend: str = "ida",
    ir_summaries: Mapping[int, tuple[str, Mapping[str, int]]] | None = None,
) -> Path:
    """Write the PLX of the tiny program next to its binary, tiny.dll."""
    image = _pe(_CODE)
    binary = tmp_path / "tiny.dll"
    binary.write_bytes(image)
    plx = tmp_path / "tiny.plx"
    result = write_export(
        export,
        plx,
        binary=binary,
        image=image,
        digest=hashlib.sha256(image).hexdigest(),
        backend=backend,
        backend_version="9.2",
        revision=1,
        options={"ida_version": "9.2"},
        meta={"project_cache_key": "4" * 64},
        ir_summaries=ir_summaries,
    )
    assert (result.image_base, result.image_base_source) == (_BASE, "binary")
    assert _core.validate_plx(str(plx)) == []
    return plx


_EXPECTED_INSNS = [
    (0x1000, "test", "ecx, ecx", "test ecx ecx"),
    (0x1002, "jz", "0x180001007", "jz bb:2"),
    (0x1004, "xor", "eax, eax", "xor eax eax"),
    (0x1006, "ret", "", "ret"),
    (0x1007, "mov", "eax, dword ptr [rbp + -0x14]", "mov eax dwordptr[ rbp + -0x14 ]"),
    (0x100A, "ret", "", "ret"),
    (0x1010, "call", "0x180001000", "call fn:1"),
    (
        0x1015,
        "mov",
        "eax, dword ptr [rax + rcx*0x4 + 0x8]",
        "mov eax dwordptr[ rax + rcx * 0x4 + 0x8 ]",
    ),
    (0x1019, "call", "qword ptr [0x180002000]", "call imp:KERNEL32!GetTickCount"),
    (0x101F, "ret", "", "ret"),
]


def _check(
    plx: Path,
    *,
    insns: list[tuple[int, str, str, str]] = _EXPECTED_INSNS,
    backend: str = "ida",
) -> None:
    assert _rows(
        plx, "SELECT id, entry_rva, name, n_blocks, n_insns FROM function"
    ) == [(1, 0x1000, None, 3, 6), (2, 0x1010, "tiny_entry", 1, 4)]
    assert (
        _rows(plx, "SELECT rva, mnemonic, operands, norm FROM insn ORDER BY rva")
        == insns
    )
    edges = _rows(
        plx,
        """SELECT s.start_rva, d.start_rva, kind FROM edge
           JOIN block AS s ON s.id = src_block JOIN block AS d ON d.id = dst_block
           ORDER BY 1, 2""",
    )
    assert edges == [(0x1000, 0x1004, "false"), (0x1000, 0x1007, "true")]
    assert _rows(
        plx, "SELECT site_rva, callee_id, callee_ext, kind FROM call ORDER BY 1"
    ) == [
        (0x1010, 1, None, "direct"),
        (0x1019, None, "KERNEL32!GetTickCount", "import"),
    ]
    assert _rows(plx, "SELECT value FROM meta WHERE key = 'backend'") == [(backend,)]


def records() -> Any:
    """The tiny program as the records a disassembler backend builds."""
    base = _BASE

    def insn(rva: int, size: int, mnemonic: str, *operands: m.Expr) -> m.Insn:
        start = rva - 0x1000
        return m.Insn(
            base + rva,
            _CODE[start : start + size],
            mnemonic,
            tuple((operand,) for operand in operands),
        )

    first = m.Function(
        base + 0x1000,
        None,
        (
            m.Block(
                base + 0x1000,
                (
                    insn(0x1000, 2, "test", m.register("ecx"), m.register("ecx")),
                    insn(0x1002, 2, "jz", m.immediate(base + 0x1007)),
                ),
            ),
            m.Block(
                base + 0x1004,
                (
                    insn(0x1004, 2, "xor", m.register("eax"), m.register("eax")),
                    insn(0x1006, 1, "ret"),
                ),
            ),
            m.Block(
                base + 0x1007,
                (
                    insn(
                        0x1007,
                        3,
                        "mov",
                        m.register("eax"),
                        m.memory(size=4, base="rbp", displacement=-0x14),
                    ),
                    insn(0x100A, 1, "ret"),
                ),
            ),
        ),
        (
            m.Edge(base + 0x1000, base + 0x1007, m.TRUE),
            m.Edge(base + 0x1000, base + 0x1004, m.FALSE),
        ),
    )
    call = insn(0x1010, 5, "call", m.immediate(base + 0x1000))
    indirect = insn(
        0x1019, 6, "call", m.memory(size=8, address=base + 0x2000, label="")
    )
    second = m.Function(
        base + 0x1010,
        "tiny_entry",
        (
            m.Block(
                base + 0x1010,
                (
                    m.Insn(
                        call.address,
                        call.raw,
                        call.mnemonic,
                        call.operands,
                        call_targets=(base + 0x1000,),
                    ),
                    insn(
                        0x1015,
                        4,
                        "mov",
                        m.register("eax"),
                        m.memory(
                            size=4, base="rax", index="rcx", scale=4, displacement=8
                        ),
                    ),
                    m.Insn(
                        indirect.address,
                        indirect.raw,
                        indirect.mnemonic,
                        indirect.operands,
                        call_targets=(base + 0x2000,),
                        data=(base + 0x2000,),
                    ),
                    insn(0x101F, 1, "ret"),
                ),
            ),
        ),
        calls=(base + 0x1000, base + 0x2000),
    )
    return m.build_export(
        architecture="x86-64",
        executable_name="tiny.dll",
        executable_id="",
        functions=[second, first],
        imports=[m.Import(base + 0x2000, "GetTickCount", "KERNEL32")],
        sections=[m.Section(base + 0x1000, 0x200, executable=True)],
    )


def test_records_project_like_a_binexport_file(tmp_path: Path) -> None:
    _check(write_plx(records(), tmp_path))


# A simulated idalib session over the same code -----------------------------

_REGISTERS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
_O_VOID, _O_REG, _O_MEM, _O_PHRASE, _O_DISPL, _O_IMM, _O_FAR, _O_NEAR = range(8)
_FL_CF, _FL_CN, _FL_JF, _FL_JN, _FL_F = 16, 17, 18, 19, 21
_DR_R = 3


@dataclass
class _Op:
    type: int = _O_VOID
    dtype: int = 2
    reg: int = 0
    addr: int = 0
    value: int = 0
    specflag1: int = 0
    specflag2: int = 0
    specval: int = 0

    @property
    def phrase(self) -> int:
        return self.reg


@dataclass
class _Insn:
    ea: int = 0
    insnpref: int = 0
    mnemonic: str = ""
    ops: list[_Op] = field(default_factory=lambda: [_Op() for _ in range(8)])


@dataclass(frozen=True)
class _Xref:
    to: int
    type: int
    iscode: bool


def _op(**fields: int) -> _Op:
    return _Op(**fields)


class _Block:
    def __init__(self, start: int, end: int, successors: list["_Block"]) -> None:
        self.start_ea, self.end_ea, self.successors = start, end, successors

    def succs(self) -> Iterator["_Block"]:
        return iter(self.successors)


class _Ida:
    """The parts of the IDA modules that the reader calls."""

    BADADDR = (1 << 64) - 1
    UA_MAXOP = 8
    o_void, o_reg, o_mem, o_phrase, o_displ, o_imm, o_far, o_near = range(8)
    fl_CF, fl_CN, fl_JF, fl_JN = _FL_CF, _FL_CN, _FL_JF, _FL_JN
    FUNC_LIB, FUNC_THUNK = 4, 0x80
    FC_PREDS, FC_NOEXT = 1, 2
    SEG_XTRN, SEG_IMP = 1, 4
    SEGPERM_EXEC, SEGPERM_WRITE, SEGPERM_READ = 1, 2, 4

    def __init__(self) -> None:
        b = _BASE
        dword, qword = 2, 7
        self.code: dict[int, tuple[int, str, list[_Op], list[str]]] = {
            b + 0x1000: (2, "test", [_op(type=_O_REG, reg=1)] * 2, ["ecx", "ecx"]),
            b + 0x1002: (2, "jz", [_op(type=_O_NEAR, addr=b + 0x1007)], ["loc"]),
            b + 0x1004: (2, "xor", [_op(type=_O_REG, reg=0)] * 2, ["eax", "eax"]),
            b + 0x1006: (1, "retn", [], []),
            b + 0x1007: (
                3,
                "mov",
                [
                    _op(type=_O_REG, reg=0),
                    _op(type=_O_DISPL, reg=5, addr=-0x14 & self.BADADDR, dtype=dword),
                ],
                ["eax", "[rbp+var_14]"],
            ),
            b + 0x100A: (1, "retn", [], []),
            b + 0x1010: (5, "call", [_op(type=_O_NEAR, addr=b + 0x1000)], ["sub"]),
            b + 0x1015: (
                4,
                "mov",
                [
                    _op(type=_O_REG, reg=0),
                    _op(
                        type=_O_DISPL,
                        reg=4,
                        addr=8,
                        specflag1=1,
                        specflag2=0x88,
                        dtype=dword,
                    ),
                ],
                ["eax", "[rax+rcx*4+8]"],
            ),
            b + 0x1019: (
                6,
                "call",
                [_op(type=_O_MEM, addr=b + 0x2000, dtype=qword)],
                ["cs:GetTickCount"],
            ),
            b + 0x101F: (1, "retn", [], []),
        }
        self.functions = {
            b + 0x1000: (b + 0x1000, b + 0x100B),
            b + 0x1010: (b + 0x1010, b + 0x1020),
        }
        returns = _Block(b + 0x1004, b + 0x1007, [])
        mov = _Block(b + 0x1007, b + 0x100B, [])
        self.charts = {
            b + 0x1000: [_Block(b + 0x1000, b + 0x1004, [returns, mov]), returns, mov],
            b + 0x1010: [_Block(b + 0x1010, b + 0x1020, [])],
        }
        self.xrefs = {
            b + 0x1000: [_Xref(b + 0x1002, _FL_F, True)],
            b + 0x1002: [
                _Xref(b + 0x1004, _FL_F, True),
                _Xref(b + 0x1007, _FL_JN, True),
            ],
            b + 0x1010: [
                _Xref(b + 0x1000, _FL_CN, True),
                _Xref(b + 0x1015, _FL_F, True),
            ],
            b + 0x1019: [
                _Xref(b + 0x2000, _DR_R, False),
                _Xref(b + 0x101F, _FL_F, True),
            ],
        }
        self.names = {
            b + 0x1010: "tiny_entry",
            b + 0x2000: "__imp_GetTickCount",
        }

    # ida_ida, idautils, ida_segment, ida_nalt -------------------------------

    def inf_is_64bit(self) -> bool:
        return True

    def inf_get_procname(self) -> str:
        return "metapc"

    def Segments(self) -> list[int]:  # noqa: N802 - idautils names
        return [_BASE + 0x1000]

    def getseg(self, ea: int) -> Any:
        if _BASE + 0x1000 <= ea < _BASE + 0x1200:
            return SimpleNamespace(
                start_ea=_BASE + 0x1000, end_ea=_BASE + 0x1200, perm=5, type=2
            )
        return None

    def Functions(self) -> list[int]:  # noqa: N802
        return list(self.functions)

    def XrefsFrom(self, ea: int, flags: int) -> list[_Xref]:  # noqa: N802
        assert flags == 0
        return self.xrefs.get(ea, [])

    def get_import_module_qty(self) -> int:
        return 1

    def get_import_module_name(self, index: int) -> str:
        return "KERNEL32"

    def enum_import_names(self, index: int, callback: Any) -> int:
        callback(_BASE + 0x2000, "GetTickCount", 0)
        return 1

    def get_switch_info(self, ea: int) -> None:
        return None

    def get_str_type(self, ea: int) -> int:
        return 0

    # ida_funcs, ida_gdl ----------------------------------------------------

    def get_func(self, ea: int) -> Any:
        for start, (low, high) in self.functions.items():
            if low <= ea < high:
                return SimpleNamespace(start_ea=start, flags=0, end_ea=high)
        return None

    def func_contains(self, pfn: Any, ea: int) -> bool:
        return bool(pfn.start_ea <= ea < pfn.end_ea)

    def FlowChart(self, pfn: Any, flags: int) -> list[_Block]:  # noqa: N802
        assert flags == self.FC_PREDS | self.FC_NOEXT
        return self.charts[pfn.start_ea]

    # ida_bytes, ida_name, ida_lines ----------------------------------------

    def get_flags(self, ea: int) -> int:
        return ea

    def is_code(self, flags: int) -> bool:
        return flags in self.code

    def is_mapped(self, ea: int) -> bool:
        return ea in self.names or self.getseg(ea) is not None

    def has_name(self, flags: int) -> bool:
        return flags in self.names

    def has_dummy_name(self, flags: int) -> bool:
        return flags in self.functions and flags not in self.names

    def has_auto_name(self, flags: int) -> bool:
        return False

    def is_strlit(self, flags: int) -> bool:
        return False

    def next_head(self, ea: int, end: int) -> int:
        following = [head for head in self.code if ea < head < end]
        return min(following) if following else self.BADADDR

    def get_bytes(self, ea: int, size: int) -> bytes:
        start = ea - _BASE - 0x1000
        return _CODE[start : start + size]

    def get_name(self, ea: int) -> str:
        return self.names.get(ea, f"sub_{ea:X}")

    def tag_remove(self, text: str) -> str:
        return text

    # ida_ua, ida_idp -------------------------------------------------------

    def insn_t(self) -> _Insn:
        return _Insn()

    def decode_insn(self, insn: _Insn, ea: int) -> int:
        size, mnemonic, operands, _ = self.code[ea]
        insn.ea, insn.mnemonic = ea, mnemonic
        for number, operand in enumerate(operands):
            insn.ops[number] = operand
        return size

    def print_insn_mnem(self, ea: int) -> str:
        return self.code[ea][1]

    def print_operand(self, ea: int, number: int) -> str:
        return self.code[ea][3][number]

    def get_dtype_size(self, dtype: int) -> int:
        return {0: 1, 1: 2, 2: 4, 7: 8}[dtype]

    def get_reg_name(self, number: int, width: int) -> str:
        name = _REGISTERS[number]
        return name if width == 8 else "e" + name[1:]

    def is_call_insn(self, insn: _Insn) -> bool:
        return insn.mnemonic == "call"


def test_reader_turns_an_ida_database_into_the_same_plx(tmp_path: Path) -> None:
    ida = _Ida()
    reader = object.__new__(IdaReader)
    for module in (
        "bytes",
        "funcs",
        "gdl",
        "idp",
        "lines",
        "nalt",
        "name",
        "segment",
        "ua",
        "xref",
        "utils",
    ):
        setattr(reader, module, ida)
    reader.bits, reader.processor, reader.imports = 64, "metapc", {}
    assert reader.architecture == "x86-64"
    _check(write_plx(reader.read("tiny.dll", "").build(), tmp_path))
