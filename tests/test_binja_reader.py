"""Build a PLX from a simulated Binary Ninja view and its instruction tokens."""

import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from patchlens.backends import _model as m
from patchlens.backends.binja import _operands
from patchlens.backends.binja._reader import BinjaReader

from tests.test_binexport_import import _BASE
from tests.test_ida_reader import _CODE, _EXPECTED_INSNS, _check, write_plx


@dataclass(frozen=True)
class _Kind:
    name: str


@dataclass(frozen=True)
class _Token:
    type: _Kind
    text: str
    value: int = 0


def _t(kind: str, text: str = "", value: int = 0) -> _Token:
    return _Token(_Kind(kind + "Token"), text, value)


def _sep() -> _Token:
    return _t("OperandSeparator", ", ")


def _mnemonic(name: str) -> list[_Token]:
    return [_t("Instruction", name), _t("Text", " " * (7 - len(name)))]


def _reg(name: str) -> _Token:
    return _t("Register", name)


# x86-64 tokens as the BN_INTEL syntax prints them ---------------------------


def _x86_tokens() -> dict[int, list[_Token]]:
    b = _BASE
    return {
        b + 0x1000: [*_mnemonic("test"), _reg("ecx"), _sep(), _reg("ecx")],
        b + 0x1002: [
            *_mnemonic("je"),
            _t("CodeRelativeAddress", "0x180001007", b + 0x1007),
        ],
        b + 0x1004: [*_mnemonic("xor"), _reg("eax"), _sep(), _reg("eax")],
        b + 0x1006: _mnemonic("retn"),
        b + 0x1007: [
            *_mnemonic("mov"),
            _reg("eax"),
            _sep(),
            _t("BeginMemoryOperand"),
            _t("Keyword", "dword "),
            _t("Brace", "["),
            _reg("rbp"),
            _t("Operation", "-"),
            _t("Integer", "0x14", 0x14),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
        ],
        b + 0x100A: _mnemonic("retn"),
        b + 0x1010: [
            *_mnemonic("call"),
            _t("CodeRelativeAddress", "0x180001000", b + 0x1000),
        ],
        b + 0x1015: [
            *_mnemonic("mov"),
            _reg("eax"),
            _sep(),
            _t("BeginMemoryOperand"),
            _t("Keyword", "dword "),
            _t("Brace", "["),
            _reg("rax"),
            _t("Operation", "+"),
            _reg("rcx"),
            _t("Operation", "*"),
            _t("Integer", "4", 4),
            _t("Operation", "+"),
            _t("Integer", "0x8", 8),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
        ],
        b + 0x1019: [
            *_mnemonic("call"),
            _t("BeginMemoryOperand"),
            _t("Keyword", "qword "),
            _t("Brace", "["),
            _t("Keyword", "rel "),
            _t("CodeRelativeAddress", "0x180002000", b + 0x2000),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
        ],
        b + 0x101F: _mnemonic("retn"),
    }


# A simulated view over the tiny program --------------------------------------


@dataclass(frozen=True)
class _IL:
    operation: _Kind
    operands: tuple["_IL", ...] = ()

    def traverse(self, callback: Callable[["_IL"], Any]) -> Iterator[Any]:
        result = callback(self)
        if result is not None:
            yield result
        for operand in self.operands:
            yield from operand.traverse(callback)


def _il(name: str, *operands: _IL) -> _IL:
    return _IL(_Kind("MLIL_" + name), operands)


@dataclass(frozen=True)
class _Edge:
    type: _Kind
    target: Any


@dataclass
class _Block:
    view: "_View"
    start: int
    end: int
    outgoing_edges: list[_Edge] = field(default_factory=list)

    def __iter__(self) -> Iterator[tuple[list[_Token], int]]:
        heads = sorted(a for a in self.view.tokens if self.start <= a < self.end)
        for head, following in zip(heads, [*heads[1:], self.end], strict=True):
            yield self.view.tokens[head], following - head


@dataclass
class _Function:
    start: int
    basic_blocks: list[_Block]
    il: Any = None
    is_thunk: bool = False

    @property
    def mlil(self) -> Any:
        if self.il is None:
            raise RuntimeError("analysis was skipped")
        return self.il


@dataclass(frozen=True)
class _Symbol:
    type: _Kind
    address: int
    raw_name: str
    namespace: str = "BNINTERNALNAMESPACE"


class _View:
    view_type = "PE"
    address_size = 8
    arch = SimpleNamespace(name="x86_64")

    def __init__(self) -> None:
        b = _BASE
        self.tokens = _x86_tokens()
        self.segments = [
            SimpleNamespace(
                start=b + 0x1000,
                end=b + 0x1200,
                readable=True,
                writable=False,
                executable=True,
            )
        ]
        returns = _Block(self, b + 0x1004, b + 0x1007)
        mov = _Block(self, b + 0x1007, b + 0x100B)
        test = _Block(
            self,
            b + 0x1000,
            b + 0x1004,
            [
                _Edge(_Kind("TrueBranch"), mov),
                _Edge(_Kind("FalseBranch"), returns),
                _Edge(_Kind("UnresolvedBranch"), None),
            ],
        )
        first_il = SimpleNamespace(
            instructions=[
                _il("IF", _il("CMP_E", _il("VAR"), _il("CONST"))),
                _il("RET", _il("CONST")),
                _il("RET", _il("VAR")),
            ]
        )
        first = _Function(b + 0x1000, [mov, test, returns], first_il)
        second = _Function(b + 0x1010, [_Block(self, b + 0x1010, b + 0x1020)])
        # The same function again for a second platform adds nothing.
        self.functions = [second, first, _Function(b + 0x1000, [test])]
        self.symbols = [
            _Symbol(
                _Kind("ImportAddressSymbol"), b + 0x2000, "GetTickCount", "KERNEL32"
            ),
            _Symbol(
                _Kind("ExternalSymbol"), 0x10, "GetTickCount", "BNEXTERNALNAMESPACE"
            ),
            _Symbol(_Kind("FunctionSymbol"), b + 0x1010, "tiny_entry"),
            _Symbol(_Kind("DataSymbol"), b + 0x1010, "entry_data"),
            _Symbol(_Kind("DataSymbol"), 0, "__dos_header"),
        ]
        self.callees = {b + 0x1010: [b + 0x1000]}
        self.refs = {
            b + 0x1002: [b + 0x1007],
            b + 0x1010: [b + 0x1000],
            b + 0x1019: [b + 0x2000],
        }

    def get_symbols(self) -> list[_Symbol]:
        return self.symbols

    def get_callees(self, address: int, function: Any) -> list[int]:
        return self.callees.get(address, [])

    def get_code_refs_from(self, address: int, function: Any) -> list[int]:
        return self.refs.get(address, [])

    def get_string_at(self, address: int) -> None:
        return None

    def read(self, address: int, length: int) -> bytes:
        start = address - _BASE - 0x1000
        return _CODE[start : start + length]


# Binary Ninja spells jz as je.
_BINJA_INSNS = [
    (rva, "je", operands, "je bb:2")
    if mnemonic == "jz"
    else (rva, mnemonic, operands, norm)
    for rva, mnemonic, operands, norm in _EXPECTED_INSNS
]


def test_reader_turns_a_binja_view_into_the_same_plx(tmp_path: Path) -> None:
    reader = BinjaReader(_View())
    assert reader.architecture == "x86-64"
    export = reader.read("tiny.dll", "").build()
    plx = write_plx(export, tmp_path, backend="binja", ir_summaries=reader.ir)
    _check(plx, insns=_BINJA_INSNS, backend="binja")
    with closing(sqlite3.connect(plx)) as db:
        rows = db.execute(
            """SELECT f.entry_rva, i.ir_kind, i.op_hist FROM ir_summary AS i
               JOIN function AS f ON f.id = i.function_id"""
        ).fetchall()
    assert rows == [
        (0x1000, "mlil", '{"CMP_E":1,"CONST":2,"IF":1,"RET":2,"VAR":2}'),
    ]
    assert json.loads(rows[0][2])["RET"] == 2


def test_reader_reads_elf_imports_and_function_kinds() -> None:
    view = _View()
    view.view_type = "ELF"
    view.symbols = [
        _Symbol(_Kind("ImportAddressSymbol"), _BASE + 0x2000, "puts@GLIBC_2.2.5"),
        _Symbol(_Kind("ImportedFunctionSymbol"), _BASE + 0x1010, "puts"),
        _Symbol(_Kind("LibraryFunctionSymbol"), _BASE + 0x1000, "memcpy"),
    ]
    reader = BinjaReader(view)
    builder = reader.read("tiny", "")
    assert reader.imports == {_BASE + 0x2000: m.Import(_BASE + 0x2000, "puts", None)}
    functions = {function.entry: function for function in builder._functions}
    assert functions[_BASE + 0x1010].kind == m.THUNK
    assert functions[_BASE + 0x1010].name == "puts"
    assert functions[_BASE + 0x1000].kind == m.LIBRARY
    # Binary Ninja gave no IL for the second function.
    assert set(reader.ir) == {_BASE + 0x1000}
    assert reader.summary(SimpleNamespace(mlil=None)) == {}


def test_reader_names_unknown_architectures_by_width() -> None:
    view = _View()
    view.arch = SimpleNamespace(name="mips32")
    view.address_size = 4
    assert BinjaReader(view).architecture == "mips32-32"


# Operand tokens ------------------------------------------------------------


def _operand(*tokens: _Token, lea: bool = False) -> tuple[m.Expr, ...]:
    return _operands.operand(list(tokens), lea=lea)


def test_x86_memory_operands_keep_their_parts() -> None:
    lea = _operands.instruction(
        [
            *_mnemonic("lea"),
            _reg("rcx"),
            _sep(),
            _t("Brace", "["),
            _t("Keyword", "rel "),
            _t("CodeRelativeAddress", "0x180003000", 0x180003000),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
        ],
        lambda address: "table" if address == 0x180003000 else "",
    )
    assert lea == (
        "lea",
        (
            (m.register("rcx"),),
            (m.memory(address=0x180003000, label="table"),),
        ),
    )
    assert _operand(
        _t("BeginMemoryOperand"),
        _t("Keyword", "qword "),
        _reg("fs"),
        _t("Operation", ":"),
        _t("Brace", "["),
        _t("Integer", "0x28", 0x28),
        _t("EndMemoryOperand"),
        _t("Brace", "]"),
    ) == (m.memory(size=8, address=0x28, segment="fs"),)
    assert _operand(
        _t("BeginMemoryOperand"),
        _t("Keyword", "DWORD "),
        _t("Keyword", "PTR "),
        _t("Brace", "["),
        _reg("RSP"),
        _t("Operation", "+"),
        _t("Integer", "0x8", 8),
        _t("EndMemoryOperand"),
        _t("Brace", "]"),
    ) == (m.memory(size=4, base="rsp", displacement=8),)
    assert _operand(
        _t("BeginMemoryOperand"),
        _t("Keyword", "byte "),
        _t("Brace", "["),
        _t("PossibleAddress", "0x403000", 0x403000),
        _t("EndMemoryOperand"),
        _t("Brace", "]"),
    ) == (m.memory(size=1, address=0x403000),)


def test_aarch64_memory_operands_keep_their_parts() -> None:
    mnemonic, operands = _operands.instruction(
        [
            *_mnemonic("str"),
            _reg("x1"),
            _sep(),
            _t("Brace", "["),
            _t("BeginMemoryOperand"),
            _reg("sp"),
            _sep(),
            _t("Integer", "#-0x20", -0x20 & ((1 << 64) - 1)),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
            _t("Text", "!"),
        ]
    )
    assert mnemonic == "str"
    assert operands == (
        (m.register("x1"),),
        (m.memory(base="sp", displacement=-0x20, separator=","), m.text("!")),
    )
    assert _operand(
        _t("Brace", "["),
        _t("BeginMemoryOperand"),
        _reg("x1"),
        _sep(),
        _reg("x2"),
        _sep(),
        _t("Text", "lsl"),
        _t("Text", " "),
        _t("Integer", "#3", 3),
        _t("EndMemoryOperand"),
        _t("Brace", "]"),
    ) == (m.memory(base="x1", index="x2", scale=8, separator=","),)
    # A post-index immediate is an operand of its own.
    assert _operands.split(
        [
            *_mnemonic("ldr"),
            _reg("x0"),
            _sep(),
            _t("Brace", "["),
            _t("BeginMemoryOperand"),
            _reg("sp"),
            _t("EndMemoryOperand"),
            _t("Brace", "]"),
            _sep(),
            _t("Integer", "#0x10", 0x10),
        ]
    )[1][2] == [_t("Integer", "#0x10", 0x10)]


@pytest.mark.parametrize(
    ("tokens", "expected"),
    [
        ([_t("Text", "#"), _t("Integer", "0x10", 0x10)], m.immediate(0x10)),
        ([_t("PossibleAddress", "0x412000", 0x412000)], m.immediate(0x412000)),
        (
            [_reg("V0"), _t("Brace", "["), _t("Integer", "1", 1), _t("Brace", "]")],
            m.text("V0[1]"),
        ),
    ],
)
def test_other_operands(tokens: list[_Token], expected: m.Expr) -> None:
    assert _operand(*tokens) == (expected,)
