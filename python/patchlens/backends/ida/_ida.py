"""Read an open IDA database into PatchLens disassembly records.

Only the idalib worker processes import this module, after ``import idapro``.
Operands of x86, x86-64 and AArch64 code become expression trees with base,
index and displacement, so that stack slots and data references normalize as
in the Ghidra backend. Other operand kinds keep IDA's printed text.
"""

# ruff: noqa: N806 - IDA constants keep their SDK names
from collections.abc import Iterator
from typing import Any

from patchlens.backends import _model as m

_MASK64 = (1 << 64) - 1
_JUMPS = frozenset({"jmp", "b", "br"})
# IDA prints a near return as retn; Ghidra and the differ call it ret.
_X86_MNEMONICS = {"retn": "ret"}
_ARCHITECTURES = {
    ("metapc", 64): "x86-64",
    ("metapc", 32): "x86-32",
    ("arm", 64): "aarch64-64",
    ("arm", 32): "arm-32",
}


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class IdaReader:
    """Collect functions, imports and sections from the open database."""

    def __init__(self) -> None:
        import ida_bytes  # type: ignore[import-not-found]
        import ida_funcs  # type: ignore[import-not-found]
        import ida_gdl  # type: ignore[import-not-found]
        import ida_ida  # type: ignore[import-not-found]
        import ida_idp  # type: ignore[import-not-found]
        import ida_lines  # type: ignore[import-not-found]
        import ida_nalt  # type: ignore[import-not-found]
        import ida_name  # type: ignore[import-not-found]
        import ida_segment  # type: ignore[import-not-found]
        import ida_ua  # type: ignore[import-not-found]
        import ida_xref  # type: ignore[import-not-found]
        import idautils  # type: ignore[import-not-found]

        self.bytes: Any = ida_bytes
        self.funcs: Any = ida_funcs
        self.gdl: Any = ida_gdl
        self.idp: Any = ida_idp
        self.lines: Any = ida_lines
        self.nalt: Any = ida_nalt
        self.name: Any = ida_name
        self.segment: Any = ida_segment
        self.ua: Any = ida_ua
        self.xref: Any = ida_xref
        self.utils: Any = idautils
        self.bits = 64 if ida_ida.inf_is_64bit() else 32
        self.processor = str(ida_ida.inf_get_procname()).lower()
        self.imports: dict[int, m.Import] = {}

    @property
    def architecture(self) -> str:
        return _ARCHITECTURES.get(
            (self.processor, self.bits), f"{self.processor}-{self.bits}"
        )

    # Program ---------------------------------------------------------------

    def read(self, executable_name: str, executable_id: str) -> m.ModelBuilder:
        builder = m.ModelBuilder(self.architecture, executable_name, executable_id)
        for section in self.sections():
            builder.add_section(section)
        self.imports = {item.address: item for item in self.read_imports()}
        for item in self.imports.values():
            builder.add_import(item)
        for entry in self.utils.Functions():
            function = self.function(entry)
            if function is not None:
                builder.add_function(function)
        return builder

    def sections(self) -> Iterator[m.Section]:
        for start in self.utils.Segments():
            segment = self.segment.getseg(start)
            if segment is None:
                continue
            permissions = int(segment.perm)
            yield m.Section(
                int(segment.start_ea),
                int(segment.end_ea - segment.start_ea),
                readable=bool(permissions & self.segment.SEGPERM_READ),
                writable=bool(permissions & self.segment.SEGPERM_WRITE),
                executable=bool(permissions & self.segment.SEGPERM_EXEC),
            )

    def read_imports(self) -> list[m.Import]:
        found: list[m.Import] = []
        for module_index in range(self.nalt.get_import_module_qty()):
            module = self.nalt.get_import_module_name(module_index) or None

            def collect(ea: int, name: str | None, ordinal: int) -> bool:
                found.append(m.Import(int(ea), name or f"Ordinal_{ordinal}", module))
                return True

            self.nalt.enum_import_names(module_index, collect)
        return found

    # Functions -------------------------------------------------------------

    def _external(self, ea: int) -> bool:
        segment = self.segment.getseg(ea)
        return segment is not None and int(segment.type) in (
            self.segment.SEG_XTRN,
            self.segment.SEG_IMP,
        )

    def function_name(self, ea: int) -> str | None:
        if self.bytes.has_dummy_name(self.bytes.get_flags(ea)):
            return None
        return self.name.get_name(ea) or None

    def label(self, ea: int) -> str:
        """The name of a data address, unless IDA made it up."""
        if not self.bytes.is_mapped(ea):
            return ""
        flags = self.bytes.get_flags(ea)
        if (
            not self.bytes.has_name(flags)
            or self.bytes.has_dummy_name(flags)
            or self.bytes.has_auto_name(flags)
        ):
            return ""
        return str(self.name.get_name(ea) or "")

    def function(self, entry: int) -> m.Function | None:
        pfn = self.funcs.get_func(entry)
        if pfn is None or int(pfn.start_ea) != entry or self._external(entry):
            return None
        flags = int(pfn.flags)
        kind = (
            m.THUNK
            if flags & self.funcs.FUNC_THUNK
            else m.LIBRARY
            if flags & self.funcs.FUNC_LIB
            else m.NORMAL
        )
        chart = self.gdl.FlowChart(pfn, flags=self.gdl.FC_PREDS | self.gdl.FC_NOEXT)
        blocks: list[m.Block] = []
        edges: list[m.Edge] = []
        calls: list[int] = []
        for block in chart:
            start, end = int(block.start_ea), int(block.end_ea)
            if start >= end:
                continue
            insns = [self.insn(ea, pfn) for ea in self.heads(start, end)]
            if not insns:
                continue
            blocks.append(m.Block(start, tuple(insns)))
            for insn in insns:
                calls.extend(insn.call_targets)
            successors = [int(successor.start_ea) for successor in block.succs()]
            edges.extend(self.edges(start, insns[-1].address, successors))
        if kind == m.THUNK:
            # A thunk calls what it jumps to, such as an imported function.
            target = self.funcs.calc_thunk_func_target(pfn)
            address = int(target[0] if isinstance(target, (tuple, list)) else target)
            if address != self._badaddr:
                calls.append(address)
        if not blocks or all(block.start != entry for block in blocks):
            return None
        return m.Function(
            entry,
            self.function_name(entry),
            tuple(blocks),
            tuple(edges),
            kind,
            tuple(calls),
        )

    def heads(self, start: int, end: int) -> Iterator[int]:
        ea = start
        while ea != self._badaddr and ea < end:
            if self.bytes.is_code(self.bytes.get_flags(ea)):
                yield ea
            ea = self.bytes.next_head(ea, end)

    @property
    def _badaddr(self) -> int:
        return int(getattr(self.bytes, "BADADDR", _MASK64))

    def edges(self, block_start: int, last: int, successors: list[int]) -> list[m.Edge]:
        if self.nalt.get_switch_info(last) is not None and successors:
            return [m.Edge(block_start, target, m.SWITCH) for target in successors]
        if len(successors) == 2:
            jumps = {
                int(xref.to)
                for xref in self.utils.XrefsFrom(last, 0)
                if xref.iscode and int(xref.type) in (self.xref.fl_JN, self.xref.fl_JF)
            }
            taken = [target for target in successors if target in jumps]
            if len(taken) == 1:
                other = next(target for target in successors if target != taken[0])
                return [
                    m.Edge(block_start, taken[0], m.TRUE),
                    m.Edge(block_start, other, m.FALSE),
                ]
        return [m.Edge(block_start, target, m.JUMP) for target in successors]

    # Instructions ----------------------------------------------------------

    def insn(self, ea: int, pfn: Any) -> m.Insn:
        insn = self.ua.insn_t()
        size = self.ua.decode_insn(insn, ea)
        raw = bytes(self.bytes.get_bytes(ea, max(size, 1)) or b"\x00")
        mnemonic = str(self.ua.print_insn_mnem(ea) or "").lower() or "??"
        if self.processor == "metapc":
            mnemonic = _X86_MNEMONICS.get(mnemonic, mnemonic)
        operands: list[tuple[m.Expr, ...]] = []
        if size > 0:
            for number in range(int(getattr(self.ua, "UA_MAXOP", 8))):
                op = insn.ops[number]
                if int(op.type) == self.ua.o_void:
                    break
                operands.append(self.operand(ea, insn, op, number, mnemonic))
        targets: list[int] = []
        data: list[int] = []
        strings: list[str] = []
        is_call = size > 0 and bool(self.idp.is_call_insn(insn))
        for xref in self.utils.XrefsFrom(ea, 0):
            target, kind = int(xref.to), int(xref.type)
            if xref.iscode:
                if kind in (self.xref.fl_CN, self.xref.fl_CF):
                    targets.append(target)
                elif kind in (self.xref.fl_JN, self.xref.fl_JF):
                    callee = self.funcs.get_func(target)
                    leaves = (
                        callee is not None
                        and int(callee.start_ea) == target
                        and not self.funcs.func_contains(pfn, target)
                    )
                    if leaves or target in self.imports:
                        targets.append(target)
                continue
            data.append(target)
            # A call or jump through an import address table entry.
            if target in self.imports and (is_call or mnemonic in _JUMPS):
                targets.append(target)
            text = self.string(target)
            if text is not None:
                strings.append(text)
        return m.Insn(
            ea,
            raw[: max(size, 1)],
            mnemonic,
            tuple(operands),
            tuple(dict.fromkeys(targets)),
            tuple(dict.fromkeys(data)),
            tuple(dict.fromkeys(strings)),
        )

    def string(self, ea: int) -> str | None:
        if not self.bytes.is_strlit(self.bytes.get_flags(ea)):
            return None
        kind = self.nalt.get_str_type(ea)
        contents = self.bytes.get_strlit_contents(ea, -1, kind)
        if contents is None:
            return None
        return bytes(contents).decode("utf-8", errors="replace")

    # Operands --------------------------------------------------------------

    def printed(self, ea: int, number: int) -> str:
        return str(self.lines.tag_remove(self.ua.print_operand(ea, number) or ""))

    def register_name(self, number: int, width: int) -> str:
        return str(self.idp.get_reg_name(number, width) or f"r{number}")

    def operand(
        self, ea: int, insn: Any, op: Any, number: int, mnemonic: str
    ) -> tuple[m.Expr, ...]:
        printed = self.printed(ea, number)
        try:
            if self.processor == "metapc":
                return (self.x86(insn, op, printed, mnemonic),)
            if self.processor == "arm" and self.bits == 64:
                return (self.arm64(op, printed),)
        except (AttributeError, TypeError, ValueError):
            pass
        return (self.generic(op, printed),)

    def generic(self, op: Any, printed: str) -> m.Expr:
        ua = self.ua
        kind = int(op.type)
        if kind == ua.o_reg:
            return m.register(printed)
        if kind == ua.o_imm:
            return m.immediate(int(op.value), self._address_label(int(op.value)))
        if kind in (ua.o_near, ua.o_far):
            return m.immediate(int(op.addr))
        return m.text(printed)

    def _address_label(self, value: int) -> str:
        return self.label(value) if value else ""

    def _size(self, op: Any) -> int | None:
        size = int(self.ua.get_dtype_size(op.dtype))
        return size if size > 0 else None

    def x86(self, insn: Any, op: Any, printed: str, mnemonic: str) -> m.Expr:
        ua = self.ua
        kind = int(op.type)
        if kind not in (ua.o_mem, ua.o_phrase, ua.o_displ):
            return self.generic(op, printed)
        size = None if mnemonic == "lea" else self._size(op)
        segment_number = (int(op.specval) >> 16) & 0xFFFF
        segment = self.register_name(segment_number, 2) if segment_number else None
        segment = segment if segment in ("fs", "gs") else None
        width = 8 if self.bits == 64 else 4
        base: int | None
        index: int | None = None
        scale = 1
        if int(op.specflag1):
            # A SIB byte: base, index and scale, extended by the REX prefix.
            sib = int(op.specflag2)
            rex = int(insn.insnpref) if self.bits == 64 else 0
            base = (sib & 7) | (8 if rex & 1 else 0)
            index = ((sib >> 3) & 7) | (8 if rex & 2 else 0)
            scale = 1 << ((sib >> 6) & 3)
            if index == 4:
                index = None
            if kind == ua.o_mem:
                base = None
        else:
            base = None if kind == ua.o_mem else int(op.phrase)
        if kind == ua.o_mem and base is None and index is None:
            return m.memory(
                size=size,
                address=int(op.addr),
                label=self.label(int(op.addr)),
                segment=segment,
            )
        displacement = (
            _signed(int(op.addr), self.bits) if kind in (ua.o_displ, ua.o_mem) else 0
        )
        return m.memory(
            size=size,
            base=self.register_name(base, width) if base is not None else None,
            index=self.register_name(index, width) if index is not None else None,
            scale=scale,
            displacement=displacement,
            segment=segment,
        )

    def arm64(self, op: Any, printed: str) -> m.Expr:
        ua = self.ua
        kind = int(op.type)
        if kind == ua.o_mem:
            return m.memory(address=int(op.addr), label=self.label(int(op.addr)))
        if kind == ua.o_displ:
            return m.memory(
                base=self.register_name(int(op.reg), 8),
                displacement=_signed(int(op.addr), 64),
                separator=",",
            )
        if kind == ua.o_phrase:
            return m.memory(
                base=self.register_name(int(op.reg), 8),
                index=self.register_name(int(op.specflag1), 8),
                separator=",",
            )
        return self.generic(op, printed)
