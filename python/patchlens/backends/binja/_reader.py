"""Read an analyzed Binary Ninja view into PatchLens disassembly records.

Only the Binary Ninja worker process imports this module, after analysis of
the view has finished. Functions, blocks and edges come from Binary Ninja's
control flow graphs, operands from its instruction tokens, and calls and data
from its cross references. Each function also gets a histogram of its Medium
Level IL operations, which the differ compares as Ghidra's P-code histogram.
"""

from collections import Counter
from collections.abc import Iterator
from typing import Any

from patchlens.backends import _model as m
from patchlens.backends.binja import _operands

IR_KIND = "mlil"
_ARCHITECTURES = {
    "x86_64": "x86-64",
    "x86": "x86-32",
    "aarch64": "aarch64-64",
    "armv7": "arm-32",
    "armv7eb": "arm-32",
    "thumb2": "arm-32",
    "thumb2eb": "arm-32",
}
# Binary Ninja prints a near return as retn; Ghidra and the differ call it ret.
_X86_MNEMONICS = {"retn": "ret"}
_CALLS = frozenset({"call", "bl", "blr", "blx", "blraa", "blraaz", "blrab", "blrabz"})
_JUMPS = frozenset({"jmp", "b", "br", "bx", "braa", "braaz", "brab", "brabz"})
_EDGES = {
    "TrueBranch": m.TRUE,
    "FalseBranch": m.FALSE,
    "UnconditionalBranch": m.JUMP,
    "IndirectBranch": m.SWITCH,
}
# Symbol types that name functions, best first.
_FUNCTION_NAMES = (
    "FunctionSymbol",
    "LibraryFunctionSymbol",
    "ImportedFunctionSymbol",
    "SymbolicFunctionSymbol",
)
_LABELS = frozenset(
    {"DataSymbol", "ImportedDataSymbol", "FunctionSymbol", "LibraryFunctionSymbol"}
)
# The namespaces Binary Ninja gives symbols that belong to no library.
_PLAIN_NAMESPACES = frozenset({"", "BNINTERNALNAMESPACE", "BNEXTERNALNAMESPACE"})


def _name(value: Any) -> str:
    """The name of an enumeration member, such as ``FunctionSymbol``."""
    return str(getattr(value, "name", value))


def _operation(instruction: Any) -> str:
    return _name(instruction.operation).removeprefix("MLIL_")


class BinjaReader:
    """Collect functions, imports, sections and IL summaries from a view."""

    def __init__(self, view: Any) -> None:
        self.view = view
        self.imports: dict[int, m.Import] = {}
        self.labels: dict[int, str] = {}
        self.names: dict[int, str] = {}
        self.kinds: dict[int, str] = {}
        self.entries: set[int] = set()
        self.ir: dict[int, tuple[str, dict[str, int]]] = {}
        arch = view.arch
        self.arch_name = _name(arch.name) if arch is not None else "unknown"

    @property
    def architecture(self) -> str:
        return _ARCHITECTURES.get(
            self.arch_name, f"{self.arch_name}-{int(self.view.address_size) * 8}"
        )

    @property
    def x86(self) -> bool:
        return self.architecture in ("x86-64", "x86-32")

    # Program ---------------------------------------------------------------

    def read(self, executable_name: str, executable_id: str) -> m.ModelBuilder:
        builder = m.ModelBuilder(self.architecture, executable_name, executable_id)
        for section in self.sections():
            builder.add_section(section)
        self.read_symbols()
        for item in self.imports.values():
            builder.add_import(item)
        functions: dict[int, Any] = {}
        for function in self.view.functions:
            # A second platform's function at the same address adds nothing.
            functions.setdefault(int(function.start), function)
        self.entries = set(functions)
        for entry in sorted(functions):
            record = self.function(functions[entry])
            if record is not None:
                builder.add_function(record)
        return builder

    def sections(self) -> Iterator[m.Section]:
        for segment in self.view.segments:
            start, end = int(segment.start), int(segment.end)
            if end <= start:
                continue
            yield m.Section(
                start,
                end - start,
                readable=bool(segment.readable),
                writable=bool(segment.writable),
                executable=bool(segment.executable),
            )

    def read_symbols(self) -> None:
        """Find imports, function names and data labels in the symbol table."""
        names: dict[int, tuple[int, str]] = {}
        for symbol in self.view.get_symbols():
            kind = _name(symbol.type)
            address = int(symbol.address)
            name = str(symbol.raw_name or "")
            if not name:
                continue
            if kind == "ImportAddressSymbol":
                if address not in self.imports:
                    self.imports[address] = m.Import(
                        address, self._import_name(name), self._module(symbol)
                    )
                continue
            if kind in _FUNCTION_NAMES:
                rank = _FUNCTION_NAMES.index(kind)
                if address not in names or rank < names[address][0]:
                    names[address] = (rank, name)
            if kind in _LABELS and address:
                self.labels.setdefault(address, name)
        self.names = {address: name for address, (_, name) in names.items()}
        self.kinds = {
            address: _FUNCTION_NAMES[rank] for address, (rank, _) in names.items()
        }

    def _import_name(self, name: str) -> str:
        # ELF imports can carry a symbol version, such as puts@GLIBC_2.2.5.
        if str(self.view.view_type) == "ELF" and "@" in name.lstrip("@"):
            head, _, _ = name.partition("@")
            return head or name
        return name

    @staticmethod
    def _module(symbol: Any) -> str | None:
        namespace = str(getattr(symbol, "namespace", "") or "")
        return None if namespace in _PLAIN_NAMESPACES else namespace

    def label(self, address: int) -> str:
        return self.labels.get(address & ((1 << 64) - 1), "")

    # Functions -------------------------------------------------------------

    def function(self, function: Any) -> m.Function | None:
        entry = int(function.start)
        blocks: list[m.Block] = []
        edges: list[m.Edge] = []
        calls: list[int] = []
        sources = sorted(function.basic_blocks, key=lambda block: int(block.start))
        ranges = [(int(block.start), int(block.end)) for block in sources]
        starts = {start for start, _ in ranges}
        for source in sources:
            block = self.block(function, source, ranges)
            if block is None:
                continue
            blocks.append(block)
            for insn in block.insns:
                calls.extend(insn.call_targets)
            for edge in source.outgoing_edges:
                kind = _EDGES.get(_name(edge.type))
                target = edge.target
                if kind is None or target is None:
                    continue
                if int(target.start) in starts:
                    edges.append(m.Edge(block.start, int(target.start), kind))
        if not blocks or all(block.start != entry for block in blocks):
            return None
        symbol_kind = self.kinds.get(entry)
        kind = (
            m.THUNK
            if symbol_kind == "ImportedFunctionSymbol" or self._thunk(function)
            else m.LIBRARY
            if symbol_kind == "LibraryFunctionSymbol"
            else m.NORMAL
        )
        summary = self.summary(function)
        if summary:
            self.ir[entry] = (IR_KIND, summary)
        return m.Function(
            entry,
            self.names.get(entry),
            tuple(blocks),
            tuple(dict.fromkeys(edges)),
            kind,
            tuple(dict.fromkeys(calls)),
        )

    @staticmethod
    def _thunk(function: Any) -> bool:
        try:
            return bool(function.is_thunk)
        except Exception:
            return False

    def summary(self, function: Any) -> dict[str, int]:
        """Count the Medium Level IL operations of a function."""
        try:
            il = function.mlil
            if il is None:
                return {}
            counts: Counter[str] = Counter()
            for instruction in il.instructions:
                counts.update(instruction.traverse(_operation))
        except Exception:
            # Binary Ninja skips IL for functions it gives up on.
            return {}
        return dict(counts)

    def block(
        self, function: Any, block: Any, ranges: list[tuple[int, int]]
    ) -> m.Block | None:
        address = int(block.start)
        insns: list[m.Insn] = []
        for tokens, size in block:
            size = int(size)
            if size <= 0:
                break
            insns.append(self.insn(function, address, tokens, size, ranges))
            address += size
        return m.Block(int(block.start), tuple(insns)) if insns else None

    # Instructions ----------------------------------------------------------

    def insn(
        self,
        function: Any,
        address: int,
        tokens: Any,
        size: int,
        ranges: list[tuple[int, int]],
    ) -> m.Insn:
        raw = bytes(self.view.read(address, size) or b"")[:size] or b"\x00"
        mnemonic, operands = _operands.instruction(tokens, self.label)
        mnemonic = mnemonic or "??"
        if self.x86:
            mnemonic = _X86_MNEMONICS.get(mnemonic, mnemonic)
        branch = mnemonic in _CALLS or mnemonic in _JUMPS
        targets: list[int] = []
        data: list[int] = []
        strings: list[str] = []
        callees = [int(callee) for callee in self.view.get_callees(address, function)]
        targets.extend(callees)
        for target in self.view.get_code_refs_from(address, function):
            target = int(target)
            if target in self.imports:
                # A call or jump through an import address table entry.
                data.append(target)
                if branch:
                    targets.append(target)
                continue
            if target in callees or any(start <= target < end for start, end in ranges):
                continue
            if target in self.entries and branch:
                # A jump that leaves the function, such as a tail call.
                targets.append(target)
                continue
            data.append(target)
            text = self.string(target)
            if text is not None:
                strings.append(text)
        return m.Insn(
            address,
            raw,
            mnemonic,
            operands,
            tuple(dict.fromkeys(targets)),
            tuple(dict.fromkeys(data)),
            tuple(dict.fromkeys(strings)),
        )

    def string(self, address: int) -> str | None:
        reference = self.view.get_string_at(address)
        if reference is None or int(reference.start) != address:
            return None
        return str(reference.value)
