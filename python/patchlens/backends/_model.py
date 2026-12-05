"""Build the BinExport2 model from a disassembler's own API.

The IDA Pro and Binary Ninja backends read functions, blocks, instructions and
references in the disassembler and describe them with the records below.
`ModelBuilder` turns the records into the in-memory BinExport2 model, which the
BinExport import already projects into PLX with the Ghidra backend's
normalization. Addresses are the disassembler's own; the projection finds the
image base that gives the same RVAs as the Ghidra backend.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from patchlens.backends.binexport import _proto as pb

_MASK = (1 << 64) - 1

# Edge kinds, as BinExport names them.
TRUE, FALSE, JUMP, SWITCH = (
    pb.CONDITION_TRUE,
    pb.CONDITION_FALSE,
    pb.UNCONDITIONAL,
    pb.SWITCH,
)
# Function kinds.
NORMAL, LIBRARY, THUNK = pb.NORMAL, pb.LIBRARY, pb.THUNK


@dataclass(frozen=True, slots=True)
class Expr:
    """One node of an operand's expression tree."""

    kind: int
    symbol: str = ""
    value: int = 0
    children: tuple["Expr", ...] = ()


def register(name: str) -> Expr:
    return Expr(pb.REGISTER, name)


def immediate(value: int, label: str = "") -> Expr:
    """An integer; `label` is the symbol the disassembler shows for an address."""
    return Expr(pb.IMMEDIATE_INT, label, value & _MASK)


def text(value: str) -> Expr:
    """Operand text that has no finer structure, such as a register list."""
    return Expr(pb.SYMBOL, value)


def operator(symbol: str, *children: Expr) -> Expr:
    return Expr(pb.OPERATOR, symbol, children=children)


def memory(
    *,
    size: int | None = None,
    base: str | None = None,
    index: str | None = None,
    scale: int = 1,
    displacement: int = 0,
    address: int | None = None,
    label: str = "",
    segment: str | None = None,
    separator: str = "+",
) -> Expr:
    """A memory operand, rendered like ``dword ptr [RBP + -0x14]``.

    Give `address` for an absolute or PC-relative operand, otherwise a base or
    index register with a displacement. `separator` is ``,`` for AArch64.
    """
    terms: list[Expr] = []
    if address is not None:
        terms.append(immediate(address, label))
    else:
        if base is not None:
            terms.append(register(base))
        if index is not None:
            terms.append(
                operator("*", register(index), immediate(scale))
                if scale != 1
                else register(index)
            )
        if displacement or not terms:
            terms.append(immediate(displacement))
    inner = terms[0] if len(terms) == 1 else operator(separator, *terms)
    if segment is not None:
        inner = operator(":", register(segment), inner)
    node = Expr(pb.DEREFERENCE, "[", children=(inner,))
    return Expr(pb.SIZE_PREFIX, f"b{size}", children=(node,)) if size else node


@dataclass(frozen=True, slots=True)
class Insn:
    address: int
    raw: bytes
    mnemonic: str
    # One tuple of root expressions per operand.
    operands: tuple[tuple[Expr, ...], ...] = ()
    # Called functions or imports, and the function a jump leaves to.
    call_targets: tuple[int, ...] = ()
    # Addresses of data the instruction reads, writes or takes.
    data: tuple[int, ...] = ()
    # String literals among that data.
    strings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Block:
    start: int
    insns: tuple[Insn, ...]


@dataclass(frozen=True, slots=True)
class Edge:
    source: int
    target: int
    kind: int


@dataclass(frozen=True, slots=True)
class Function:
    entry: int
    name: str | None
    blocks: tuple[Block, ...]
    edges: tuple[Edge, ...] = ()
    kind: int = NORMAL
    # Function entries and import addresses this function calls or jumps to.
    calls: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class Import:
    address: int
    name: str
    module: str | None = None


@dataclass(frozen=True, slots=True)
class Section:
    address: int
    size: int
    readable: bool = True
    writable: bool = False
    executable: bool = False


@dataclass
class ModelBuilder:
    """Collect records and build one BinExport2 model."""

    architecture: str
    executable_name: str
    executable_id: str
    _export: pb.BinExport = field(init=False)
    _mnemonics: dict[str, int] = field(init=False, default_factory=dict)
    _expressions: dict[tuple[int, str, int, int | None], int] = field(
        init=False, default_factory=dict
    )
    _operands: dict[tuple[int, ...], int] = field(init=False, default_factory=dict)
    _strings: dict[str, int] = field(init=False, default_factory=dict)
    _modules: dict[str, int] = field(init=False, default_factory=dict)
    _blocks: dict[int, int] = field(init=False, default_factory=dict)
    _functions: list[Function] = field(init=False, default_factory=list)
    _imports: list[Import] = field(init=False, default_factory=list)

    def __post_init__(self) -> None:
        self._export = pb.BinExport(
            meta=pb.Meta(
                executable_name=self.executable_name,
                executable_id=self.executable_id,
                architecture_name=self.architecture,
            )
        )

    def add_section(self, section: Section) -> None:
        self._export.sections.append(
            pb.Section(
                section.address,
                section.size,
                section.readable,
                section.writable,
                section.executable,
            )
        )

    def add_import(self, item: Import) -> None:
        self._imports.append(item)

    def add_function(self, function: Function) -> None:
        if not function.blocks:
            raise ValueError(f"function {function.entry:#x} has no blocks")
        if all(block.start != function.entry for block in function.blocks):
            raise ValueError(f"function {function.entry:#x} has no entry block")
        self._functions.append(function)

    def build(self) -> pb.BinExport:
        export = self._export
        vertices: dict[int, int] = {}
        for function in sorted(self._functions, key=lambda item: item.entry):
            if function.entry in vertices:
                continue
            vertices[function.entry] = len(export.vertices)
            export.vertices.append(
                pb.Vertex(
                    address=function.entry,
                    type=function.kind,
                    mangled_name=function.name or "",
                )
            )
        for item in sorted(self._imports, key=lambda item: item.address):
            if item.address in vertices:
                continue
            vertices[item.address] = len(export.vertices)
            export.vertices.append(
                pb.Vertex(
                    address=item.address,
                    type=pb.IMPORTED,
                    mangled_name=item.name,
                    module_index=self._module(item.module),
                )
            )
        for function in self._functions:
            source = vertices[function.entry]
            for target in dict.fromkeys(function.calls):
                if target in vertices:
                    export.calls.append((source, vertices[target]))
            graph = pb.FlowGraph()
            by_start: dict[int, int] = {}
            for block in function.blocks:
                if block.start not in by_start:
                    by_start[block.start] = self._block(block)
                    graph.basic_blocks.append(by_start[block.start])
            graph.entry = by_start[function.entry]
            for edge in function.edges:
                if edge.source in by_start and edge.target in by_start:
                    graph.edges.append(
                        pb.Edge(by_start[edge.source], by_start[edge.target], edge.kind)
                    )
            export.flow_graphs.append(graph)
        return export

    # Pools -----------------------------------------------------------------

    def _module(self, name: str | None) -> int | None:
        if name is None:
            return None
        if name not in self._modules:
            self._modules[name] = len(self._export.modules)
            self._export.modules.append(name)
        return self._modules[name]

    def _block(self, block: Block) -> int:
        """Append the block's instructions once; blocks shared by functions repeat."""
        known = self._blocks.get(block.start)
        if known is not None:
            return known
        if not block.insns:
            raise ValueError(f"block {block.start:#x} has no instructions")
        export = self._export
        begin = len(export.instructions)
        for insn in block.insns:
            self._insn(insn)
        index = len(export.basic_blocks)
        export.basic_blocks.append([(begin, len(export.instructions))])
        self._blocks[block.start] = index
        return index

    def _insn(self, insn: Insn) -> None:
        export = self._export
        index = len(export.instructions)
        export.instructions.append(
            pb.Instruction(
                address=insn.address,
                call_targets=list(dict.fromkeys(insn.call_targets)),
                mnemonic_index=self._mnemonic(insn.mnemonic),
                operand_indices=[self._operand(roots) for roots in insn.operands],
                raw_bytes=insn.raw,
            )
        )
        for address in dict.fromkeys(insn.data):
            export.data_references.append(pb.DataReference(index, address))
        for value in dict.fromkeys(insn.strings):
            export.string_references.append(
                pb.Reference(instruction_index=index, string_index=self._string(value))
            )

    def _mnemonic(self, value: str) -> int:
        if value not in self._mnemonics:
            self._mnemonics[value] = len(self._export.mnemonics)
            self._export.mnemonics.append(value)
        return self._mnemonics[value]

    def _string(self, value: str) -> int:
        if value not in self._strings:
            self._strings[value] = len(self._export.strings)
            self._export.strings.append(value)
        return self._strings[value]

    def _operand(self, roots: Sequence[Expr]) -> int:
        indices: list[int] = []
        for root in roots:
            self._expression(root, None, indices)
        key = tuple(indices)
        if key not in self._operands:
            self._operands[key] = len(self._export.operands)
            self._export.operands.append(list(key))
        return self._operands[key]

    def _expression(self, node: Expr, parent: int | None, out: list[int]) -> None:
        # Expressions are shared by identity and parent, as in BinExport files.
        key = (node.kind, node.symbol, node.value, parent)
        index = self._expressions.get(key)
        if index is None:
            index = len(self._export.expressions)
            self._expressions[key] = index
            self._export.expressions.append(
                pb.Expression(node.kind, node.symbol, node.value, parent)
            )
        out.append(index)
        for child in node.children:
            self._expression(child, index, out)


def build_export(
    *,
    architecture: str,
    executable_name: str,
    executable_id: str,
    functions: Iterable[Function],
    imports: Iterable[Import] = (),
    sections: Iterable[Section] = (),
) -> pb.BinExport:
    """Build a BinExport2 model from complete record lists."""
    builder = ModelBuilder(architecture, executable_name, executable_id)
    for section in sections:
        builder.add_section(section)
    for item in imports:
        builder.add_import(item)
    for function in functions:
        builder.add_function(function)
    return builder.build()
