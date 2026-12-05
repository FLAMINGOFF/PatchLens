"""Project a BinExport2 file into the structural PLX v1 tables.

BinExport records disassembly but no decompiler output, so the PLX has no
pseudocode and comparisons fall back to assembly-level differences.
"""

import hashlib
import json
import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from patchlens import _core
from patchlens.backends.binexport import _proto as pb
from patchlens.backends.binexport._layout import BinaryLayout, code_bytes, read_layout
from patchlens.plx.tagger import tag_plx

STRUCTURAL_IMPORT_REVISION = 1

Operand = tuple[str, int, str]

_HEX_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_SIZE_PREFIXES = {
    "b1": "byte ptr",
    "b2": "word ptr",
    "b4": "dword ptr",
    "b8": "qword ptr",
    "b10": "tword ptr",
    "b16": "xmmword ptr",
    "b32": "ymmword ptr",
    "b64": "zmmword ptr",
}
_SEPARATORS = {"+": " + ", ",": ", ", "*": "*", ":": ":"}
# AArch64 code keeps x29 as the frame pointer, while x86 compilers reuse rbp.
_STACK_REGISTERS = {"rsp", "esp", "sp", "wsp", "x29", "fp"}
_PC_RELATIVE = {"adr", "adrp"}
# Labels that disassemblers derive from an address or a data type. Like the
# Ghidra backend, operands name a global only by an imported or user symbol.
_DEFAULT_LABEL = re.compile(
    r"(?:DAT|LAB|FUN|SUB|EXT|OFF|PTR|UNK|BYTE|WORD|DWORD|QWORD|FLOAT|DOUBLE|"
    r"STRUCT|UNION|ARRAY|s|u|unicode|switchD|caseD|thunk|byte|word|dword|qword|"
    r"xmmword|ymmword|tbyte|off|unk|asc|stru|loc|sub|flt|dbl|data)_",
)
_CALLS = {"call", "callq", "callf", "bl", "blr", "blx", "blraa", "blrab", "jal", "jalr"}
_CALLS_PREFIXES = ("bctrl", "bcl")
_RETURNS = {"ret", "retn", "retf", "retq", "iret", "iretd", "iretq", "retaa", "retab"}
_UNCONDITIONAL = {"jmp", "jmpq", "b", "br", "j", "bx", "braa", "brab"}
# Ghidra's known non-returning functions (Features/Base/data/*FunctionsThatDoNotReturn).
# Like Ghidra, compare names without their leading underscores.
_NO_RETURN = {
    "elf": frozenset(
        """
        exit cexit c_exit abort reboot longjmp longjmp_chk siglongjmp panic
        stack_chk_fail cxa_throw cxa_terminate cxa_call_unexpected cxa_bad_cast
        Unwind_Resume assert_fail assert_rtn fortify_fail ZSt9terminatev
        ZN10__cxxabiv111__terminateEPFvvE pthread_exit
        """.split()
    ),
    "pe": frozenset(
        """
        abort CxxThrowException CxxThrowException@8 CxxFrameHandler3
        crtExitProcess ExitProcess ExitThread exit ExRaiseAccessViolation
        ExRaiseDatatypeMisalignment ExRaiseStatus FreeLibraryAndExitThread
        invalid_parameter_noinfo_noreturn invoke_watson KeBugCheck KeBugCheckEx
        longjmp quick_exit RpcRaiseException terminate raise_securityfailure
        report_rangecheckfailure
        ?_Xregex_error@std@@YAXW4error_type@regex_constant@1@@Z
        ?_Xbad_alloc@std@@YAXXZ ?_Xlength_error@std@@YAXPBD@Z
        ?_Xout_of_range@std@@YAXPBD@Z ?_Xbad_function_call@std@@YAXXZ
        ?terminate@@YAXXZ
        """.split()
    ),
}
_ARCHITECTURES = {
    "x86-64": ("x86_64", 64),
    "x86-32": ("x86", 32),
    "aarch64-64": ("aarch64", 64),
    "arm-64": ("aarch64", 64),
    "arm-32": ("arm", 32),
}
_LITTLE_ENDIAN = {"x86", "x86_64", "aarch64", "arm", "riscv"}
_PE_SUFFIXES = {".exe", ".dll", ".sys", ".efi", ".ocx", ".cpl", ".scr", ".drv"}
_ELF_SUFFIX = re.compile(r"\.(?:so(?:\.[0-9]+)*|ko|elf)$", re.IGNORECASE)
_ALIGNMENT_SAMPLE = 256
_PATTERN_BYTES = 32
_ALIGNMENT_AGREEMENT = 0.9


class BinExportInputError(ValueError):
    """The BinExport file or its binary cannot be imported."""


class _Auto:
    """Infer the source of function names from the binary's debug data."""


_AUTO = _Auto()


@dataclass
class _Node:
    index: int
    expression: pb.Expression
    children: list["_Node"] = field(default_factory=list)


@dataclass(frozen=True)
class _Call:
    kind: str
    callee_id: int | None = None
    external: str | None = None
    # A jump that ends the function in place of a call and a return.
    forwarded: bool = False
    # The callee is a known non-returning function.
    no_return: bool = False


@dataclass
class _Block:
    id: int
    start: int
    end: int
    instructions: list[int]
    flags: int = 0


@dataclass
class _Function:
    id: int
    entry: int
    vertex: pb.Vertex | None
    graph: pb.FlowGraph
    blocks: list[_Block] = field(default_factory=list)
    by_index: dict[int, _Block] = field(default_factory=dict)


@dataclass(frozen=True)
class ImportResult:
    """Facts about one imported BinExport file."""

    image_base: int
    image_base_source: str
    binary: Path | None


def _signed(value: int) -> int:
    return value - (1 << 64) if value >= 1 << 63 else value


def _name(vertex: pb.Vertex | None) -> str | None:
    if vertex is None:
        return None
    return vertex.mangled_name or vertex.demangled_name or None


class _Importer:
    def __init__(
        self, export: pb.BinExport, layout: BinaryLayout | None, image: bytes
    ) -> None:
        self.export = export
        self.layout = layout
        self.format = layout.format if layout is not None else "raw"
        self.image = image
        self.addresses = self._addresses()
        self.vertices = {
            vertex.address: vertex
            for vertex in export.vertices
            if vertex.address is not None
        }
        self.callees: dict[int, list[pb.Vertex]] = defaultdict(list)
        for source, target in export.calls:
            if source < len(export.vertices) and target < len(export.vertices):
                self.callees[source].append(export.vertices[target])
        self.vertex_index = {
            vertex.address: index
            for index, vertex in enumerate(export.vertices)
            if vertex.address is not None
        }
        self.strings: dict[int, list[str]] = defaultdict(list)
        for reference in export.string_references:
            if reference.string_index < len(export.strings):
                self.strings[reference.instruction_index].append(
                    export.strings[reference.string_index]
                )
        self.data: dict[int, set[int]] = defaultdict(set)
        for data in export.data_references:
            self.data[data.instruction_index].add(data.address)
        # A string read through a single data reference marks its address.
        self.string_at: dict[int, str] = {}
        for index, texts in sorted(self.strings.items()):
            targets = self.data.get(index, set())
            if len(targets) == 1 and len(set(texts)) == 1:
                self.string_at.setdefault(next(iter(targets)), texts[0])
        # Operand expressions carry the exporter's label for an address.
        self.labels: dict[int, str] = {}
        for expression in export.expressions:
            if expression.type == pb.IMMEDIATE_INT and expression.symbol:
                self.labels.setdefault(expression.immediate, expression.symbol)

    def global_name(self, address: int) -> str:
        """Return the imported or user symbol of a data address, if any."""
        label = self.labels.get(address, "")
        return "" if _DEFAULT_LABEL.match(label) else label

    def _addresses(self) -> list[int]:
        addresses: list[int] = []
        for instruction in self.export.instructions:
            if instruction.address is not None:
                addresses.append(instruction.address)
            elif addresses:
                previous = self.export.instructions[len(addresses) - 1]
                addresses.append(addresses[-1] + len(previous.raw_bytes))
            else:
                raise BinExportInputError("the first instruction has no address")
            if not instruction.raw_bytes:
                raise BinExportInputError(
                    f"instruction {len(addresses) - 1} has no raw bytes"
                )
            if instruction.mnemonic_index >= len(self.export.mnemonics):
                raise BinExportInputError("instruction has an invalid mnemonic index")
            if any(
                index >= len(self.export.operands)
                for index in instruction.operand_indices
            ):
                raise BinExportInputError("instruction has an invalid operand index")
        return addresses

    # Address space ---------------------------------------------------------

    def image_base(self) -> tuple[int, str]:
        if self.layout is not None:
            return self._aligned_base(self.layout), "binary"
        loaded = [
            section.address
            for section in self.export.sections
            if section.readable or section.writable or section.executable
        ]
        if loaded:
            return min(loaded) & ~0xFFFF, "sections"
        if not self.addresses:
            return 0, "sections"
        return min(self.addresses) & ~0xFFFF, "instructions"

    def _aligned_base(self, layout: BinaryLayout) -> int:
        if not self.addresses:
            return layout.image_base
        order = sorted(range(len(self.addresses)), key=self.addresses.__getitem__)
        address, pattern = self._pattern(order)
        step = max(1, len(order) // _ALIGNMENT_SAMPLE)
        sample = order[::step]
        candidates = set()
        for rva, file_offset, size in layout.segments:
            data = self.image[file_offset : file_offset + size]
            position = data.find(pattern)
            while position >= 0:
                candidates.add(address - (rva + position))
                position = data.find(pattern, position + 1)
        best, agreement = None, 0
        for base in sorted(candidates):
            matches = sum(
                code_bytes(
                    self.image,
                    layout,
                    self.addresses[index] - base,
                    len(self.export.instructions[index].raw_bytes),
                )
                == self.export.instructions[index].raw_bytes
                for index in sample
            )
            if matches > agreement:
                best, agreement = base, matches
        if best is None or agreement < _ALIGNMENT_AGREEMENT * len(sample):
            raise BinExportInputError(
                "the instruction bytes do not match the binary's code"
            )
        return best

    def _pattern(self, order: Sequence[int]) -> tuple[int, bytes]:
        """Pick a run of consecutive instruction bytes that is unlikely to repeat."""
        best = (self.addresses[order[0]], b"")
        start, run = self.addresses[order[0]], bytearray()
        for index in order:
            address = self.addresses[index]
            if address != start + len(run):
                if len(run) > len(best[1]):
                    best = (start, bytes(run))
                start, run = address, bytearray()
            if len(run) < _PATTERN_BYTES:
                run += self.export.instructions[index].raw_bytes
            if len(run) >= _PATTERN_BYTES:
                return start, bytes(run[:_PATTERN_BYTES])
        return best if len(best[1]) >= len(run) else (start, bytes(run))

    # Program ---------------------------------------------------------------

    def program(
        self,
        connection: sqlite3.Connection,
        binary: Path | None,
        digest: str,
        image_base: int,
    ) -> None:
        meta = self.export.meta
        arch, bits = _ARCHITECTURES.get(meta.architecture_name.lower(), (None, None))
        if arch is None:
            processor, _, size = meta.architecture_name.lower().rpartition("-")
            arch = processor or size or "unknown"
            bits = int(size) if size.isdigit() else 0
        name = binary.name if binary is not None else meta.executable_name
        if self.layout is not None:
            format_name, arch, bits, endian = (
                self.layout.format,
                self.layout.arch,
                self.layout.bits,
                self.layout.endian,
            )
        else:
            suffix = Path(name).suffix.lower()
            format_name = (
                "pe"
                if suffix in _PE_SUFFIXES
                else "elf"
                if _ELF_SUFFIX.search(name)
                else "raw"
            )
            endian = "le" if arch in _LITTLE_ENDIAN else "be"
        self.format = format_name
        connection.execute(
            """INSERT INTO program (
                   sha256, file_name, file_size, format, arch, bits, endian,
                   image_base, compiler, symbol_source, debug_id, version_info
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL)""",
            (
                digest,
                name or "unknown",
                len(self.image),
                format_name,
                arch,
                bits,
                endian,
                image_base,
                self.symbol_source,
            ),
        )

    # Functions -------------------------------------------------------------

    def functions(self, image_base: int, debug_names: str | None) -> list[_Function]:
        block_starts = []
        for block_index, ranges in enumerate(self.export.basic_blocks):
            if not ranges:
                raise BinExportInputError(f"basic block {block_index} is empty")
            for begin, end in ranges:
                if not 0 <= begin < end <= len(self.addresses):
                    raise BinExportInputError(
                        f"basic block {block_index} has an invalid instruction range"
                    )
            block_starts.append(self.addresses[ranges[0][0]])

        graphs: dict[int, pb.FlowGraph] = {}
        for graph in self.export.flow_graphs:
            if graph.entry is None or graph.entry not in graph.basic_blocks:
                continue
            if any(index >= len(block_starts) for index in graph.basic_blocks):
                raise BinExportInputError("flow graph has an invalid basic block")
            entry = block_starts[graph.entry]
            if entry < image_base:
                raise BinExportInputError(
                    f"function {entry:#x} lies below the image base {image_base:#x}"
                )
            # Keep the first flow graph for an entry, as BinDiff does.
            graphs.setdefault(entry, graph)

        functions = [
            _Function(function_id, entry, self.vertices.get(entry), graphs[entry])
            for function_id, entry in enumerate(sorted(graphs), start=1)
        ]
        self.by_entry = {function.entry: function for function in functions}
        next_block = 1
        for function in functions:
            starts: dict[int, int] = {}
            for block_index in dict.fromkeys(function.graph.basic_blocks):
                instructions = [
                    index
                    for begin, end in self.export.basic_blocks[block_index]
                    for index in range(begin, end)
                ]
                last = instructions[-1]
                start = self.addresses[instructions[0]]
                if start in starts:
                    continue
                starts[start] = block_index
                block = _Block(
                    0,
                    start - image_base,
                    self.addresses[last]
                    + len(self.export.instructions[last].raw_bytes)
                    - image_base,
                    instructions,
                )
                function.by_index[block_index] = block
            function.blocks = sorted(function.by_index.values(), key=lambda b: b.start)
            for block in function.blocks:
                block.id = next_block
                next_block += 1
        self.debug_names = debug_names
        return functions

    def import_stub(self, function: _Function) -> str | None:
        vertex = function.vertex
        if vertex is None or vertex.type != pb.THUNK:
            return None
        index = self.vertex_index.get(function.entry)
        targets = self.callees.get(index, []) if index is not None else []
        imported = [target for target in targets if target.type == pb.IMPORTED]
        return self.external(imported[0]) if len(imported) == 1 else None

    def external(self, vertex: pb.Vertex) -> str:
        library = None
        if vertex.module_index is not None and vertex.module_index < len(
            self.export.modules
        ):
            library = self.export.modules[vertex.module_index]
        elif vertex.library_index is not None and vertex.library_index < len(
            self.export.libraries
        ):
            library = self.export.libraries[vertex.library_index]
        name = _name(vertex) or f"{vertex.address or 0:#x}"
        return f"{library or '<EXTERNAL>'}!{name}"

    def no_return(self, name: str | None) -> bool:
        """Recognize a known non-returning function by its name or import."""
        if not name:
            return False
        symbol = name.rpartition("!")[2].lstrip("_")
        return symbol in _NO_RETURN.get(self.format, frozenset())

    def function_no_return(self, function: _Function) -> bool:
        stub = self.import_stub(function)
        return self.no_return(stub if stub is not None else _name(function.vertex))

    def name_source(self, function: _Function, image_base: int) -> tuple[str, int]:
        """Return the PLX name source and the export flag bits."""
        vertex, name = function.vertex, _name(function.vertex)
        rva = function.entry - image_base
        export = self.layout.exports.get(rva) if self.layout is not None else None
        entry_point = export is not None or (
            self.layout is not None and rva in self.layout.external_functions
        )
        flags = (64 if entry_point else 0) | (
            128 if entry_point and name in {"entry", "_start"} else 0
        )
        # The same order as the Ghidra backend.
        if self.import_stub(function) is not None:
            return "import", flags
        if name and self.debug_names is not None:
            return self.debug_names, flags
        if export is not None and name == export:
            return "export", flags
        if vertex is not None and vertex.type == pb.LIBRARY:
            return "fid", flags
        return "inferred", flags

    @property
    def symbol_source(self) -> str:
        if self.debug_names is not None:
            return self.debug_names
        if self.layout is not None and self.layout.exports:
            return "exports"
        return "none"


def _tree(export: pb.BinExport, operand: int) -> list[_Node]:
    roots: list[_Node] = []
    nodes: list[_Node] = []
    for index in export.operands[operand]:
        if index >= len(export.expressions):
            raise BinExportInputError("operand has an invalid expression index")
        node = _Node(index, export.expressions[index])
        parent_index = node.expression.parent_index
        parent = (
            next((item for item in reversed(nodes) if item.index == parent_index), None)
            if parent_index is not None
            else None
        )
        (parent.children if parent is not None else roots).append(node)
        nodes.append(node)
    return roots


def _hex(value: int) -> str:
    return f"-{-value:#x}" if value < 0 else f"{value:#x}"


def _render(node: _Node) -> str:
    expression = node.expression
    children = [_render(child) for child in node.children]
    kind, symbol = expression.type, expression.symbol
    if kind == pb.SIZE_PREFIX:
        return f"{_SIZE_PREFIXES.get(symbol, symbol)} {''.join(children)}".strip()
    if kind == pb.DEREFERENCE:
        close = "}" if symbol == "{" else "]"
        return f"{symbol}{''.join(children)}{close}"
    if kind == pb.OPERATOR:
        if (
            symbol == "*"
            and len(node.children) == 2
            and _is_minus_one(node.children[0])
        ):
            return f"-{children[1]}"
        if len(children) >= 2:
            return _SEPARATORS.get(symbol, symbol).join(children)
        if symbol == "!":
            return "".join(children) + "!"
        return symbol + "".join(children)
    if kind == pb.IMMEDIATE_INT:
        return _hex(_signed(expression.immediate)) + "".join(children)
    return symbol + "".join(children)


def _is_minus_one(node: _Node) -> bool:
    return (
        node.expression.type == pb.IMMEDIATE_INT
        and _signed(node.expression.immediate) == -1
        and not node.children
    )


class _Resolver:
    """Turn one instruction's expression trees into normalized operands."""

    def __init__(
        self,
        importer: _Importer,
        block: _Block,
        index: int,
        call: _Call | None,
        targets: Mapping[int, int],
    ) -> None:
        self.importer = importer
        self.instruction = importer.export.instructions[index]
        self.index = index
        self.call = call
        self.targets = targets
        self.last = block.instructions[-1] == index
        self.strings = importer.strings.get(index, [])
        self.data = importer.data.get(index, set())
        self.mnemonic = importer.export.mnemonics[self.instruction.mnemonic_index]
        self.constants: list[int] = []

    def operand(self, roots: Sequence[_Node]) -> list[Operand]:
        whole = self._whole(roots)
        if whole is not None:
            return [whole]
        tokens: list[Operand] = []
        for root in roots:
            tokens.extend(self._tokens(root))
        if len(roots) == 1 and roots[0].expression.type == pb.IMMEDIATE_INT:
            if tokens == [("immediate", _signed(roots[0].expression.immediate), "")]:
                self.constants.append(_signed(roots[0].expression.immediate))
        merged: list[Operand] = []
        for token in tokens:
            if token[0] == "text" and merged and merged[-1][0] == "text":
                merged[-1] = ("text", 0, merged[-1][2] + token[2])
            else:
                merged.append(token)
        return merged

    def _whole(self, roots: Sequence[_Node]) -> Operand | None:
        """Replace an operand by its symbol, as the Ghidra backend does."""
        call = self.call
        if call is not None and len(self.instruction.operand_indices) == 1:
            if call.external is not None:
                return ("import", 0, call.external)
            if call.callee_id is not None:
                return ("function", call.callee_id, "")
        memory = [
            node for node in _walk(roots) if node.expression.type == pb.DEREFERENCE
        ]
        if (
            len(self.data) == 1
            and len(memory) == 1
            and _stack_offset(memory[0]) is None
            and len(roots) == 1
            and roots[0].expression.type in (pb.SIZE_PREFIX, pb.DEREFERENCE)
        ):
            return self._data(next(iter(self.data)))
        return None

    def _data(self, address: int) -> Operand:
        if self.strings:
            return ("string", 0, self.strings[0])
        text = self.importer.string_at.get(address)
        if text is not None:
            return ("string", 0, text)
        return ("global", 0, self.importer.global_name(address))

    def _tokens(self, node: _Node) -> list[Operand]:
        expression = node.expression
        kind, symbol = expression.type, expression.symbol
        if (
            kind == pb.SIZE_PREFIX
            and len(node.children) == 1
            and node.children[0].expression.type == pb.DEREFERENCE
            and _stack_offset(node.children[0]) is not None
        ):
            return self._tokens(node.children[0])
        children = [token for child in node.children for token in self._tokens(child)]
        if kind == pb.SIZE_PREFIX:
            return [("text", 0, _SIZE_PREFIXES.get(symbol, symbol) + " "), *children]
        if kind == pb.DEREFERENCE:
            stack = _stack_offset(node)
            if stack is not None:
                return [("stack", stack, "")]
            close = "}" if symbol == "{" else "]"
            return [("text", 0, symbol), *children, ("text", 0, close)]
        if kind == pb.OPERATOR:
            if (
                symbol == "*"
                and len(node.children) == 2
                and _is_minus_one(node.children[0])
            ):
                return [("text", 0, "-"), *self._tokens(node.children[1])]
            if len(node.children) >= 2:
                separator: list[Operand] = [("text", 0, symbol)]
                tokens: list[Operand] = []
                for position, child in enumerate(node.children):
                    if position:
                        tokens.extend(separator)
                    tokens.extend(self._tokens(child))
                return tokens
            if symbol == "!":
                return [*children, ("text", 0, "!")]
            return [("text", 0, symbol), *children]
        if kind == pb.REGISTER:
            return [("register", 0, symbol), *children]
        if kind == pb.IMMEDIATE_INT:
            return [self._value(expression.immediate), *children]
        return [("text", 0, symbol), *children]

    def _value(self, value: int) -> Operand:
        importer = self.importer
        if self.call is not None and value in self.instruction.call_targets:
            if self.call.external is not None:
                return ("import", 0, self.call.external)
            if self.call.callee_id is not None:
                return ("function", self.call.callee_id, "")
        if self.last and value in self.targets:
            return ("block", self.targets[value], "")
        if value in self.data:
            return self._data(value)
        if self.mnemonic.lower() in _PC_RELATIVE:
            # The operand is an address even where no reference records it.
            return self._data(value)
        if value in self.instruction.call_targets:
            callee = importer.by_entry.get(value)
            if callee is not None:
                stub = importer.import_stub(callee)
                return ("import", 0, stub) if stub else ("function", callee.id, "")
            vertex = importer.vertices.get(value)
            if vertex is not None and vertex.type == pb.IMPORTED:
                return ("import", 0, importer.external(vertex))
            return ("target", 0, "")
        return ("immediate", _signed(value), "")


def _stack_offset(node: _Node) -> int | None:
    children = node.children
    if len(children) != 1:
        return None
    child = children[0]
    if child.expression.type == pb.REGISTER:
        return 0 if child.expression.symbol.lower() in _STACK_REGISTERS else None
    if child.expression.type != pb.OPERATOR or child.expression.symbol not in "+,":
        return None
    parts = child.children
    if (
        len(parts) == 2
        and parts[0].expression.type == pb.REGISTER
        and parts[0].expression.symbol.lower() in _STACK_REGISTERS
        and not parts[0].children
        and parts[1].expression.type == pb.IMMEDIATE_INT
        and not parts[1].children
    ):
        return _signed(parts[1].expression.immediate)
    return None


def _walk(roots: Sequence[_Node]) -> Iterator[_Node]:
    for root in roots:
        yield root
        yield from _walk(root.children)


def _write_function(
    connection: sqlite3.Connection,
    importer: _Importer,
    function: _Function,
    image_base: int,
) -> None:
    export = importer.export
    name = _name(function.vertex)
    name_source, export_flags = importer.name_source(function, image_base)
    stub = importer.import_stub(function)
    chunks: list[list[int]] = []
    for block in function.blocks:
        if chunks and block.start <= chunks[-1][1]:
            chunks[-1][1] = max(chunks[-1][1], block.end)
        else:
            chunks.append([block.start, block.end])

    edges: set[tuple[int, int, str, int]] = set()
    successors: dict[int, dict[int, int]] = defaultdict(dict)
    conditional: set[int] = set()
    switch_targets: set[int] = set()
    switches: dict[int, list[_Block]] = defaultdict(list)
    positions = {block.id: position for position, block in enumerate(function.blocks)}
    for edge in function.graph.edges:
        source = function.by_index.get(edge.source)
        target = function.by_index.get(edge.target)
        if source is None or target is None:
            continue
        successors[source.id][target.start + image_base] = positions[target.id]
        if edge.type in (pb.CONDITION_TRUE, pb.CONDITION_FALSE):
            conditional.add(source.id)
            kind = "true" if edge.type == pb.CONDITION_TRUE else "false"
            edges.add((source.id, target.id, kind, -1))
        elif edge.type == pb.SWITCH:
            switches[source.id].append(target)
            switch_targets.add(target.id)
        else:
            last = export.instructions[source.instructions[-1]]
            mnemonic = export.mnemonics[last.mnemonic_index].lower()
            fallthrough = target.start == source.end and mnemonic not in _UNCONDITIONAL
            edges.add(
                (source.id, target.id, "fallthrough" if fallthrough else "jump", -1)
            )
    for source_id, targets in switches.items():
        ordered = sorted(dict.fromkeys(targets, None), key=lambda block: block.start)
        edges.update(
            (source_id, target.id, "switch", case)
            for case, target in enumerate(ordered)
        )

    calls: dict[int, _Call] = {}
    trees: dict[int, list[list[_Node]]] = {}
    stack: set[int] = set()
    for block in function.blocks:
        for index in block.instructions:
            instruction = export.instructions[index]
            trees[index] = [
                _tree(export, operand) for operand in instruction.operand_indices
            ]
            for roots in trees[index]:
                for node in _walk(roots):
                    if node.expression.type == pb.DEREFERENCE:
                        offset = _stack_offset(node)
                        if offset is not None:
                            stack.add(offset)
            call = _call(
                importer,
                function,
                index,
                last=block.instructions[-1] == index,
                conditional=block.id in conditional,
            )
            if call is not None:
                calls[index] = call
    slots = sorted(stack)
    # Ghidra counts a computed jump without targets, such as an unresolved
    # indirect jump or a trap like UD2, as an incomplete control flow graph.
    sources = {edge[0] for edge in edges}
    incomplete = stub is None and any(
        block.id not in sources
        and block.instructions[-1] not in calls
        and export.mnemonics[
            export.instructions[block.instructions[-1]].mnemonic_index
        ].lower()
        not in _RETURNS
        for block in function.blocks
    )

    flags = (
        (1 if function.vertex is not None and function.vertex.type == pb.THUNK else 0)
        | (
            2
            if function.vertex is not None and function.vertex.type == pb.LIBRARY
            else 0
        )
        | (4 if stub is not None else 0)
        | (8 if importer.function_no_return(function) else 0)
        | (16 if incomplete else 0)
        | (32 if len(chunks) > 1 else 0)
        | export_flags
    )
    connection.execute(
        """INSERT INTO function (
               id, entry_rva, name, name_source, size, n_blocks, n_insns, flags
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            function.id,
            function.entry - image_base,
            name,
            name_source,
            sum(end - start for start, end in chunks),
            len(function.blocks),
            sum(len(block.instructions) for block in function.blocks),
            flags,
        ),
    )
    connection.executemany(
        "INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES (?, ?, ?)",
        ((function.id, start, end) for start, end in chunks),
    )
    entry_rva = function.entry - image_base
    site_index = 0
    for block in function.blocks:
        last = export.instructions[block.instructions[-1]]
        mnemonic = export.mnemonics[last.mnemonic_index].lower()
        has_successor = any(edge[0] == block.id for edge in edges)
        block_flags = (
            (1 if block.start == entry_rva else 0)
            | (2 if mnemonic in _RETURNS else 0)
            | (4 if block.id in switch_targets else 0)
            | (
                8
                if block.instructions[-1] in calls
                and (
                    calls[block.instructions[-1]].forwarded
                    or calls[block.instructions[-1]].no_return
                )
                and not has_successor
                else 0
            )
        )
        connection.execute(
            """INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                block.id,
                function.id,
                block.start,
                block.end,
                len(block.instructions),
                block_flags,
            ),
        )
        for position, index in enumerate(block.instructions):
            instruction = export.instructions[index]
            rva = importer.addresses[index] - image_base
            call = calls.get(index)
            resolver = _Resolver(
                importer, block, index, call, successors.get(block.id, {})
            )
            operands: list[Operand] = []
            for roots in trees[index]:
                operands.extend(resolver.operand(roots))
            mnemonic_text = export.mnemonics[instruction.mnemonic_index]
            connection.execute(
                """INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    block.id,
                    position,
                    rva,
                    instruction.raw_bytes,
                    mnemonic_text,
                    ", ".join(
                        "".join(_render(root) for root in roots)
                        for roots in trees[index]
                    ),
                    _core.normalize_insn(mnemonic_text, operands, slots),
                ),
            )
            references: set[tuple[str, str]] = {
                ("const", _hex(value)) for value in resolver.constants
            }
            references.update(("string", text) for text in resolver.strings)
            for address in sorted(resolver.data):
                if resolver.strings:
                    continue
                references.add(
                    ("func_ptr", f"{address - image_base:#x}")
                    if address in importer.by_entry
                    # Like the Ghidra backend, prefer the address's label.
                    else (
                        "global",
                        importer.labels.get(address) or f"{address - image_base:#x}",
                    )
                )
            if call is not None:
                if call.external is not None:
                    references.add(("import", call.external))
                connection.execute(
                    """INSERT INTO call (
                           caller_id, site_index, site_rva, callee_id, callee_ext, kind
                       ) VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        function.id,
                        site_index,
                        rva,
                        call.callee_id,
                        call.external,
                        call.kind,
                    ),
                )
                site_index += 1
            connection.executemany(
                "INSERT INTO ref (function_id, block_id, insn_rva, kind, value) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    (function.id, block.id, rva, kind, value)
                    for kind, value in sorted(references)
                ),
            )
    connection.executemany(
        "INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES (?, ?, ?, ?)",
        sorted(edges),
    )


def _is_call(mnemonic: str) -> bool:
    return mnemonic in _CALLS or mnemonic.startswith(_CALLS_PREFIXES)


def _call(
    importer: _Importer,
    function: _Function,
    index: int,
    *,
    last: bool,
    conditional: bool,
) -> _Call | None:
    instruction = importer.export.instructions[index]
    mnemonic = importer.export.mnemonics[instruction.mnemonic_index].lower()
    targets = list(dict.fromkeys(instruction.call_targets))
    # Ghidra turns an unconditional jump to another function into a call that
    # does not fall through, both for thunks and for shared returns. Its
    # BinExport records the target, so the import follows the same rule.
    # A jump that is a function's first instruction stays a tail call.
    forwarded = not _is_call(mnemonic) and last and not conditional and bool(targets)
    if not _is_call(mnemonic) and not forwarded:
        return None
    if not targets:
        # A direct call to an address without a function names it as an immediate.
        direct = any(
            len(roots) == 1 and roots[0].expression.type == pb.IMMEDIATE_INT
            for roots in (
                _tree(importer.export, operand)
                for operand in instruction.operand_indices
            )
        )
        return _Call("direct" if direct else "indirect")
    if len(targets) > 1:
        return _Call("indirect", forwarded=forwarded)
    target = targets[0]
    callee = importer.by_entry.get(target)
    if forwarded and callee is not None and callee.id == function.id:
        return None
    external = None
    if callee is not None:
        external = importer.import_stub(callee)
    else:
        vertex = importer.vertices.get(target)
        if vertex is not None and vertex.type == pb.IMPORTED:
            external = importer.external(vertex)
    if external is not None:
        return _Call(
            "import",
            external=external,
            forwarded=forwarded,
            no_return=importer.no_return(external),
        )
    direct = any(
        node.expression.type == pb.IMMEDIATE_INT and node.expression.immediate == target
        for operand in instruction.operand_indices
        for node in _walk(_tree(importer.export, operand))
    )
    if forwarded and importer.addresses[index] == function.entry:
        # Ghidra leaves a jump that starts a function, as in a thunk, as a
        # jump, so the function ends in a tail call.
        return _Call("tail", callee.id if callee is not None else None)
    return _Call(
        "direct" if direct else "indirect",
        callee.id if callee is not None else None,
        forwarded=forwarded,
        no_return=callee is not None and importer.function_no_return(callee),
    )


def _debug_names(binary: Path | None, layout: BinaryLayout | None) -> str | None:
    if binary is None or layout is None:
        return None
    if layout.format == "pe":
        return "pdb" if binary.with_suffix(".pdb").is_file() else None
    return "dwarf" if layout.has_debug_info else None


def import_binexport(
    source: Path, out_plx: Path, *, binary: Path | None = None
) -> ImportResult:
    """Write a PLX for a BinExport2 file, optionally checked against its binary."""
    data = source.read_bytes()
    try:
        export = pb.parse_binexport(data)
    except pb.BinExportFormatError as error:
        raise BinExportInputError(
            f"{source} is not a BinExport2 file: {error}"
        ) from error
    if not export.instructions or not export.flow_graphs:
        raise BinExportInputError(f"{source} contains no disassembled functions")
    recorded = export.meta.executable_id.lower()
    image = b""
    if binary is not None:
        image = binary.read_bytes()
        digest = hashlib.sha256(image).hexdigest()
        if _HEX_DIGEST.fullmatch(recorded) and recorded != digest:
            raise BinExportInputError(
                f"{source} was exported from a different binary than {binary}"
            )
    elif _HEX_DIGEST.fullmatch(recorded):
        digest = recorded
    else:
        digest = hashlib.sha256(data).hexdigest()
    return write_export(
        export,
        out_plx,
        binary=binary,
        image=image,
        digest=digest,
        backend="binexport",
        backend_version="BinExport2",
        revision=STRUCTURAL_IMPORT_REVISION,
        options={
            "architecture_name": export.meta.architecture_name,
            "binary_sha256": digest if binary is not None else None,
            "binexport_sha256": hashlib.sha256(data).hexdigest(),
            "executable_id": export.meta.executable_id,
        },
    )


def write_export(
    export: pb.BinExport,
    out_plx: Path,
    *,
    binary: Path | None,
    image: bytes,
    digest: str,
    backend: str,
    backend_version: str,
    revision: int,
    options: Mapping[str, object],
    meta: Mapping[str, str] | None = None,
    debug_names: str | None | _Auto = _AUTO,
    ir_summaries: Mapping[int, tuple[str, Mapping[str, int]]] | None = None,
) -> ImportResult:
    """Write a PLX for disassembly held in the BinExport2 model.

    The BinExport import and the disassembler backends that build the same
    model share this projection. `image` holds the original binary's bytes, or
    nothing when only the export is available. `options` become the PLX
    analysis options, together with where the image base came from.
    `ir_summaries` maps a function entry address to its IR kind and operation
    counts, for backends that read an intermediate language.
    """
    from patchlens.plx import create_plx

    layout = None
    if image:
        try:
            layout = read_layout(image)
        except ValueError as error:
            raise BinExportInputError(str(error)) from error
    importer = _Importer(export, layout, image)
    image_base, base_source = importer.image_base()
    names = (
        _debug_names(binary, layout) if isinstance(debug_names, _Auto) else debug_names
    )
    functions = importer.functions(image_base, names)
    analysis_options = json.dumps(
        {**options, "image_base_source": base_source},
        sort_keys=True,
        separators=(",", ":"),
    )
    with create_plx(out_plx) as connection:
        connection.execute("PRAGMA defer_foreign_keys = ON")
        connection.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [
                ("schema_version", "1"),
                ("backend", backend),
                ("backend_version", backend_version),
                ("structural_export_revision", str(revision)),
                ("analysis_options", analysis_options),
                ("patchlens_version", _core.version()),
                ("created_at", datetime.now(UTC).isoformat()),
                *sorted((meta or {}).items()),
            ],
        )
        importer.program(connection, binary, digest, image_base)
        for function in functions:
            _write_function(connection, importer, function, image_base)
            summary = (ir_summaries or {}).get(function.entry)
            if summary is not None:
                kind, counts = summary
                connection.execute(
                    "INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES (?, ?, ?)",
                    (
                        function.id,
                        kind,
                        json.dumps(dict(counts), sort_keys=True, separators=(",", ":")),
                    ),
                )
        tag_plx(connection)
    return ImportResult(image_base, base_source, binary)
