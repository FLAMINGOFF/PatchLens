"""Decode the parts of a BinExport2 protocol buffer that PatchLens imports.

The reader follows the proto2 wire format and the field numbers of
``binexport2.proto`` at google/binexport 964b13f. It accepts packed and
unpacked repeated scalars, skips unknown fields and keeps proto2 defaults.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

_VARINT, _FIXED64, _LENGTH, _FIXED32 = 0, 1, 2, 5

# Expression.Type values.
SYMBOL, IMMEDIATE_INT, IMMEDIATE_FLOAT, OPERATOR = 1, 2, 3, 4
REGISTER, SIZE_PREFIX, DEREFERENCE = 5, 6, 7

# CallGraph.Vertex.Type values.
NORMAL, LIBRARY, IMPORTED, THUNK, INVALID = 0, 1, 2, 3, 4

# FlowGraph.Edge.Type values.
CONDITION_TRUE, CONDITION_FALSE, UNCONDITIONAL, SWITCH = 1, 2, 3, 4


class BinExportFormatError(ValueError):
    """The bytes are not a well-formed BinExport2 message."""


@dataclass(slots=True)
class Meta:
    executable_name: str = ""
    executable_id: str = ""
    architecture_name: str = ""
    timestamp: int = 0


@dataclass(slots=True)
class Vertex:
    address: int | None = None
    type: int = NORMAL
    mangled_name: str = ""
    demangled_name: str = ""
    library_index: int | None = None
    module_index: int | None = None


@dataclass(slots=True)
class Expression:
    type: int = IMMEDIATE_INT
    symbol: str = ""
    immediate: int = 0
    parent_index: int | None = None


@dataclass(slots=True)
class Instruction:
    address: int | None = None
    call_targets: list[int] = field(default_factory=list)
    mnemonic_index: int = 0
    operand_indices: list[int] = field(default_factory=list)
    raw_bytes: bytes = b""


@dataclass(slots=True)
class Edge:
    source: int = 0
    target: int = 0
    type: int = UNCONDITIONAL


@dataclass(slots=True)
class FlowGraph:
    basic_blocks: list[int] = field(default_factory=list)
    entry: int | None = None
    edges: list[Edge] = field(default_factory=list)


@dataclass(slots=True)
class Reference:
    instruction_index: int = 0
    operand_index: int = 0
    expression_index: int = 0
    string_index: int = 0


@dataclass(slots=True)
class DataReference:
    instruction_index: int = 0
    address: int = 0


@dataclass(slots=True)
class Section:
    address: int = 0
    size: int = 0
    readable: bool = False
    writable: bool = False
    executable: bool = False


@dataclass(slots=True)
class BinExport:
    meta: Meta = field(default_factory=Meta)
    expressions: list[Expression] = field(default_factory=list)
    operands: list[list[int]] = field(default_factory=list)
    mnemonics: list[str] = field(default_factory=list)
    instructions: list[Instruction] = field(default_factory=list)
    basic_blocks: list[list[tuple[int, int]]] = field(default_factory=list)
    flow_graphs: list[FlowGraph] = field(default_factory=list)
    vertices: list[Vertex] = field(default_factory=list)
    calls: list[tuple[int, int]] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    string_references: list[Reference] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    data_references: list[DataReference] = field(default_factory=list)


def _varint(data: bytes, position: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if position >= len(data) or shift > 63:
            raise BinExportFormatError("truncated or oversized varint")
        byte = data[position]
        position += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result & 0xFFFFFFFFFFFFFFFF, position
        shift += 7


def _fields(data: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    position = 0
    while position < len(data):
        key, position = _varint(data, position)
        number, wire = key >> 3, key & 7
        value: int | bytes
        if number == 0:
            raise BinExportFormatError("field number zero")
        if wire == _VARINT:
            value, position = _varint(data, position)
        elif wire in (_FIXED64, _FIXED32):
            width = 8 if wire == _FIXED64 else 4
            if position + width > len(data):
                raise BinExportFormatError("truncated fixed-width field")
            value = int.from_bytes(data[position : position + width], "little")
            position += width
        elif wire == _LENGTH:
            length, position = _varint(data, position)
            if position + length > len(data):
                raise BinExportFormatError("truncated length-delimited field")
            value = data[position : position + length]
            position += length
        else:
            raise BinExportFormatError(f"unsupported wire type {wire}")
        yield number, wire, value


def _int(wire: int, value: int | bytes) -> int:
    if wire != _VARINT or not isinstance(value, int):
        raise BinExportFormatError("expected a varint field")
    return value


def _int32(wire: int, value: int | bytes) -> int:
    number = _int(wire, value)
    return number - (1 << 64) if number >= 1 << 63 else number


def _index(wire: int, value: int | bytes) -> int:
    number = _int32(wire, value)
    if not 0 <= number < 1 << 31:
        raise BinExportFormatError("expected a nonnegative index")
    return number


def _bytes(wire: int, value: int | bytes) -> bytes:
    if wire != _LENGTH or not isinstance(value, bytes):
        raise BinExportFormatError("expected a length-delimited field")
    return value


def _text(wire: int, value: int | bytes) -> str:
    try:
        return _bytes(wire, value).decode("utf-8")
    except UnicodeDecodeError as error:
        raise BinExportFormatError("string field is not UTF-8") from error


def _repeated(
    wire: int, value: int | bytes, read: Callable[[int, int | bytes], int]
) -> list[int]:
    if wire != _LENGTH:
        return [read(wire, value)]
    packed = _bytes(wire, value)
    numbers, position = [], 0
    while position < len(packed):
        number, position = _varint(packed, position)
        numbers.append(read(_VARINT, number))
    return numbers


def _meta(data: bytes) -> Meta:
    meta = Meta()
    for number, wire, value in _fields(data):
        if number == 1:
            meta.executable_name = _text(wire, value)
        elif number == 2:
            meta.executable_id = _text(wire, value)
        elif number == 3:
            meta.architecture_name = _text(wire, value)
        elif number == 4:
            meta.timestamp = _int32(wire, value)
    return meta


def _vertex(data: bytes) -> Vertex:
    vertex = Vertex()
    for number, wire, value in _fields(data):
        if number == 1:
            vertex.address = _int(wire, value)
        elif number == 2:
            vertex.type = _int(wire, value)
        elif number == 3:
            vertex.mangled_name = _text(wire, value)
        elif number == 4:
            vertex.demangled_name = _text(wire, value)
        elif number == 5:
            vertex.library_index = _index(wire, value)
        elif number == 6:
            vertex.module_index = _index(wire, value)
    return vertex


def _call_graph(data: bytes, export: BinExport) -> None:
    for number, wire, value in _fields(data):
        if number == 1:
            export.vertices.append(_vertex(_bytes(wire, value)))
        elif number == 2:
            source = target = 0
            for inner, inner_wire, inner_value in _fields(_bytes(wire, value)):
                if inner == 1:
                    source = _index(inner_wire, inner_value)
                elif inner == 2:
                    target = _index(inner_wire, inner_value)
            export.calls.append((source, target))


def _expression(data: bytes) -> Expression:
    expression = Expression()
    for number, wire, value in _fields(data):
        if number == 1:
            expression.type = _int(wire, value)
        elif number == 2:
            expression.symbol = _text(wire, value)
        elif number == 3:
            expression.immediate = _int(wire, value)
        elif number == 4:
            expression.parent_index = _index(wire, value)
    return expression


def _operand(data: bytes) -> list[int]:
    indices: list[int] = []
    for number, wire, value in _fields(data):
        if number == 1:
            indices.extend(_repeated(wire, value, _index))
    return indices


def _instruction(data: bytes) -> Instruction:
    instruction = Instruction()
    for number, wire, value in _fields(data):
        if number == 1:
            instruction.address = _int(wire, value)
        elif number == 2:
            instruction.call_targets.extend(_repeated(wire, value, _int))
        elif number == 3:
            instruction.mnemonic_index = _index(wire, value)
        elif number == 4:
            instruction.operand_indices.extend(_repeated(wire, value, _index))
        elif number == 5:
            instruction.raw_bytes = _bytes(wire, value)
    return instruction


def _basic_block(data: bytes) -> list[tuple[int, int]]:
    ranges = []
    for number, wire, value in _fields(data):
        if number != 1:
            continue
        begin, end = 0, None
        for inner, inner_wire, inner_value in _fields(_bytes(wire, value)):
            if inner == 1:
                begin = _index(inner_wire, inner_value)
            elif inner == 2:
                end = _index(inner_wire, inner_value)
        ranges.append((begin, begin + 1 if end is None else end))
    return ranges


def _flow_graph(data: bytes) -> FlowGraph:
    graph = FlowGraph()
    for number, wire, value in _fields(data):
        if number == 1:
            graph.basic_blocks.extend(_repeated(wire, value, _index))
        elif number == 3:
            graph.entry = _index(wire, value)
        elif number == 2:
            edge = Edge()
            for inner, inner_wire, inner_value in _fields(_bytes(wire, value)):
                if inner == 1:
                    edge.source = _index(inner_wire, inner_value)
                elif inner == 2:
                    edge.target = _index(inner_wire, inner_value)
                elif inner == 3:
                    edge.type = _int(inner_wire, inner_value)
            graph.edges.append(edge)
    return graph


def _reference(data: bytes) -> Reference:
    reference = Reference()
    for number, wire, value in _fields(data):
        if number == 1:
            reference.instruction_index = _index(wire, value)
        elif number == 2:
            reference.operand_index = _index(wire, value)
        elif number == 3:
            reference.expression_index = _index(wire, value)
        elif number == 4:
            reference.string_index = _index(wire, value)
    return reference


def _section(data: bytes) -> Section:
    section = Section()
    for number, wire, value in _fields(data):
        if number == 1:
            section.address = _int(wire, value)
        elif number == 2:
            section.size = _int(wire, value)
        elif number == 3:
            section.readable = bool(_int(wire, value))
        elif number == 4:
            section.writable = bool(_int(wire, value))
        elif number == 5:
            section.executable = bool(_int(wire, value))
    return section


def _name(data: bytes, field_number: int) -> str:
    name = ""
    for number, wire, value in _fields(data):
        if number == field_number:
            name = _text(wire, value)
    return name


def _data_reference(data: bytes) -> DataReference:
    reference = DataReference()
    for number, wire, value in _fields(data):
        if number == 1:
            reference.instruction_index = _index(wire, value)
        elif number == 2:
            reference.address = _int(wire, value)
    return reference


def parse_binexport(data: bytes) -> BinExport:
    """Decode a serialized BinExport2 message."""
    export = BinExport()
    for number, wire, value in _fields(data):
        if number == 1:
            export.meta = _meta(_bytes(wire, value))
        elif number == 2:
            export.expressions.append(_expression(_bytes(wire, value)))
        elif number == 3:
            export.operands.append(_operand(_bytes(wire, value)))
        elif number == 4:
            export.mnemonics.append(_name(_bytes(wire, value), 1))
        elif number == 5:
            export.instructions.append(_instruction(_bytes(wire, value)))
        elif number == 6:
            export.basic_blocks.append(_basic_block(_bytes(wire, value)))
        elif number == 7:
            export.flow_graphs.append(_flow_graph(_bytes(wire, value)))
        elif number == 8:
            _call_graph(_bytes(wire, value), export)
        elif number == 9:
            export.strings.append(_text(wire, value))
        elif number == 11:
            export.string_references.append(_reference(_bytes(wire, value)))
        elif number == 13:
            export.sections.append(_section(_bytes(wire, value)))
        elif number == 14:
            export.libraries.append(_name(_bytes(wire, value), 3))
        elif number == 15:
            export.data_references.append(_data_reference(_bytes(wire, value)))
        elif number == 16:
            export.modules.append(_name(_bytes(wire, value), 1))
    return export
