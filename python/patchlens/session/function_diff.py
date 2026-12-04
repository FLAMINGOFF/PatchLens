"""Typed structural and pseudocode differences from a local session view."""

import math
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from difflib import unified_diff
from pathlib import Path
from threading import Lock
from typing import Literal, TypeAlias, TypeVar, cast, get_args

from patchlens.errors import PatchLensError

BlockStatus: TypeAlias = Literal["added", "removed", "modified", "unchanged"]
EdgeEditKind: TypeAlias = Literal["added", "removed", "retargeted", "inverted"]
InsnEditKind: TypeAlias = Literal["added", "removed", "modified"]
PseudocodeStatus: TypeAlias = Literal["ok", "timeout", "error", "unavailable"]
_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class BlockChange:
    old: int | None
    new: int | None
    status: BlockStatus
    cost: float | None = None


@dataclass(frozen=True, slots=True)
class BlockChanges:
    added: tuple[BlockChange, ...] = ()
    removed: tuple[BlockChange, ...] = ()
    modified: tuple[BlockChange, ...] = ()
    unchanged: tuple[BlockChange, ...] = ()


@dataclass(frozen=True, slots=True)
class Edge:
    src_block: int
    dst_block: int
    kind: str
    case_idx: int


@dataclass(frozen=True, slots=True)
class EdgeChange:
    kind: EdgeEditKind
    old: Edge | None
    new: Edge | None


@dataclass(frozen=True, slots=True)
class InstructionView:
    block: int
    rva: int
    mnemonic: str
    text: str
    normalized: str


@dataclass(frozen=True, slots=True)
class OperandEdit:
    kind: InsnEditKind
    old_index: int | None
    new_index: int | None
    old: str | None
    new: str | None


@dataclass(frozen=True, slots=True)
class InstructionEdit:
    kind: InsnEditKind
    old: InstructionView | None
    new: InstructionView | None
    operands: tuple[OperandEdit, ...] = ()


@dataclass(frozen=True, slots=True)
class PseudocodeLine:
    """A one-based pseudocode line with an inclusive range of token RVAs."""

    line: int
    min_rva: int
    max_rva: int


@dataclass(frozen=True, slots=True)
class PseudocodeSide:
    """The stored or lazily resolved outcome for one function endpoint."""

    status: PseudocodeStatus
    text: str | None = None
    lines: tuple[PseudocodeLine, ...] = ()

    @classmethod
    def from_view(cls, value: object) -> "PseudocodeSide":
        """Read a v1 pseudocode record, including legacy records without text."""
        if value is None:
            return cls("unavailable")
        record = _record(value, "pseudocode")
        status = _pseudocode_status(record.get("status"))
        text = record.get("text")
        text = _text(text, "pseudocode text") if text is not None else None
        lines = _pseudocode_lines(record.get("lines", []), text)
        if status == "ok":
            if text is None:
                return cls("unavailable")
            return cls(status, text, lines)
        if text is not None:
            raise _invalid("only successful pseudocode can include text")
        return cls(status)


def _pseudocode_lines(value: object, text: str | None) -> tuple[PseudocodeLine, ...]:
    if not isinstance(value, list):
        raise _invalid("expected an array for pseudocode lines")
    if not value:
        return ()
    if text is None:
        raise _invalid("pseudocode lines require successful text")
    last_line = len(text.splitlines())
    lines: list[PseudocodeLine] = []
    previous = (0, 0, 0)
    for row in _rows(value, "pseudocode line"):
        if row.keys() != {"line", "min_rva", "max_rva"}:
            raise _invalid("invalid pseudocode line record")
        line = _integer(row["line"], "pseudocode line number", minimum=1)
        lower = _integer(row["min_rva"], "pseudocode minimum RVA")
        upper = _integer(row["max_rva"], "pseudocode maximum RVA")
        span = (line, lower, upper)
        if not previous < span or line > last_line or lower > upper:
            raise _invalid("invalid pseudocode line order or range")
        lines.append(PseudocodeLine(line, lower, upper))
        previous = span
    return tuple(lines)


PseudocodeLoader: TypeAlias = Callable[[], tuple[PseudocodeSide, PseudocodeSide]]


class PseudocodeDiff:
    """Lazily resolve pseudocode and expose its textual unified difference."""

    __slots__ = ("_load", "_lock", "_present", "_sides")

    def __init__(
        self,
        old: PseudocodeSide,
        new: PseudocodeSide,
        *,
        old_present: bool = True,
        new_present: bool = True,
        load_pseudocode: PseudocodeLoader | None = None,
    ) -> None:
        self._sides = (old, new)
        self._present = (old_present, new_present)
        needs_loading = any(
            present and side.status == "unavailable"
            for present, side in zip(self._present, self._sides, strict=True)
        )
        self._load = load_pseudocode if needs_loading else None
        self._lock = Lock()

    def _resolve(self) -> tuple[PseudocodeSide, PseudocodeSide]:
        with self._lock:
            if self._load is not None:
                old, new = self._load()
                self._sides = (
                    old
                    if self._present[0] and self._sides[0].status == "unavailable"
                    else self._sides[0],
                    new
                    if self._present[1] and self._sides[1].status == "unavailable"
                    else self._sides[1],
                )
                self._load = None
            return self._sides

    @property
    def present(self) -> tuple[bool, bool]:
        """Return whether the relation has an old and a new endpoint."""
        return self._present

    @property
    def old(self) -> PseudocodeSide:
        return self._resolve()[0]

    @property
    def new(self) -> PseudocodeSide:
        return self._resolve()[1]

    def unified(self, context: int = 3) -> str:
        """Return LF-terminated unified diff lines when both required texts exist."""
        if type(context) is not int or context < 0:
            raise ValueError("context must be a nonnegative integer")
        old, new = self._resolve()
        old_text = _side_text(old, self._present[0])
        new_text = _side_text(new, self._present[1])
        if old_text is None or new_text is None:
            return ""
        changes = unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile="old",
            tofile="new",
            n=context,
            lineterm="",
        )
        return "".join(f"{line}\n" for line in changes)


def _side_text(side: PseudocodeSide, present: bool) -> str | None:
    if not present:
        return ""
    return side.text if side.status == "ok" else None


@dataclass(frozen=True, slots=True)
class FunctionDiff:
    """The structural changes and lazy pseudocode for a function relation."""

    match_id: int
    blocks: BlockChanges
    edges: tuple[EdgeChange, ...]
    insns: tuple[InstructionEdit, ...]
    pseudocode: PseudocodeDiff
    source_path: Path | None = field(
        default=None, kw_only=True, repr=False, compare=False
    )
    old_label: str | None = field(default=None, kw_only=True)
    new_label: str | None = field(default=None, kw_only=True)
    _cfg_sides: tuple[Mapping[str, object] | None, Mapping[str, object] | None] = field(
        default=(None, None), kw_only=True, repr=False, compare=False
    )

    def to_html(self, path: str | Path, *, lang: str = "en") -> Path:
        """Write this function's changes to a single offline HTML file."""
        from patchlens.reports import write_function_html

        return write_function_html(self, path, lang=lang)

    @classmethod
    def from_view(
        cls,
        match_id: int,
        view: Mapping[str, object],
        *,
        load_pseudocode: PseudocodeLoader | None = None,
        source_path: Path | None = None,
    ) -> "FunctionDiff":
        """Read the public diff from a decoded v1 function view."""
        if not {"old", "new", "diff"} <= view.keys():
            raise _invalid("missing side or diff fields")
        old = _optional(view["old"], lambda value: _record(value, "old side"))
        new = _optional(view["new"], lambda value: _record(value, "new side"))
        if old is None and new is None:
            raise _invalid("missing both function endpoints")
        pseudocode = PseudocodeDiff(
            PseudocodeSide.from_view(
                old.get("pseudocode") if old is not None else None
            ),
            PseudocodeSide.from_view(
                new.get("pseudocode") if new is not None else None
            ),
            old_present=old is not None,
            new_present=new is not None,
            load_pseudocode=load_pseudocode,
        )
        if view["diff"] is not None:
            if old is None or new is None:
                raise _invalid("a paired diff requires both function endpoints")
            diff = _record(view["diff"], "structural diff")
            blocks = _block_changes(
                _block(row) for row in _rows(diff.get("blocks"), "blocks")
            )
            edges = tuple(
                _edge_change(row) for row in _rows(diff.get("edges"), "edges")
            )
            insns = tuple(_insn_edit(row) for row in _rows(diff.get("insns"), "insns"))
        elif old is None and new is not None:
            blocks, edges, insns = _one_sided(new, "added")
        elif new is None and old is not None:
            blocks, edges, insns = _one_sided(old, "removed")
        else:
            blocks, edges, insns = BlockChanges(), (), ()
        return cls(
            match_id,
            blocks,
            edges,
            insns,
            pseudocode,
            source_path=source_path,
            old_label=_side_label(old),
            new_label=_side_label(new),
            _cfg_sides=(_cfg_side(old), _cfg_side(new)),
        )


def _cfg_side(side: Mapping[str, object] | None) -> Mapping[str, object] | None:
    if side is None:
        return None
    return {key: side[key] for key in ("function", "blocks", "edges") if key in side}


def _side_label(side: Mapping[str, object] | None) -> str | None:
    function = side.get("function") if side is not None else None
    if isinstance(function, Mapping):
        name = function.get("name")
        if isinstance(name, str) and name:
            return name
        rva = function.get("entry_rva")
        if type(rva) is int and rva >= 0:
            return f"0x{rva:x}"
    return None


def _block_changes(edits: Iterator[BlockChange]) -> BlockChanges:
    groups: dict[BlockStatus, list[BlockChange]] = {
        "added": [],
        "removed": [],
        "modified": [],
        "unchanged": [],
    }
    for edit in edits:
        groups[edit.status].append(edit)
    return BlockChanges(
        added=tuple(groups["added"]),
        removed=tuple(groups["removed"]),
        modified=tuple(groups["modified"]),
        unchanged=tuple(groups["unchanged"]),
    )


def _block(row: Mapping[str, object]) -> BlockChange:
    status = cast(
        BlockStatus, _enum(row.get("status"), get_args(BlockStatus), "block status")
    )
    old = _optional(row.get("old"), lambda value: _block_id(value, "old block ID"))
    new = _optional(row.get("new"), lambda value: _block_id(value, "new block ID"))
    _check_endpoints(status, old, new)
    cost = row.get("cost")
    if isinstance(cost, bool) or not isinstance(cost, (int, float)):
        raise _invalid("invalid block cost")
    try:
        number = float(cost)
    except OverflowError as error:
        raise _invalid("invalid block cost") from error
    if not 0 <= number < math.inf:
        raise _invalid("invalid block cost")
    return BlockChange(old, new, status, number)


def _edge(value: object) -> Edge:
    row = _record(value, "edge")
    return Edge(
        _block_id(row.get("src_block"), "source block ID"),
        _block_id(row.get("dst_block"), "destination block ID"),
        _text(row.get("kind"), "edge kind"),
        _integer(row.get("case_idx"), "edge case index", minimum=-1),
    )


def _edge_change(row: Mapping[str, object]) -> EdgeChange:
    kind = cast(
        EdgeEditKind, _enum(row.get("kind"), get_args(EdgeEditKind), "edge change")
    )
    old = _optional(row.get("old"), _edge)
    new = _optional(row.get("new"), _edge)
    _check_endpoints(kind, old, new)
    return EdgeChange(kind, old, new)


def _instruction(value: object) -> InstructionView:
    row = _record(value, "instruction")
    return InstructionView(
        _block_id(row.get("block"), "instruction block ID"),
        _integer(row.get("rva"), "instruction RVA"),
        _text(row.get("mnemonic"), "instruction mnemonic"),
        _text(row.get("text"), "instruction text"),
        _text(row.get("normalized"), "instruction normalization"),
    )


def _insn_edit(row: Mapping[str, object]) -> InstructionEdit:
    kind = _insn_kind(row.get("kind"))
    old = _optional(row.get("old"), _instruction)
    new = _optional(row.get("new"), _instruction)
    _check_endpoints(kind, old, new)
    operands = tuple(_operand(row) for row in _rows(row.get("operands"), "operands"))
    return InstructionEdit(kind, old, new, operands)


def _operand(row: Mapping[str, object]) -> OperandEdit:
    kind = _insn_kind(row.get("kind"))
    old = _optional(row.get("old"), lambda value: _text(value, "old operand"))
    new = _optional(row.get("new"), lambda value: _text(value, "new operand"))
    old_index = _optional(
        row.get("old_index"), lambda value: _integer(value, "old operand index")
    )
    new_index = _optional(
        row.get("new_index"), lambda value: _integer(value, "new operand index")
    )
    _check_endpoints(kind, old, new)
    _check_endpoints(kind, old_index, new_index)
    return OperandEdit(kind, old_index, new_index, old, new)


def _one_sided(
    side: Mapping[str, object], kind: Literal["added", "removed"]
) -> tuple[BlockChanges, tuple[EdgeChange, ...], tuple[InstructionEdit, ...]]:
    def endpoints(value: _T) -> tuple[_T | None, _T | None]:
        return (None, value) if kind == "added" else (value, None)

    blocks = _block_changes(
        BlockChange(*endpoints(_block_id(row.get("id"), "block ID")), kind)
        for row in _rows(side.get("blocks", []), "side blocks")
    )
    edges = tuple(
        EdgeChange(kind, *endpoints(_edge(row)))
        for row in _rows(side.get("edges", []), "side edges")
    )
    insns = tuple(
        InstructionEdit(kind, *endpoints(_raw_instruction(row)))
        for row in _rows(side.get("instructions", []), "side instructions")
    )
    return blocks, edges, insns


def _raw_instruction(row: Mapping[str, object]) -> InstructionView:
    mnemonic = _text(row.get("mnemonic"), "instruction mnemonic")
    operands = _text(row.get("operands"), "instruction operands")
    return InstructionView(
        _block_id(row.get("block_id"), "instruction block ID"),
        _integer(row.get("rva"), "instruction RVA"),
        mnemonic,
        f"{mnemonic} {operands}" if operands else mnemonic,
        _text(row.get("norm"), "instruction normalization"),
    )


def _optional(value: object, parse: Callable[[object], _T]) -> _T | None:
    return None if value is None else parse(value)


def _record(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise _invalid(f"expected an object for {name}")
    return value


def _rows(value: object, name: str) -> Iterator[Mapping[str, object]]:
    if not isinstance(value, list):
        raise _invalid(f"expected an array for {name}")
    for row in value:
        yield _record(row, name)


def _integer(value: object, name: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value < (1 << 63):
        raise _invalid(f"invalid {name}")
    return value


def _block_id(value: object, name: str) -> int:
    return _integer(value, name, minimum=-(1 << 63))


def _text(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise _invalid(f"invalid {name}")
    return value


def _enum(value: object, choices: tuple[str, ...], name: str) -> str:
    if not isinstance(value, str) or value not in choices:
        raise _invalid(f"invalid {name}")
    return value


def _insn_kind(value: object) -> InsnEditKind:
    return cast(
        InsnEditKind, _enum(value, get_args(InsnEditKind), "instruction edit kind")
    )


def _pseudocode_status(value: object) -> PseudocodeStatus:
    return cast(
        PseudocodeStatus, _enum(value, get_args(PseudocodeStatus), "pseudocode status")
    )


def _check_endpoints(kind: str, old: object, new: object) -> None:
    if (old is not None, new is not None) != (kind != "added", kind != "removed"):
        raise _invalid(f"invalid endpoints for {kind} edit")


def _invalid(detail: str) -> PatchLensError:
    return PatchLensError(f"Invalid function view: {detail}", exit_code=5)
