"""Colors and address lookups that disassembler plugins apply to one binary.

A plugin identifies its binary by SHA-256. For that side of the session it gets
the changed, added and removed functions with their address ranges, and the
added, removed and modified blocks of each changed function. Addresses are RVAs.
"""

import json
import sqlite3
from bisect import bisect_right
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from patchlens.errors import PatchLensError
from patchlens.session import _invalid, _read_database
from patchlens.session._views import decode_function_view
from patchlens.session.function_diff import FunctionDiff

Side = Literal["old", "new"]
FunctionStatus = Literal["changed", "added", "removed"]
BlockStatus = Literal["added", "removed", "modified"]

_PAIRED = ("matched", "inlined", "extracted", "merged")


@dataclass(frozen=True, slots=True)
class SideRef:
    """One input binary of a session."""

    pair_id: int
    side: Side
    sha256: str
    file_name: str
    image_base: int | None

    @property
    def other(self) -> Side:
        return "new" if self.side == "old" else "old"


@dataclass(frozen=True, slots=True)
class FunctionMark:
    match_id: int
    rva: int
    name: str | None
    status: FunctionStatus
    rank: int | None
    ranges: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class BlockMark:
    match_id: int
    start_rva: int
    end_rva: int
    status: BlockStatus


@dataclass(frozen=True, slots=True)
class Coloring:
    side: SideRef
    functions: tuple[FunctionMark, ...]
    blocks: tuple[BlockMark, ...]


@dataclass(frozen=True, slots=True)
class Location:
    """Where an address falls, and the matching address on the other side."""

    match_id: int
    rva: int
    other_rva: int | None


@dataclass(frozen=True, slots=True)
class _Block:
    id: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class _Function:
    match_id: int
    kind: str
    changed: bool
    entry: dict[str, int | None]
    name: dict[str, str | None]
    ranges: dict[str, tuple[tuple[int, int], ...]]
    blocks: dict[str, tuple[_Block, ...]]
    aligned: tuple[tuple[int | None, int | None, str], ...]


def side_refs(path: Path) -> list[SideRef]:
    """List every input binary of the session, in pair and side order."""
    with _read_database(path) as db:
        rows = db.execute(
            "SELECT pair_id, side, sha256, file_name, program_json FROM side "
            "ORDER BY pair_id, side DESC"
        ).fetchall()
    return [_side_ref(path, row) for row in rows]


def find_side(path: Path, sha256: str) -> SideRef | None:
    """The binary with this SHA-256; the first pair when several contain it."""
    digest = sha256.strip().lower()
    for ref in side_refs(path):
        if ref.sha256.lower() == digest:
            return ref
    return None


def side_of(path: Path, pair_id: int, side: Side) -> SideRef | None:
    for ref in side_refs(path):
        if (ref.pair_id, ref.side) == (pair_id, side):
            return ref
    return None


def pair_of_match(path: Path, match_id: int) -> int | None:
    with _read_database(path) as db:
        row = db.execute(
            "SELECT pair_id FROM function_match WHERE id = ?", (match_id,)
        ).fetchone()
    return None if row is None else _integer(path, row[0], "pair ID")


def coloring(path: Path, ref: SideRef) -> Coloring:
    """The functions and blocks that changed on this side, in address order."""
    functions: list[FunctionMark] = []
    blocks: list[BlockMark] = []
    with _read_database(path) as db:
        ranks = _ranks(db, path)
        for function in _functions(db, path, ref.pair_id):
            entry = function.entry[ref.side]
            if entry is None:
                continue
            if function.kind in _PAIRED:
                if not function.changed:
                    continue
                status: FunctionStatus = "changed"
            elif function.kind == "added":
                status = "added"
            elif function.kind == "removed":
                status = "removed"
            else:
                continue
            functions.append(
                FunctionMark(
                    function.match_id,
                    entry,
                    function.name[ref.side],
                    status,
                    ranks.get(function.match_id),
                    function.ranges[ref.side] or ((entry, entry + 1),),
                )
            )
            if status != "changed":
                continue
            by_id = {block.id: block for block in function.blocks[ref.side]}
            for old, new, block_status in function.aligned:
                block_id = old if ref.side == "old" else new
                if block_status == "unchanged" or block_id is None:
                    continue
                block = by_id.get(block_id)
                if block is None:
                    raise _invalid(path, f"unknown block {block_id} in an alignment")
                blocks.append(
                    BlockMark(
                        function.match_id,
                        block.start,
                        block.end,
                        cast(BlockStatus, block_status),
                    )
                )
    functions.sort(key=lambda mark: (mark.rva, mark.match_id))
    blocks.sort(key=lambda mark: (mark.start_rva, mark.match_id))
    return Coloring(ref, tuple(functions), tuple(blocks))


def locate(path: Path, ref: SideRef, rva: int) -> Location | None:
    """Find the function relation at an address and the matching address.

    Functions with a saved view are found anywhere in their chunks, others only
    at their entry. On the other side the address maps to the aligned block, or
    to the function entry when the block has no counterpart.
    """
    with _read_database(path) as db:
        functions = list(_functions(db, path, ref.pair_id))
    for function in functions:
        side_ranges = function.ranges[ref.side]
        inside = any(low <= rva < high for low, high in side_ranges)
        if not inside and function.entry[ref.side] != rva:
            continue
        other_entry = function.entry[ref.other]
        block = _containing(function.blocks[ref.side], rva)
        if block is None:
            return Location(function.match_id, rva, other_entry)
        index = 0 if ref.side == "old" else 1
        for row in function.aligned:
            if row[index] == block.id:
                counterpart = row[1 - index]
                target = next(
                    (
                        item
                        for item in function.blocks[ref.other]
                        if item.id == counterpart
                    ),
                    None,
                )
                if target is not None:
                    offset = rva - block.start if row[2] == "unchanged" else 0
                    other = target.start + offset
                    return Location(
                        function.match_id,
                        rva,
                        other if other < target.end else target.start,
                    )
                break
        return Location(function.match_id, rva, other_entry)
    return None


def _containing(blocks: tuple[_Block, ...], rva: int) -> _Block | None:
    ordered = sorted(blocks, key=lambda block: block.start)
    index = bisect_right([block.start for block in ordered], rva) - 1
    if index >= 0 and rva < ordered[index].end:
        return ordered[index]
    return None


def _ranks(db: sqlite3.Connection, path: Path) -> dict[int, int]:
    from patchlens.session.triage import _has_scores

    if not _has_scores(db, path):
        return {}
    return {
        _integer(path, match_id, "match ID"): _integer(path, rank, "rank")
        for match_id, rank in db.execute("SELECT match_id, rank FROM finding")
    }


def _functions(db: sqlite3.Connection, path: Path, pair_id: int) -> Iterator[_Function]:
    rows = db.execute(
        """SELECT fm.id, fm.kind, fm.changed, fm.old_rva, fm.new_rva,
                  fm.old_name, fm.new_name, fv.view_zst
           FROM function_match AS fm
           LEFT JOIN function_view AS fv ON fv.match_id = fm.id
           WHERE fm.pair_id = ? ORDER BY fm.id""",
        (pair_id,),
    )
    for match_id, kind, changed, old_rva, new_rva, old_name, new_name, view in rows:
        entry = {
            "old": _optional_rva(path, old_rva),
            "new": _optional_rva(path, new_rva),
        }
        names = {
            "old": _optional_name(path, old_name),
            "new": _optional_name(path, new_name),
        }
        ranges: dict[str, tuple[tuple[int, int], ...]] = {"old": (), "new": ()}
        blocks: dict[str, tuple[_Block, ...]] = {"old": (), "new": ()}
        aligned: tuple[tuple[int | None, int | None, str], ...] = ()
        if view is not None:
            try:
                decoded = decode_function_view(view)
                for side in ("old", "new"):
                    record = decoded.get(side)
                    if isinstance(record, Mapping):
                        ranges[side] = tuple(_spans(record.get("chunks"), "chunk"))
                        blocks[side] = tuple(
                            _Block(identifier, low, high)
                            for identifier, low, high in _block_rows(
                                record.get("blocks")
                            )
                        )
                diff = FunctionDiff.from_view(match_id, decoded)
            except (PatchLensError, ValueError, TypeError) as error:
                raise _invalid(path, f"function view {match_id}: {error}") from error
            aligned = tuple(
                (change.old, change.new, change.status)
                for group in (
                    diff.blocks.added,
                    diff.blocks.removed,
                    diff.blocks.modified,
                    diff.blocks.unchanged,
                )
                for change in group
            )
        if not isinstance(kind, str) or changed not in (0, 1):
            raise _invalid(path, f"invalid function relation {match_id}")
        yield _Function(
            _integer(path, match_id, "match ID"),
            kind,
            bool(changed),
            entry,
            names,
            ranges,
            blocks,
            aligned,
        )


def _spans(value: object, name: str) -> Iterator[tuple[int, int]]:
    if not isinstance(value, list):
        raise ValueError(f"{name} list is missing")
    for item in value:
        if not isinstance(item, Mapping):
            raise ValueError(f"invalid {name}")
        low, high = item.get("start_rva"), item.get("end_rva")
        if type(low) is not int or type(high) is not int or not 0 <= low < high:
            raise ValueError(f"invalid {name} range")
        yield low, high


def _block_rows(value: object) -> Iterator[tuple[int, int, int]]:
    if not isinstance(value, list):
        raise ValueError("block list is missing")
    for item in value:
        if not isinstance(item, Mapping) or type(item.get("id")) is not int:
            raise ValueError("invalid block")
        ((low, high),) = _spans([item], "block")
        yield cast(int, item["id"]), low, high


def _side_ref(path: Path, row: tuple[object, ...]) -> SideRef:
    pair_id, side, sha256, file_name, program = row
    if side not in ("old", "new") or not isinstance(sha256, str):
        raise _invalid(path, "invalid side row")
    if not isinstance(file_name, str):
        raise _invalid(path, "invalid side file name")
    image_base = None
    try:
        record = json.loads(program) if isinstance(program, str) else None
    except (ValueError, RecursionError) as error:
        raise _invalid(path, "invalid program metadata") from error
    if isinstance(record, dict) and type(record.get("image_base")) is int:
        image_base = record["image_base"]
    return SideRef(
        _integer(path, pair_id, "pair ID"),
        side,
        sha256.lower(),
        file_name,
        image_base,
    )


def _integer(path: Path, value: object, name: str) -> int:
    if type(value) is not int:
        raise _invalid(path, f"invalid {name}")
    return value


def _optional_rva(path: Path, value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise _invalid(path, "invalid function RVA")
    return value


def _optional_name(path: Path, value: object) -> str | None:
    if value is not None and not isinstance(value, str):
        raise _invalid(path, "invalid function name")
    return value
