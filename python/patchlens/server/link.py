"""Routes that let disassembler plugins color a binary and follow the cursor.

A plugin identifies its binary by SHA-256 and reads the colors for that side of
the session. Plugins and the web workbench publish cursor moves to a shared,
in-memory channel and long-poll it for the moves of the others.
"""

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from starlette.concurrency import run_in_threadpool

from patchlens.server._dependencies import SessionParam
from patchlens.session import Session
from patchlens.session.coloring import (
    Side,
    SideRef,
    coloring,
    find_side,
    locate,
    pair_of_match,
    side_of,
    side_refs,
)

_I64_MAX = (1 << 63) - 1
_Rva = Annotated[int, Field(ge=0, le=_I64_MAX)]
_Sha256 = Annotated[str, Field(pattern=r"^[0-9A-Fa-f]{64}$")]
_Source = Annotated[
    str,
    Field(
        pattern=r"^[a-z][a-z0-9_-]{0,31}$",
        description="Who moved the cursor, such as web or ida-3f2a.",
    ),
]
MAX_WAIT_S = 30.0


class SideResponse(BaseModel):
    pair_id: int
    side: Literal["old", "new"]
    sha256: str
    file_name: str
    image_base: int | None


class FunctionColor(BaseModel):
    match_id: int
    rva: int
    name: str | None
    status: Literal["changed", "added", "removed"]
    rank: int | None
    ranges: list[tuple[int, int]]


class BlockColor(BaseModel):
    match_id: int
    start_rva: int
    end_rva: int
    status: Literal["added", "removed", "modified"]


class ColoringResponse(BaseModel):
    side: SideResponse
    functions: list[FunctionColor]
    blocks: list[BlockColor]


class CursorTarget(BaseModel):
    side: Literal["old", "new"]
    sha256: str
    rva: int


class CursorEvent(BaseModel):
    seq: int
    source: str
    pair_id: int
    match_id: int | None
    targets: list[CursorTarget]


class CursorAtAddress(BaseModel):
    """A plugin moved to an address in its binary."""

    model_config = ConfigDict(extra="forbid")
    source: _Source
    sha256: _Sha256
    rva: _Rva


class CursorAtMatch(BaseModel):
    """The workbench selected blocks of a function relation."""

    model_config = ConfigDict(extra="forbid")
    source: _Source
    match_id: Annotated[int, Field(gt=0, le=_I64_MAX)]
    old_rva: _Rva | None = None
    new_rva: _Rva | None = None

    @model_validator(mode="after")
    def _one_side(self) -> "CursorAtMatch":
        if self.old_rva is None and self.new_rva is None:
            raise ValueError("give old_rva, new_rva or both")
        return self


class CursorChannel:
    """The latest cursor move. Waiters wake on each new move."""

    def __init__(self) -> None:
        self.seq = 0
        self.latest: CursorEvent | None = None
        self._moved: asyncio.Event | None = None

    def _event(self) -> asyncio.Event:
        if self._moved is None:
            self._moved = asyncio.Event()
        return self._moved

    def publish(self, event: CursorEvent) -> None:
        self.latest = event
        moved, self._moved = self._event(), asyncio.Event()
        moved.set()

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    async def wait(self, after: int, timeout: float) -> CursorEvent | None:
        if self.latest is not None and self.latest.seq > after:
            return self.latest
        if timeout <= 0:
            return None
        moved = self._event()
        try:
            await asyncio.wait_for(moved.wait(), timeout)
        except TimeoutError:
            return None
        if self.latest is not None and self.latest.seq > after:
            return self.latest
        return None


def _side(ref: SideRef) -> SideResponse:
    return SideResponse(
        pair_id=ref.pair_id,
        side=ref.side,
        sha256=ref.sha256,
        file_name=ref.file_name,
        image_base=ref.image_base,
    )


def _coloring(session: Session, sha256: str) -> ColoringResponse:
    ref = find_side(session.path, sha256)
    if ref is None:
        raise HTTPException(404, "No input with this SHA-256 / 会话中没有该文件")
    colors = coloring(session.path, ref)
    return ColoringResponse(
        side=_side(ref),
        functions=[
            FunctionColor(
                match_id=mark.match_id,
                rva=mark.rva,
                name=mark.name,
                status=mark.status,
                rank=mark.rank,
                ranges=list(mark.ranges),
            )
            for mark in colors.functions
        ],
        blocks=[
            BlockColor(
                match_id=mark.match_id,
                start_rva=mark.start_rva,
                end_rva=mark.end_rva,
                status=mark.status,
            )
            for mark in colors.blocks
        ],
    )


def _resolve(
    session: Session, body: CursorAtAddress | CursorAtMatch
) -> tuple[int, int | None, list[CursorTarget]]:
    path = session.path
    if isinstance(body, CursorAtAddress):
        ref = find_side(path, body.sha256)
        if ref is None:
            raise HTTPException(404, "No input with this SHA-256 / 会话中没有该文件")
        targets = [CursorTarget(side=ref.side, sha256=ref.sha256, rva=body.rva)]
        found = locate(path, ref, body.rva)
        if found is not None and found.other_rva is not None:
            other = side_of(path, ref.pair_id, ref.other)
            if other is not None:
                targets.append(
                    CursorTarget(
                        side=other.side, sha256=other.sha256, rva=found.other_rva
                    )
                )
        return ref.pair_id, found.match_id if found is not None else None, targets
    pair_id = pair_of_match(path, body.match_id)
    if pair_id is None:
        raise HTTPException(404, "Session data not found / 未找到会话数据")
    targets = []
    sides: tuple[tuple[Side, int | None], ...] = (
        ("old", body.old_rva),
        ("new", body.new_rva),
    )
    for side, rva in sides:
        if rva is None:
            continue
        ref = side_of(path, pair_id, side)
        if ref is not None:
            targets.append(CursorTarget(side=ref.side, sha256=ref.sha256, rva=rva))
    return pair_id, body.match_id, targets


def link_router() -> APIRouter:
    """Build the plugin routes; each app keeps its own cursor channel."""
    router = APIRouter(prefix="/api/link", tags=["Disassembler link"])
    channel = CursorChannel()

    @router.get("/sides")
    def get_sides(session: SessionParam) -> list[SideResponse]:
        """List the input binaries, so a plugin can find its own by SHA-256."""
        return [_side(ref) for ref in side_refs(session.path)]

    @router.get("/coloring")
    def get_coloring(
        session: SessionParam,
        sha256: Annotated[str, Query(pattern=r"^[0-9A-Fa-f]{64}$")],
    ) -> ColoringResponse:
        """Return the changed functions and blocks of one input binary."""
        return _coloring(session, sha256)

    @router.post("/cursor")
    async def post_cursor(
        session: SessionParam, body: CursorAtAddress | CursorAtMatch
    ) -> CursorEvent:
        """Publish a cursor move, with the matching address on the other side."""
        pair_id, match_id, targets = await run_in_threadpool(_resolve, session, body)
        event = CursorEvent(
            seq=channel.next_seq(),
            source=body.source,
            pair_id=pair_id,
            match_id=match_id,
            targets=targets,
        )
        channel.publish(event)
        return event

    @router.get(
        "/cursor",
        response_model=CursorEvent,
        responses={204: {"description": "No newer cursor move arrived in time"}},
    )
    async def get_cursor(
        after: Annotated[int, Query(ge=0, le=_I64_MAX)] = 0,
        wait: Annotated[float, Query(ge=0, le=MAX_WAIT_S)] = 0,
    ) -> CursorEvent | Response:
        """Return the latest move newer than `after`, waiting up to `wait` seconds."""
        event = await channel.wait(after, wait)
        return event if event is not None else Response(status_code=204)

    return router
