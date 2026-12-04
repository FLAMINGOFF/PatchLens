"""Read instruction rows and local outgoing calls from stored function views."""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel

from patchlens.server._dependencies import MatchIdParam, SessionParam
from patchlens.session import _invalid, _read_database
from patchlens.session._function_views import (
    _Endpoint,
    _endpoint,
    _side_matches,
    _Snapshot,
    _snapshot,
    read_stored_view,
)
from patchlens.session._views import decode_function_view
from patchlens.session.function_diff import _integer, _raw_instruction, _rows

_Side = Literal["old", "new"]
_Hops = Annotated[int, Query(ge=1, le=3, description="Outgoing call hop limit.")]
_MAX_NODES = 128
_MAX_EDGES = 512


class InstructionRow(BaseModel):
    block: str
    rva: int
    text: str


class InstructionsResponse(BaseModel):
    old: list[InstructionRow] | None
    new: list[InstructionRow] | None


class CallGraphNode(BaseModel):
    id: str
    name: str | None
    rva: int | None
    depth: int


class CallGraphEdge(BaseModel):
    source: str
    target: str


class CallGraph(BaseModel):
    nodes: list[CallGraphNode]
    edges: list[CallGraphEdge]
    complete: bool


class CallGraphResponse(BaseModel):
    old: CallGraph | None
    new: CallGraph | None


@dataclass(frozen=True, slots=True)
class _SavedFunction:
    endpoint: _Endpoint
    callees: list[int] | None


def _instructions(view: _Snapshot, side: _Side) -> list[InstructionRow] | None:
    if side not in view.ends:
        return None
    if view.payload is None:
        return []
    records = _rows(view.view[side].get("instructions"), "side instructions")
    instructions = sorted(
        map(_raw_instruction, records), key=lambda insn: (insn.rva, insn.block)
    )
    return [
        InstructionRow(block=str(insn.block), rva=insn.rva, text=insn.text)
        for insn in instructions
    ]


def _callees(body: Mapping[str, object], caller: int, path: Path) -> list[int]:
    targets = set()
    for call in _rows(body.get("calls"), "side calls"):
        if _integer(call.get("caller_id"), "call owner", minimum=1) != caller:
            raise _invalid(path, "stored call does not belong to its function")
        callee = call.get("callee_id")
        if callee is not None:
            targets.add(_integer(callee, "callee ID", minimum=1))
    # Keep one extra item so the traversal can detect truncation.
    return sorted(targets)[: _MAX_EDGES + 1]


def _saved_functions(
    db: sqlite3.Connection,
    path: Path,
    pair_id: int,
    side: _Side,
    ids: set[int],
    *,
    with_calls: bool,
) -> dict[int, _SavedFunction]:
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    payload = "fv.view_zst" if with_calls else "NULL"
    # A function can appear in several relations. Prefer one with a saved view.
    rows = db.execute(
        f"""SELECT fm.{side}_fid, fm.{side}_rva, fm.{side}_name, {payload}
            FROM function_match AS fm
            LEFT JOIN function_view AS fv ON fv.match_id = fm.id
            WHERE fm.pair_id = ? AND fm.{side}_fid IN ({placeholders})
            ORDER BY fm.{side}_fid, fv.match_id IS NULL, fm.id""",
        (pair_id, *sorted(ids)),
    )
    result: dict[int, _SavedFunction] = {}
    for fid, rva, name, data in rows:
        if fid in result:
            continue
        endpoint = _endpoint(path, fid, rva, name)
        if endpoint is None:
            raise _invalid(path, "missing endpoint in stored call graph")
        callees = None
        if data is not None:
            body = decode_function_view(data)[side]
            if not _side_matches(body, endpoint):
                raise _invalid(
                    path, "stored call graph function does not match endpoint"
                )
            callees = _callees(body, endpoint.fid, path)
        result[endpoint.fid] = _SavedFunction(endpoint, callees)
    return result


def _callgraph(
    db: sqlite3.Connection, path: Path, view: _Snapshot, side: _Side, hops: int
) -> CallGraph | None:
    root = view.ends.get(side)
    if root is None:
        return None

    complete = True
    endpoints = {root.fid: root}
    depths = {root.fid: 0}
    frontier = {root.fid}
    edges: set[tuple[int, int]] = set()
    for depth in range(1, hops + 1):
        if depth == 1 and view.payload is not None:
            bodies = {
                root.fid: _SavedFunction(
                    root, _callees(view.view[side], root.fid, path)
                )
            }
        else:
            bodies = _saved_functions(
                db, path, view.pair_id, side, frontier, with_calls=True
            )
        next_frontier = set()
        for caller in sorted(frontier):
            body = bodies.get(caller)
            if body is None or body.callees is None:
                complete = False
                continue
            endpoints[caller] = body.endpoint
            for callee in body.callees:
                if len(edges) == _MAX_EDGES:
                    complete = False
                    break
                if callee not in depths:
                    if len(depths) == _MAX_NODES:
                        complete = False
                        continue
                    depths[callee] = depth
                    next_frontier.add(callee)
                edges.add((caller, callee))
        if not next_frontier or len(edges) == _MAX_EDGES:
            if next_frontier and depth < hops:
                complete = False
            break
        frontier = next_frontier

    unnamed = depths.keys() - endpoints.keys()
    leaves = _saved_functions(db, path, view.pair_id, side, unnamed, with_calls=False)
    endpoints.update((fid, target.endpoint) for fid, target in leaves.items())
    nodes = []
    for fid, depth in sorted(depths.items(), key=lambda row: (row[1], row[0])):
        endpoint = endpoints.get(fid)
        nodes.append(
            CallGraphNode(
                id=str(fid),
                name=endpoint.name if endpoint is not None else None,
                rva=endpoint.rva if endpoint is not None else None,
                depth=depth,
            )
        )
    return CallGraph(
        nodes=nodes,
        edges=[
            CallGraphEdge(source=str(src), target=str(dst))
            for src, dst in sorted(edges)
        ],
        complete=complete and depths.keys() <= endpoints.keys(),
    )


def detail_router() -> APIRouter:
    """Expose read-only details without starting analysis or decompilation."""
    router = APIRouter(prefix="/api", tags=["Session"])

    @router.get("/functions/{match_id}/instructions")
    def get_instructions(
        match_id: MatchIdParam, session: SessionParam
    ) -> InstructionsResponse:
        """Return all saved instructions in address order for each existing side."""
        view = read_stored_view(session.path, match_id)
        return InstructionsResponse(
            old=_instructions(view, "old"), new=_instructions(view, "new")
        )

    @router.get("/functions/{match_id}/callgraph")
    def get_callgraph(
        match_id: MatchIdParam, session: SessionParam, hops: _Hops = 1
    ) -> CallGraphResponse:
        """Return saved internal outgoing calls, capped at 128 nodes and 512 edges per side."""
        with _read_database(session.path) as db:
            view = _snapshot(db, session.path, match_id)
            return CallGraphResponse(
                old=_callgraph(db, session.path, view, "old", hops),
                new=_callgraph(db, session.path, view, "new", hops),
            )

    return router
