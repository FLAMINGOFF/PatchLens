"""Select a local PatchLens session and read its saved data over HTTP."""

from pathlib import Path
from typing import Annotated, Literal, cast

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    ValidationError,
    WithJsonSchema,
)

from patchlens.errors import PatchLensError
from patchlens.rules.model import RuleHit
from patchlens.server._dependencies import MatchIdParam, SessionParam
from patchlens.session import CandidateEndpoint, Session, open_session
from patchlens.session._function_views import (
    read_stored_view,
    resolve_pseudocode,
    stored_pseudocode,
)
from patchlens.session.function_diff import (
    BlockStatus,
    EdgeEditKind,
    FunctionDiff,
    InsnEditKind,
    OperandEdit,
    PseudocodeDiff,
    PseudocodeSide,
)
from patchlens.session.triage import CandidateBlocks, read_saved_candidates

_I64_MAX = (1 << 63) - 1
_BlockID = Annotated[
    int,
    Field(ge=-(1 << 63), le=_I64_MAX),
    PlainSerializer(lambda value: str(value), return_type=str, when_used="json"),
    # JSON carries the signed 64-bit ID as a decimal string in every schema mode.
    WithJsonSchema(
        {
            "type": "string",
            "pattern": "^-?[0-9]{1,19}$",
            "description": "Signed 64-bit block ID as a decimal string.",
        }
    ),
]
_Relation = Literal["matched", "added", "removed", "inlined", "extracted", "merged"]
_Offset = Annotated[int, Query(ge=0, le=_I64_MAX, description="Zero-based offset.")]
_Limit = Annotated[int, Query(ge=1, le=100, description="Candidates per page.")]


class SessionCounts(BaseModel):
    schema_version: int
    pairs: int
    function_matches: int
    changed: int
    by_kind: dict[str, int]
    function_views: int
    noise_ratio: float | None = Field(
        default=None, ge=0, le=1, exclude_if=lambda ratio: ratio is None
    )


class SessionResponse(BaseModel):
    name: str
    summary: SessionCounts


class OpenSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str


class CandidateResponse(BaseModel):
    rank: int
    score: float
    match_id: int
    old: CandidateEndpoint
    new: CandidateEndpoint
    rules: tuple[RuleHit, ...]
    cwe: tuple[str, ...]
    breakdown: dict[str, float]
    blocks: CandidateBlocks | None
    module: str | None
    noise_ratio: float | None = Field(
        default=None, ge=0, le=1, exclude_if=lambda ratio: ratio is None
    )


class CandidatesResponse(BaseModel):
    ranked: bool
    total: int
    offset: int
    limit: int
    items: list[CandidateResponse]


class _StoredRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class BlockEdit(_StoredRecord):
    old: _BlockID | None
    new: _BlockID | None
    status: BlockStatus
    cost: float | None


class BlockAlignment(_StoredRecord):
    added: tuple[BlockEdit, ...]
    removed: tuple[BlockEdit, ...]
    modified: tuple[BlockEdit, ...]
    unchanged: tuple[BlockEdit, ...]


class GraphEdge(_StoredRecord):
    src_block: _BlockID
    dst_block: _BlockID
    kind: str
    case_idx: int


class EdgeEdit(_StoredRecord):
    kind: EdgeEditKind
    old: GraphEdge | None
    new: GraphEdge | None


class Instruction(_StoredRecord):
    block: _BlockID
    rva: int
    mnemonic: str
    text: str
    normalized: str


class InstructionChange(_StoredRecord):
    kind: InsnEditKind
    old: Instruction | None
    new: Instruction | None
    operands: tuple[OperandEdit, ...]


class DiffResponse(BaseModel):
    match_id: int
    kind: _Relation
    changed: bool
    view_available: bool
    old: CandidateEndpoint | None
    new: CandidateEndpoint | None
    blocks: BlockAlignment
    edges: tuple[EdgeEdit, ...]
    insns: tuple[InstructionChange, ...]


class GraphFunction(BaseModel):
    id: int
    name: str | None
    entry_rva: int


class GraphBlock(BaseModel):
    id: _BlockID
    start_rva: int
    end_rva: int
    n_insns: int
    flags: int


class ControlFlowGraph(BaseModel):
    function: GraphFunction
    blocks: list[GraphBlock]
    edges: list[GraphEdge]


class CfgResponse(BaseModel):
    match_id: int
    view_available: bool
    old: ControlFlowGraph | None
    new: ControlFlowGraph | None
    alignment: BlockAlignment


class PseudocodeResponse(BaseModel):
    match_id: int
    old: PseudocodeSide | None
    new: PseudocodeSide | None
    unified: str


def pseudocode_response(match_id: int, code: PseudocodeDiff) -> PseudocodeResponse:
    """Project a pseudocode diff into the DTO shared by the API and MCP tools."""
    old_present, new_present = code.present
    return PseudocodeResponse(
        match_id=match_id,
        old=code.old if old_present else None,
        new=code.new if new_present else None,
        unified=code.unified(),
    )


def _graph(value: object) -> ControlFlowGraph | None:
    if value is None:
        return None
    try:
        graph = ControlFlowGraph.model_validate(value, strict=True)
    except ValidationError as error:
        raise PatchLensError(
            "Invalid stored control-flow graph", exit_code=5
        ) from error
    ids = {block.id for block in graph.blocks}
    if len(ids) != len(graph.blocks) or any(
        edge.src_block not in ids or edge.dst_block not in ids for edge in graph.edges
    ):
        raise PatchLensError("Invalid stored control-flow graph endpoints", exit_code=5)
    return graph


def build_cfg_response(
    diff: FunctionDiff, *, view_available: bool | None = None
) -> CfgResponse:
    """Project a saved function diff into the shared online and offline CFG DTO."""
    if view_available is None:
        view_available = any(diff._cfg_sides) and all(
            side is None or {"function", "blocks", "edges"} <= side.keys()
            for side in diff._cfg_sides
        )
    old, new = diff._cfg_sides
    return CfgResponse(
        match_id=diff.match_id,
        view_available=view_available,
        old=_graph(old) if view_available else None,
        new=_graph(new) if view_available else None,
        alignment=BlockAlignment.model_validate(diff.blocks),
    )


def diff_response(path: Path, match_id: int) -> DiffResponse:
    """Read the saved block, edge and instruction edits of one function relation."""
    snapshot = read_stored_view(path, match_id)
    diff = FunctionDiff.from_view(match_id, snapshot.view)
    old, new = snapshot.ends.get("old"), snapshot.ends.get("new")
    return DiffResponse(
        match_id=match_id,
        kind=cast(_Relation, snapshot.kind),
        changed=snapshot.changed,
        view_available=snapshot.payload is not None,
        old=CandidateEndpoint(old.name, old.rva) if old is not None else None,
        new=CandidateEndpoint(new.name, new.rva) if new is not None else None,
        blocks=BlockAlignment.model_validate(diff.blocks),
        edges=tuple(EdgeEdit.model_validate(edge) for edge in diff.edges),
        insns=tuple(InstructionChange.model_validate(insn) for insn in diff.insns),
    )


def _session_response(session: Session) -> SessionResponse:
    return SessionResponse(
        name=session.path.name, summary=SessionCounts(**session.summary())
    )


def read_router() -> APIRouter:
    """Build routes that select a session and read existing data."""
    router = APIRouter(prefix="/api", tags=["Session"])

    @router.get("/session")
    def get_session(session: SessionParam) -> SessionResponse:
        """Return the session filename and relation counts."""
        return _session_response(session)

    @router.post("/session")
    def select_session(body: OpenSessionRequest, request: Request) -> SessionResponse:
        """Open a local .pldb file and select it after validation."""
        path = Path(body.path)
        if (
            path.suffix.lower() != ".pldb"
            or "\0" in body.path
            or "://" in body.path
            or body.path.replace("\\", "/").startswith("//")
        ):
            raise HTTPException(
                422, "Choose a local .pldb file / 请选择本地 .pldb 文件"
            )
        state = request.app.state
        try:
            session = open_session(
                path,
                cache_dir=getattr(state, "cache_dir", None),
                install_dir=getattr(state, "install_dir", None),
            )
            response = _session_response(session)
        except PatchLensError as error:
            if error.exit_code == 5:
                raise HTTPException(
                    422, "Invalid session file / 会话文件无效"
                ) from error
            raise
        state.session = session
        return response

    @router.get("/candidates")
    def get_candidates(
        session: SessionParam, offset: _Offset = 0, limit: _Limit = 50
    ) -> CandidatesResponse:
        """Return a page of saved candidates in rank order."""
        ranked, total, candidates, details = read_saved_candidates(
            session.path, offset=offset, limit=limit
        )
        return CandidatesResponse(
            ranked=ranked,
            total=total,
            offset=offset,
            limit=limit,
            items=[
                CandidateResponse(
                    rank=candidate.rank,
                    score=candidate.score,
                    match_id=candidate.match_id,
                    old=candidate.old,
                    new=candidate.new,
                    rules=candidate.rules,
                    cwe=candidate.cwe,
                    breakdown=candidate.breakdown,
                    blocks=details[candidate.match_id].blocks,
                    module=details[candidate.match_id].module,
                    noise_ratio=candidate.noise_ratio,
                )
                for candidate in candidates
            ],
        )

    @router.get("/functions/{match_id}/diff")
    def get_diff(match_id: MatchIdParam, session: SessionParam) -> DiffResponse:
        """Return the saved block, edge and instruction edits."""
        return diff_response(session.path, match_id)

    @router.get("/functions/{match_id}/cfg")
    def get_cfg(match_id: MatchIdParam, session: SessionParam) -> CfgResponse:
        """Return both saved control-flow graphs and their block alignment."""
        snapshot = read_stored_view(session.path, match_id)
        return build_cfg_response(
            FunctionDiff.from_view(match_id, snapshot.view),
            view_available=snapshot.payload is not None,
        )

    @router.get("/functions/{match_id}/pseudocode")
    def get_pseudocode(
        match_id: MatchIdParam, session: SessionParam
    ) -> PseudocodeResponse:
        """Return saved pseudocode statuses and unified diff without decompiling."""
        snapshot = read_stored_view(session.path, match_id)
        return pseudocode_response(match_id, stored_pseudocode(snapshot))

    @router.post("/functions/{match_id}/pseudocode")
    def load_pseudocode(
        match_id: MatchIdParam, session: SessionParam
    ) -> PseudocodeResponse:
        """Resolve and store local pseudocode line ranges on explicit request."""
        code = resolve_pseudocode(
            session.path,
            match_id,
            cache_dir=session.cache_dir,
            install_dir=session.install_dir,
        )
        return pseudocode_response(match_id, code)

    return router
