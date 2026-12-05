"""Explain a session's top candidates and keep the validated cards in the session."""

import json
import sqlite3
from collections.abc import Callable, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from patchlens.errors import PatchLensError
from patchlens.llm._cards import (
    CARD_SCHEMA,
    Card,
    InvalidResponse,
    card_from_record,
    card_record,
    validate_card,
)
from patchlens.llm._prompt import LLMRequest, build_request, load_code
from patchlens.llm._provider import Provider, make_provider
from patchlens.llm.config import LLMSettings
from patchlens.session import Candidate, Session, _invalid, _read_database


@dataclass(frozen=True, slots=True)
class Hypothesis:
    """A saved hypothesis card for one ranked function relation."""

    id: int
    match_id: int
    model: str
    card: Card
    created_at: str
    request_sha256: str | None = None

    @property
    def validated(self) -> bool:
        return self.card.validated

    def to_json(self) -> dict[str, object]:
        return {
            "id": self.id,
            "match_id": self.match_id,
            "model": self.model,
            "created_at": self.created_at,
            "validated": self.validated,
            **card_record(self.card),
        }


@dataclass(frozen=True, slots=True)
class Failure:
    """A request whose answer was not a usable card. Nothing was saved for it."""

    match_id: int
    rank: int
    reason: str


@dataclass(frozen=True, slots=True)
class Explanation:
    """The cards for the requested candidates, in rank order, and the failures."""

    hypotheses: tuple[Hypothesis, ...] = ()
    failures: tuple[Failure, ...] = ()
    reused: int = field(default=0)


def plan_requests(
    session: Session, settings: LLMSettings, *, top: int | None = None
) -> list[LLMRequest]:
    """Build the requests for the saved top candidates, ranking on first use.

    Candidates follow the model's order when the session has one, then the
    deterministic rank. A candidate with neither rule hits nor a pseudocode diff
    is left out.
    """
    from patchlens.session.triage import _identity, _stored_advisory

    count = settings.top if top is None else top
    if type(count) is not int or count < 1:
        raise PatchLensError("The LLM candidate count must be positive", exit_code=1)
    pool = session.candidates(max(count, settings.rerank_top))
    candidates = sorted(pool, key=llm_order)[:count]
    with _read_database(session.path) as db:
        identity = _identity(db, session.path)
        advisory = _stored_advisory(db)
    requests = []
    for candidate in candidates:
        diff = session.function_diff(candidate)
        request = build_request(
            candidate,
            diff,
            model=settings.model,
            advisory=advisory,
            code=load_code(diff),
        )
        # Without rule hits or a pseudocode diff the model has nothing to cite.
        if candidate.rules or any(request.shown.lines.values()):
            requests.append(replace(request, identity=identity))
    return requests


def llm_order(candidate: Candidate) -> tuple[bool, int, int]:
    """Sort key: the model's order first, then the deterministic rank."""
    return (candidate.llm_rank is None, candidate.llm_rank or 0, candidate.rank)


def pending_requests(
    session: Session, requests: Sequence[LLMRequest]
) -> list[LLMRequest]:
    """Leave out requests that an earlier run already answered."""
    return [request for request in requests if _answered(session, request) is None]


def explain(
    session: Session,
    settings: LLMSettings,
    *,
    requests: Sequence[LLMRequest] | None = None,
    provider: Provider | None = None,
    progress: Callable[[LLMRequest], None] | None = None,
) -> Explanation:
    """Send each unanswered request, validate the answer and save the card.

    A card is saved as soon as it arrives, so an interrupted run keeps them.
    Answers that are not cards are reported as failures. Network and service
    errors stop the run.
    """
    if requests is None:
        requests = plan_requests(session, settings)
    hypotheses: list[Hypothesis] = []
    failures: list[Failure] = []
    reused = 0
    for request in requests:
        earlier = _answered(session, request)
        if earlier is not None:
            hypotheses.append(earlier)
            reused += 1
            continue
        if provider is None:
            provider = make_provider(settings)
        if progress is not None:
            progress(request)
        try:
            card = validate_card(
                provider.complete(request.messages, request.json_schema),
                request.shown,
            )
        except InvalidResponse as error:
            failures.append(Failure(request.match_id, request.rank, str(error)))
            continue
        hypotheses.append(_save(session.path, request, card))
    return Explanation(tuple(hypotheses), tuple(failures), reused)


def read_hypotheses(path: Path, match_id: int | None = None) -> list[Hypothesis]:
    """Read saved cards in ID order, for one function relation or all of them."""
    if match_id is not None and (type(match_id) is not int or match_id < 1):
        raise PatchLensError(
            "A function match ID must be a positive SQLite integer", exit_code=1
        )
    query = "SELECT id, finding_id, model, card_json, created_at FROM hypothesis"
    with _read_database(path) as db:
        rows = (
            db.execute(f"{query} ORDER BY id").fetchall()
            if match_id is None
            else db.execute(
                f"{query} WHERE finding_id = ? ORDER BY id", (match_id,)
            ).fetchall()
        )
    return [_hypothesis(path, row) for row in rows]


def _hypothesis(path: Path, row: tuple[object, ...]) -> Hypothesis:
    identifier, finding, model, payload, created_at = row
    try:
        if not isinstance(payload, str):
            raise ValueError("card is not text")
        record = json.loads(payload)
        if not isinstance(record, dict) or record.get("schema") != CARD_SCHEMA:
            raise ValueError("unsupported card schema")
        digest = record.get("request_sha256")
        if (
            type(identifier) is not int
            or type(finding) is not int
            or not isinstance(model, str)
            or not isinstance(created_at, str)
            or (digest is not None and not isinstance(digest, str))
        ):
            raise ValueError("invalid hypothesis row")
        return Hypothesis(
            identifier, finding, model, card_from_record(record), created_at, digest
        )
    except (ValueError, RecursionError) as error:
        raise _invalid(path, f"invalid hypothesis {identifier}: {error}") from error


def _answered(session: Session, request: LLMRequest) -> Hypothesis | None:
    for hypothesis in reversed(read_hypotheses(session.path, request.match_id)):
        if (
            hypothesis.model == request.model
            and hypothesis.request_sha256 == request.digest
        ):
            return hypothesis
    return None


def _authorize_insert(
    action: int,
    table: str | None,
    _column: str | None,
    database: str | None,
    trigger: str | None,
) -> int:
    if trigger is None and (
        action
        in (sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION)
        or (
            action == sqlite3.SQLITE_INSERT
            and (table, database) == ("hypothesis", "main")
        )
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _save(path: Path, request: LLMRequest, card: Card) -> Hypothesis:
    from patchlens.session import _SCHEMA_VERSION
    from patchlens.session.triage import _identity

    record = {
        "schema": CARD_SCHEMA,
        "request_sha256": request.digest,
        **card_record(card),
    }
    payload = json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False)
    created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db, db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone() != (_SCHEMA_VERSION,):
                raise _invalid(path, "unsupported session version for hypotheses")
            if request.identity is not None and _identity(db, path) != request.identity:
                raise _invalid(
                    path, "the session was replaced while the model answered"
                )
            if (
                db.execute(
                    "SELECT 1 FROM finding WHERE id = ? AND match_id = ?",
                    (request.match_id, request.match_id),
                ).fetchone()
                is None
            ):
                raise _invalid(
                    path, f"finding {request.match_id} disappeared during the request"
                )
            db.set_authorizer(_authorize_insert)
            (identifier,) = db.execute(
                """INSERT INTO hypothesis (finding_id, model, card_json, validated,
                                           created_at)
                   VALUES (?, ?, ?, ?, ?) RETURNING id""",
                (
                    request.match_id,
                    request.model,
                    payload,
                    int(card.validated),
                    created_at,
                ),
            ).fetchone()
    except sqlite3.Error as error:
        raise PatchLensError(
            f"Could not save the hypothesis in {path}: {error}", exit_code=2
        ) from error
    return Hypothesis(
        identifier, request.match_id, request.model, card, created_at, request.digest
    )
