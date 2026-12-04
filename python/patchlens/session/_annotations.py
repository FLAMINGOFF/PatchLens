"""Store function notes and verdicts in a local PLDB v1 session."""

import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from patchlens.errors import PatchLensError

AnnotationKind = Literal["note", "verdict"]
Verdict = Literal["confirmed", "rejected", "undecided"]
_MATCH_TARGET = re.compile(r"match:([1-9][0-9]{0,18})")


@dataclass(frozen=True, slots=True)
class Annotation:
    """One saved annotation, including legacy kinds preserved by the session."""

    id: int
    target: str
    kind: str
    value: str
    author: str | None
    created_at: str


def _match_target(match_id: int) -> str:
    if type(match_id) is not int or not 0 < match_id < (1 << 63):
        raise PatchLensError(
            "A function match ID must be a positive SQLite integer", exit_code=1
        )
    return f"match:{match_id}"


def _require_match(db: sqlite3.Connection, match_id: int) -> None:
    if (
        db.execute("SELECT 1 FROM function_match WHERE id = ?", (match_id,)).fetchone()
        is None
    ):
        raise PatchLensError(f"Unknown function match ID {match_id}", exit_code=2)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PatchLensError(f"{label} must be a nonempty string", exit_code=1)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise PatchLensError(
            f"{label} must contain valid Unicode", exit_code=1
        ) from error
    return value


def read_annotations(path: Path, match_id: int) -> list[Annotation]:
    from patchlens.session import _invalid, _read_database

    target = _match_target(match_id)
    with _read_database(path) as db:
        _require_match(db, match_id)
        rows = db.execute(
            """SELECT id, kind, value, author, created_at
               FROM annotation WHERE target = ? ORDER BY id""",
            (target,),
        ).fetchall()
    notes = []
    for annotation_id, kind, value, author, created_at in rows:
        if not (
            all(isinstance(text, str) for text in (kind, value, created_at))
            and (author is None or isinstance(author, str))
        ):
            raise _invalid(path, "invalid annotation data")
        notes.append(Annotation(annotation_id, target, kind, value, author, created_at))
    return notes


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
            and (table, database) == ("annotation", "main")
        )
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def save_annotation(
    path: Path,
    target: str,
    kind: AnnotationKind,
    value: str,
    *,
    author: str | None = None,
) -> Annotation:
    from patchlens.session import _SCHEMA_VERSION, _invalid

    match = _MATCH_TARGET.fullmatch(target) if isinstance(target, str) else None
    if match is None:
        raise PatchLensError("Expected an annotation target match:<id>", exit_code=1)
    match_id = int(match[1])
    target = _match_target(match_id)
    if kind not in ("note", "verdict"):
        raise PatchLensError("Expected an annotation kind note or verdict", exit_code=1)
    value = _text(value, "Annotation value")
    if kind == "verdict" and value not in ("confirmed", "rejected", "undecided"):
        raise PatchLensError(
            "Expected a verdict confirmed, rejected, or undecided", exit_code=1
        )
    if author is not None:
        author = _text(author, "Annotation author")

    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db, db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone() != (_SCHEMA_VERSION,):
                raise _invalid(path, "unsupported session version for annotations")
            _require_match(db, match_id)
            db.set_authorizer(_authorize_insert)
            created_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            (annotation_id,) = db.execute(
                """INSERT INTO annotation (target, kind, value, author, created_at)
                   VALUES (?, ?, ?, ?, ?) RETURNING id""",
                (target, kind, value, author, created_at),
            ).fetchone()
    except sqlite3.Error as error:
        raise _invalid(path, f"could not save annotation: {error}") from error
    return Annotation(annotation_id, target, kind, value, author, created_at)
