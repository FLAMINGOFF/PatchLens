"""Validate decompiler output and append it to a local PLX snapshot."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NotRequired, TypedDict, cast

import zstandard

from patchlens.backends.base import BackendError

_MAX_RVA = (1 << 63) - 1
_MAX_TIMEOUT_S = (1 << 31) - 1
_DATA_WRITES = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE}


class AstRow(TypedDict):
    id: int
    parent: int | None
    kind: str
    label: str | None
    line: int | None
    min_rva: int | None
    max_rva: int | None


class FunctionCode(TypedDict):
    rva: int
    status: Literal["ok", "timeout", "error"]
    text: str | None
    nodes: list[AstRow]


class CodeLine(TypedDict):
    line: int
    min_rva: int
    max_rva: int


class SessionCode(TypedDict):
    status: Literal["ok", "timeout", "error"]
    text: str | None
    lines: NotRequired[list[CodeLine]]


class DecompileRequest(TypedDict):
    digest: str
    projects: list[str]
    analysis_options: str
    rvas: list[int]
    timeout_s: int
    include_ast: bool


@dataclass(frozen=True)
class PlxTarget:
    digest: str
    version: str
    analysis_options: str
    project_key: str | None
    functions: tuple[tuple[int, int], ...]
    backend: str = "ghidra"


def requested_rvas(rvas: list[int], timeout_s: int) -> list[int]:
    if type(timeout_s) is not int or not 1 <= timeout_s <= _MAX_TIMEOUT_S:
        raise ValueError("Decompilation timeout must be a positive Java integer")
    if any(type(rva) is not int or not 0 <= rva <= _MAX_RVA for rva in rvas):
        raise ValueError("Decompilation RVAs must be nonnegative SQLite integers")
    return sorted(set(rvas))


def _target(connection: sqlite3.Connection, rvas: list[int], backend: str) -> PlxTarget:
    if connection.execute("PRAGMA user_version").fetchone() != (1,):
        raise BackendError("Decompilation requires PLX v1", exit_code=2)
    rows = connection.execute("SELECT sha256 FROM program").fetchall()
    metadata = dict(connection.execute("SELECT key, value FROM meta"))
    version = metadata.get("backend_version")
    options = metadata.get("analysis_options")
    project_key = metadata.get("project_cache_key")
    if (
        len(rows) != 1
        or not isinstance(rows[0][0], str)
        or metadata.get("backend") != backend
        or not isinstance(version, str)
        or not isinstance(options, str)
        or project_key is not None
        and not isinstance(project_key, str)
    ):
        raise BackendError(f"PLX has invalid {backend} backend metadata", exit_code=2)
    functions: list[tuple[int, int]] = []
    for rva in rvas:
        function = connection.execute(
            "SELECT id FROM function WHERE entry_rva = ?", (rva,)
        ).fetchone()
        if function is None:
            raise BackendError(
                f"PLX does not contain function RVA {rva:#x}", exit_code=2
            )
        functions.append((rva, function[0]))
    return PlxTarget(
        rows[0][0], version, options, project_key, tuple(functions), backend
    )


def read_plx(path: Path, rvas: list[int], *, backend: str = "ghidra") -> PlxTarget:
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("BEGIN")
            return _target(db, rvas, backend)
    except sqlite3.Error as error:
        raise BackendError(f"Cannot read PLX {path}: {error}", exit_code=2) from error


def _optional_integer(value: object, minimum: int) -> bool:
    return value is None or type(value) is int and minimum <= value <= _MAX_RVA


def _valid_node(value: object, index: int) -> bool:
    if not isinstance(value, dict) or set(value) != {
        "id",
        "parent",
        "kind",
        "label",
        "line",
        "min_rva",
        "max_rva",
    }:
        return False
    parent = value["parent"]
    lower = value["min_rva"]
    upper = value["max_rva"]
    return (
        type(value["id"]) is int
        and value["id"] == index
        and (
            parent is None
            if index == 0
            else type(parent) is int and 0 <= parent < index
        )
        and isinstance(value["kind"], str)
        and bool(value["kind"])
        and (value["label"] is None or isinstance(value["label"], str))
        and _optional_integer(value["line"], 1)
        and _optional_integer(lower, 0)
        and _optional_integer(upper, 0)
        and (lower is None or upper is None or lower <= upper)
    )


def read_results(
    path: Path, rvas: list[int], *, include_ast: bool
) -> list[FunctionCode]:
    result = json.loads(path.read_text(encoding="utf-8"))
    return validate_results(result, rvas, include_ast=include_ast)


def validate_results(
    result: object, rvas: list[int], *, include_ast: bool
) -> list[FunctionCode]:
    """Check one decoded result per requested RVA, in request order."""
    if not isinstance(result, list) or len(result) != len(rvas):
        raise ValueError("wrong number of function results")
    for row, rva in zip(result, rvas, strict=True):
        if not isinstance(row, dict) or set(row) != {"rva", "status", "text", "nodes"}:
            raise ValueError("invalid function result")
        if (
            type(row["rva"]) is not int
            or row["rva"] != rva
            or not isinstance(row["nodes"], list)
        ):
            raise ValueError("invalid function RVA or token tree")
        if row["status"] == "ok":
            if not isinstance(row["text"], str) or not row["text"].strip():
                raise ValueError("successful function result lacks C text")
            if bool(row["nodes"]) != include_ast or not all(
                _valid_node(node, index) for index, node in enumerate(row["nodes"])
            ):
                raise ValueError("invalid Clang token tree")
        elif (
            row["status"] not in ("timeout", "error")
            or row["text"] is not None
            or row["nodes"]
        ):
            raise ValueError("invalid unsuccessful function result")
    return cast(list[FunctionCode], result)


def session_code(result: FunctionCode) -> SessionCode:
    """Project the decompiler's addressed leaf tokens onto their printed lines."""
    status, text = result["status"], result["text"]
    if status != "ok" or text is None:
        return {"status": status, "text": text}
    nodes = result["nodes"]
    parents = {node["parent"] for node in nodes}
    spans: set[tuple[int, int, int]] = set()
    last_line = len(text.splitlines())
    for node in nodes:
        if node["id"] in parents:
            # Group bounds summarize multiple lines and do not belong to one line.
            continue
        line, lower, upper = node["line"], node["min_rva"], node["max_rva"]
        if line is None or line > last_line or lower is None or upper is None:
            continue
        spans.add((line, lower, upper))
    return {
        "status": status,
        "text": text,
        "lines": [
            {"line": line, "min_rva": start, "max_rva": end}
            for line, start, end in sorted(spans)
        ],
    }


def _authorize_append(
    action: int,
    table: str | None,
    _column: str | None,
    database: str | None,
    source: str | None,
) -> int:
    if (
        source is not None
        or action in _DATA_WRITES
        and (database != "main" or table not in {"pseudocode", "ast_node"})
    ):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def write_plx(path: Path, target: PlxTarget, results: list[FunctionCode]) -> None:
    compressor = zstandard.ZstdCompressor(level=3)
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("PRAGMA trusted_schema = OFF")
            db.set_authorizer(_authorize_append)
            with db:
                db.execute("BEGIN IMMEDIATE")
                rvas = [rva for rva, _ in target.functions]
                if _target(db, rvas, target.backend) != target:
                    raise BackendError("PLX changed during decompilation", exit_code=2)
                for (_, function_id), row in zip(
                    target.functions, results, strict=True
                ):
                    text = row["text"]
                    compressed = (
                        compressor.compress(text.encode("utf-8"))
                        if text is not None
                        else None
                    )
                    db.execute(
                        """INSERT INTO pseudocode (function_id, status, text_zst) VALUES (?, ?, ?)
                           ON CONFLICT (function_id) DO UPDATE SET
                               status = excluded.status, text_zst = excluded.text_zst""",
                        (function_id, row["status"], compressed),
                    )
                    db.execute(
                        "DELETE FROM ast_node WHERE function_id = ?", (function_id,)
                    )
                    db.executemany(
                        """INSERT INTO ast_node
                               (function_id, id, parent, kind, label, line, min_rva, max_rva)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            (
                                function_id,
                                node["id"],
                                node["parent"],
                                node["kind"],
                                node["label"],
                                node["line"],
                                node["min_rva"],
                                node["max_rva"],
                            )
                            for node in row["nodes"]
                        ),
                    )
    except (sqlite3.Error, UnicodeError, zstandard.ZstdError) as error:
        raise BackendError(
            f"Cannot append decompilation to PLX {path}: {error}", exit_code=5
        ) from error
