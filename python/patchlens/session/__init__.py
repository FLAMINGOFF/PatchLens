"""Open and inspect local PatchLens comparison sessions."""

import json
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from functools import cache
from os import PathLike
from pathlib import Path
from typing import TYPE_CHECKING, NotRequired, TypedDict

from patchlens.advisory import Advisory
from patchlens.errors import PatchLensError
from patchlens.rules.model import Rule, RuleHit
from patchlens.session._annotations import Annotation, AnnotationKind
from patchlens.session.function_diff import FunctionDiff

if TYPE_CHECKING:
    from patchlens.llm import (
        Explanation,
        Hypothesis,
        LLMRequest,
        Provider,
        Reranking,
    )

__all__ = [
    "Annotation",
    "Candidate",
    "CandidateEndpoint",
    "FunctionDiff",
    "Session",
    "SessionSummary",
    "open_session",
]

_SCHEMA_VERSION = 1
_META_KEYS = frozenset(
    {
        "schema_version",
        "patchlens_version",
        "matcher_version",
        "created_at",
        "config_json",
    }
)
_MATCH_KINDS = ("matched", "added", "removed", "inlined", "extracted", "merged")

_Column = tuple[str, str, int, int]
_ForeignKey = tuple[int, str, str, str, str, str, str]
_Table = tuple[frozenset[_Column], frozenset[_ForeignKey]]


class SessionSummary(TypedDict):
    """Session-wide counts, including all function relations in ``function_matches``."""

    schema_version: int
    pairs: int
    function_matches: int
    changed: int
    by_kind: dict[str, int]
    function_views: int
    noise_ratio: NotRequired[float]


@dataclass(frozen=True, slots=True)
class CandidateEndpoint:
    """The name and relative address of one side of a function relation."""

    name: str | None
    rva: int | None


@dataclass(frozen=True, slots=True)
class Candidate:
    """A ranked function relation with persisted rule evidence and score terms.

    `file` is the relative path of the file pair in a directory comparison.
    `llm_rank` is the position a model gave the candidate when it reranked the
    top candidates; `rank` keeps the deterministic position.
    """

    rank: int
    score: float
    match_id: int
    old: CandidateEndpoint
    new: CandidateEndpoint
    rules: tuple[RuleHit, ...]
    cwe: tuple[str, ...]
    breakdown: dict[str, float]
    noise_ratio: float | None = None
    file: str | None = None
    llm_rank: int | None = None


@dataclass(frozen=True, slots=True)
class Session:
    """A local PLDB session. Queries open their own read-only snapshots."""

    path: Path
    cache_dir: Path | None = field(
        default=None, kw_only=True, repr=False, compare=False
    )
    install_dir: Path | None = field(
        default=None, kw_only=True, repr=False, compare=False
    )

    def function_diff(self, candidate_or_match_id: Candidate | int) -> FunctionDiff:
        """Read structural differences, retrieving missing pseudocode on demand."""
        from patchlens.session._function_views import read_function_diff

        return read_function_diff(
            self.path,
            candidate_or_match_id,
            cache_dir=self.cache_dir,
            install_dir=self.install_dir,
        )

    def triage(
        self,
        *,
        advisory: str | PathLike[str] | Advisory | None = None,
        rules: str | Path | Iterable[Rule] | None = None,
        llm: bool = False,
    ) -> list[Candidate]:
        """Apply local rules, replace saved scores, and return every ranked candidate.

        `advisory` is a CVE ID, an advisory JSON file, a fetch.json manifest or an
        `Advisory`. Without one, the advisory saved by an earlier run is reused.
        With `llm`, the configured model then reranks the top candidates into
        `Candidate.llm_rank` and explains the new top; read the cards with
        `hypotheses()`. Unusable answers raise warnings.
        """
        from patchlens.session.triage import triage_session

        if llm:
            from patchlens.llm import make_provider, resolve_llm_settings

            # Check the model settings before anything is written.
            settings = resolve_llm_settings()
            provider = make_provider(settings)
        candidates = triage_session(
            self.path, advisory=advisory, rules=rules, cache_dir=self.cache_dir
        )
        if llm:
            import warnings

            from patchlens.llm import InvalidResponse, explain, llm_order, rerank

            if settings.rerank_top > 1:
                try:
                    rerank(self, settings, provider=provider)
                except InvalidResponse as error:
                    warnings.warn(f"No model ranking: {error}", stacklevel=2)
            for failure in explain(self, settings, provider=provider).failures:
                warnings.warn(
                    f"No hypothesis for match {failure.match_id}: {failure.reason}",
                    stacklevel=2,
                )
            if candidates:
                candidates = sorted(self.candidates(len(candidates)), key=llm_order)
        return candidates

    def rerank(
        self,
        *,
        config: str | Path | Mapping[str, object] | None = None,
        provider: "Provider | None" = None,
    ) -> "Reranking":
        """Let the configured model reorder the top candidates into `llm_rank`.

        The deterministic `rank` stays. Raises `InvalidResponse` when the model
        cannot order a batch.
        """
        from patchlens.llm import rerank, resolve_llm_settings

        return rerank(self, resolve_llm_settings(config), provider=provider)

    def llm_requests(
        self,
        top: int | None = None,
        *,
        config: str | Path | Mapping[str, object] | None = None,
    ) -> "list[LLMRequest]":
        """Return the hypothesis requests for the top candidates without sending them.

        This is the preview of what `explain` sends, apart from the API key.
        """
        from patchlens.llm import plan_requests, resolve_llm_settings

        return plan_requests(self, resolve_llm_settings(config), top=top)

    def explain(
        self,
        top: int | None = None,
        *,
        config: str | Path | Mapping[str, object] | None = None,
        provider: "Provider | None" = None,
    ) -> "Explanation":
        """Ask the configured model for hypothesis cards on the top candidates.

        Cards are validated and saved. A request answered by an earlier run with
        the same model and content is not sent again.
        """
        from patchlens.llm import explain, plan_requests, resolve_llm_settings

        settings = resolve_llm_settings(config)
        return explain(
            self,
            settings,
            requests=plan_requests(self, settings, top=top),
            provider=provider,
        )

    def hypotheses(self, match_id: int | None = None) -> "list[Hypothesis]":
        """Read saved hypothesis cards in ID order."""
        from patchlens.llm import read_hypotheses

        return read_hypotheses(self.path, match_id)

    def candidates(self, top: int = 10) -> list[Candidate]:
        """Read saved rankings, running default triage before the first query."""
        from patchlens.session.triage import read_candidates

        return read_candidates(self.path, top)

    def annotate(
        self,
        target: str,
        kind: AnnotationKind,
        value: str,
        *,
        author: str | None = None,
    ) -> Annotation:
        """Append a note or verdict to an existing `match:<id>` function relation."""
        from patchlens.session._annotations import save_annotation

        return save_annotation(self.path, target, kind, value, author=author)

    def annotations(self, match_id: int) -> list[Annotation]:
        """Read a function relation's annotations in ascending ID order."""
        from patchlens.session._annotations import read_annotations

        return read_annotations(self.path, match_id)

    def summary(self) -> SessionSummary:
        """Read session counts and, when available, the saved change noise ratio."""
        with _read_database(self.path) as db:
            pairs, views = db.execute(
                "SELECT (SELECT count(*) FROM pair), (SELECT count(*) FROM function_view)"
            ).fetchone()
            by_kind = dict.fromkeys(_MATCH_KINDS, 0)
            changed = 0
            for kind, marked, count in db.execute(
                "SELECT kind, changed, count(*) FROM function_match GROUP BY kind, changed"
            ):
                if kind not in by_kind or marked not in (0, 1):
                    raise _invalid(
                        self.path, "an invalid function relation kind or change flag"
                    )
                by_kind[kind] += count
                if marked == 1:
                    changed += count
            try:
                noise_ratio = _noise_summary_ratio(db)
            except (TypeError, ValueError, OverflowError, RecursionError) as error:
                raise _invalid(
                    self.path, f"invalid stored noise summary: {error}"
                ) from error

        summary: SessionSummary = {
            "schema_version": _SCHEMA_VERSION,
            "pairs": pairs,
            "function_matches": sum(by_kind.values()),
            "changed": changed,
            "by_kind": by_kind,
            "function_views": views,
        }
        if noise_ratio is not None:
            summary["noise_ratio"] = noise_ratio
        return summary


def _has_noise_analysis(db: sqlite3.Connection) -> bool:
    row = db.execute("SELECT value FROM meta WHERE key = 'noise_version'").fetchone()
    if row is None:
        return False
    if row[0] != "1":
        raise ValueError(f"unsupported noise analysis version {row[0]!r}")
    return True


def _noise_summary_ratio(db: sqlite3.Connection) -> float | None:
    if not _has_noise_analysis(db):
        return None
    row = db.execute("SELECT value FROM meta WHERE key = 'noise_summary'").fetchone()
    if row is None or not isinstance(row[0], str):
        raise ValueError("missing noise summary")
    counts = json.loads(row[0])
    if not isinstance(counts, dict) or not {"covered", "total"} <= counts.keys():
        raise ValueError("expected covered and total noise counts")
    tags = counts.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        raise ValueError("expected a list of noise tags")
    covered, total = counts["covered"], counts["total"]
    if type(covered) is not int or type(total) is not int or not 0 <= covered <= total:
        raise ValueError("noise counts must satisfy 0 <= covered <= total")
    return covered / total if total else 0.0


def open_session(
    path: str | Path,
    *,
    cache_dir: str | Path | None = None,
    install_dir: str | Path | None = None,
) -> Session:
    """Validate and open a local PLDB v1 file without retaining a connection."""
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
        if not resolved.is_file():
            raise OSError("not a regular file")
    except (OSError, RuntimeError, ValueError) as error:
        raise PatchLensError(
            f"Could not open session {path}: {error}", exit_code=2
        ) from error

    with _read_database(resolved) as db:
        _validate(db, resolved)
    try:
        cache = (
            Path(cache_dir).expanduser().resolve() if cache_dir is not None else None
        )
        install = (
            Path(install_dir).expanduser().resolve()
            if install_dir is not None
            else None
        )
    except (OSError, RuntimeError, ValueError) as error:
        raise PatchLensError(
            f"Invalid local analysis settings: {error}", exit_code=1
        ) from error
    return Session(resolved, cache_dir=cache, install_dir=install)


@contextmanager
def _read_database(path: Path) -> Iterator[sqlite3.Connection]:
    try:
        connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    except (sqlite3.Error, ValueError) as error:
        raise PatchLensError(
            f"Could not open session {path}: {error}", exit_code=2
        ) from error
    with closing(connection):
        try:
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("BEGIN")
            (version,) = connection.execute("PRAGMA user_version").fetchone()
        except sqlite3.DatabaseError as error:
            if error.sqlite_errorcode == sqlite3.SQLITE_CORRUPT:
                raise _invalid(path, str(error)) from error
            raise PatchLensError(
                f"Could not read session {path}: {error}", exit_code=2
            ) from error
        if version != _SCHEMA_VERSION:
            raise PatchLensError(
                f"Unsupported PLDB version {version} in {path} (expected {_SCHEMA_VERSION})",
                exit_code=2,
            )
        try:
            yield connection
        except sqlite3.DatabaseError as error:
            raise _invalid(path, str(error)) from error


def _validate(db: sqlite3.Connection, path: Path) -> None:
    required = _required_schema()
    missing = required.keys() - _table_names(db)
    if missing:
        raise _invalid(path, f"missing tables: {', '.join(sorted(missing))}")
    for table, (columns, foreign_keys) in required.items():
        actual_columns, actual_keys = _table_shape(db, table)
        if not columns <= actual_columns or not foreign_keys <= actual_keys:
            raise _invalid(
                path, f"invalid columns or foreign key declarations in {table}"
            )

    integrity = db.execute("PRAGMA quick_check(1)").fetchone()
    if integrity != ("ok",):
        raise _invalid(path, f"SQLite integrity check failed: {integrity}")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise _invalid(path, "foreign key check failed")

    meta = dict(db.execute("SELECT key, value FROM meta"))
    if any(not isinstance(meta.get(key), str) or not meta[key] for key in _META_KEYS):
        raise _invalid(path, "required metadata is missing or invalid")
    if meta["schema_version"] != str(_SCHEMA_VERSION):
        raise _invalid(
            path, "metadata schema version disagrees with the SQLite version"
        )
    try:
        config = json.loads(meta["config_json"])
    except (ValueError, RecursionError) as error:
        raise _invalid(path, "invalid config_json metadata") from error
    if not isinstance(config, dict):
        raise _invalid(path, "config_json metadata must be a JSON object")


def _invalid(path: Path, detail: str) -> PatchLensError:
    return PatchLensError(f"Invalid PLDB session {path}: {detail}", exit_code=5)


@cache
def _required_schema() -> dict[str, _Table]:
    from patchlens._core import _PLDB_V1_SQL

    with closing(sqlite3.connect(":memory:")) as schema:
        schema.executescript(_PLDB_V1_SQL)
        return {
            table: _table_shape(schema, table) for table in sorted(_table_names(schema))
        }


def _table_names(db: sqlite3.Connection) -> set[str]:
    return {
        name
        for (name,) in db.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
    }


def _table_shape(db: sqlite3.Connection, table: str) -> _Table:
    columns = db.execute(
        'SELECT name, upper(type), "notnull", pk FROM pragma_table_info(?)', (table,)
    )
    foreign_keys = db.execute(
        'SELECT seq, "table", "from", "to", on_update, on_delete, match '
        "FROM pragma_foreign_key_list(?)",
        (table,),
    )
    return frozenset(columns), frozenset(foreign_keys)
