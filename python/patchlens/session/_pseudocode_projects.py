"""Locate saved local analysis projects for a session's pseudocode."""

import json
import re
import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from typing import NotRequired, Protocol, TypeAlias, TypedDict

from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.backends.ghidra import GhidraBackend
from patchlens.backends.ghidra._decompile import SessionCode
from patchlens.backends.ida import IdaBackend
from patchlens.backends.ida.backend import DATABASE_FILE
from patchlens.config import ConfigError, resolve_settings
from patchlens.session import _invalid, _read_database

PROJECTS_KEY = "pseudocode_projects"
DEFAULT_DECOMPILE_TIMEOUT_S = 30
_HASH = re.compile(r"[0-9a-f]{64}")
# The file that marks a saved analysis project of each backend; a reference
# without a backend names a Ghidra project.
_PROJECT_FILES = {"ghidra": "analysis.gpr", "ida": DATABASE_FILE}
PseudocodeRequest: TypeAlias = tuple[int, str, int]
# Backend, binary SHA-256, project key and analysis options.
ProjectRequests: TypeAlias = dict[tuple[str, str, str, str], set[PseudocodeRequest]]


class ProjectReference(TypedDict):
    backend: NotRequired[str]
    key: str
    analysis_options: str


class _ProjectBackend(Protocol):
    cache_dir: Path

    def available(self) -> bool: ...

    def decompile_project(
        self,
        digest: str,
        project_key: str,
        analysis_options: str,
        rvas: list[int],
        *,
        timeout_s: int,
    ) -> dict[int, SessionCode]: ...


def _project_file(cache_dir: Path, backend: str, digest: str, key: str) -> Path:
    return cache_dir / backend / digest / key / _PROJECT_FILES[backend]


def capture_project(
    binary: Path | None,
    plx: Path,
    *,
    cache_dir: Path,
    install_dir: Path | None,
    symbols: SymbolConfig,
) -> ProjectReference | None:
    """Remember the cache key and exact analysis options from a pinned PLX."""
    with closing(sqlite3.connect(f"{plx.as_uri()}?mode=ro", uri=True)) as connection:
        connection.execute("PRAGMA trusted_schema = OFF")
        row = connection.execute(
            """SELECT sha256,
                      (SELECT value FROM meta WHERE key = 'backend'),
                      (SELECT value FROM meta WHERE key = 'analysis_options'),
                      (SELECT value FROM meta WHERE key = 'project_cache_key')
               FROM program"""
        ).fetchone()
    if row is None or row[1] not in _PROJECT_FILES:
        return None
    digest, name, analysis_options, key = row
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        return None
    if not isinstance(analysis_options, str) or not analysis_options:
        return None
    if not (cache_dir.resolve() / name / digest).is_dir():
        return None
    if key is None and binary is not None:
        try:
            backend = (
                IdaBackend(cache_dir)
                if name == "ida"
                else GhidraBackend(cache_dir, install_dir=install_dir)
            )
            key = backend.project_key(binary, symbols)
        except (OSError, BackendError):
            return None
    if not isinstance(key, str) or not _HASH.fullmatch(key):
        return None
    if not _project_file(cache_dir.resolve(), name, digest, key).is_file():
        return None
    reference: ProjectReference = {"key": key, "analysis_options": analysis_options}
    if name != "ghidra":
        reference["backend"] = name
    return reference


def collect_project_requests(
    path: Path, connection: sqlite3.Connection, missing: Iterable[PseudocodeRequest]
) -> ProjectRequests:
    """Group requested session endpoints by exact project within a read snapshot."""
    by_pair: dict[int, set[tuple[str, int]]] = defaultdict(set)
    for pair_id, side, rva in missing:
        by_pair[pair_id].add((side, rva))
    if not by_pair:
        return {}
    row = connection.execute(
        "SELECT value FROM meta WHERE key = ?", (PROJECTS_KEY,)
    ).fetchone()
    if row is None:
        return {}
    try:
        projects = json.loads(row[0])
        if not isinstance(projects, dict):
            raise ValueError("expected a project map")
        work: ProjectRequests = defaultdict(set)
        for pair_id, sides in sorted(by_pair.items()):
            pair = projects.get(str(pair_id), {})
            if not isinstance(pair, dict):
                raise ValueError("expected a map of side projects")
            digests = dict(
                connection.execute(
                    "SELECT side, sha256 FROM side WHERE pair_id = ?", (pair_id,)
                )
            )
            for side, rva in sorted(sides):
                source = pair.get(side)
                if source is None:
                    continue
                digest = digests.get(side)
                if (
                    not isinstance(source, dict)
                    or source.get("backend", "ghidra") not in _PROJECT_FILES
                    or not isinstance(source.get("key"), str)
                    or not _HASH.fullmatch(source["key"])
                    or not isinstance(source.get("analysis_options"), str)
                    or not source["analysis_options"]
                    or not isinstance(digest, str)
                    or not _HASH.fullmatch(digest)
                ):
                    raise ValueError(f"invalid project reference for {side}")
                work[
                    source.get("backend", "ghidra"),
                    digest,
                    source["key"],
                    source["analysis_options"],
                ].add((pair_id, side, rva))
    except (ValueError, TypeError, RecursionError) as error:
        raise _invalid(path, str(error)) from error
    return work


def decompile_project_requests(
    requests: ProjectRequests,
    *,
    cache_dir: Path | None,
    install_dir: Path | None,
) -> dict[PseudocodeRequest, SessionCode]:
    """Decompile each project once and distribute the rows to session endpoints."""
    if not requests:
        return {}
    if cache_dir is None or install_dir is None:
        try:
            settings = resolve_settings(cache_dir=cache_dir)
        except ConfigError:
            return {}
        cache_dir = settings.cache_dir
        install_dir = install_dir or settings.ghidra_install_dir
    clients: dict[str, _ProjectBackend | None] = {}

    def client(name: str) -> _ProjectBackend | None:
        # Start each backend once, and only for the projects requested.
        if name not in clients:
            assert cache_dir is not None
            backend: _ProjectBackend = (
                IdaBackend(cache_dir)
                if name == "ida"
                else GhidraBackend(cache_dir, install_dir=install_dir)
            )
            clients[name] = backend if backend.available() else None
        return clients[name]

    result: dict[PseudocodeRequest, SessionCode] = {}
    for (name, digest, key, options), endpoints in sorted(requests.items()):
        backend = client(name)
        if (
            backend is None
            or not _project_file(backend.cache_dir, name, digest, key).is_file()
        ):
            continue
        try:
            decoded = backend.decompile_project(
                digest,
                key,
                options,
                sorted({rva for _, _, rva in endpoints}),
                timeout_s=DEFAULT_DECOMPILE_TIMEOUT_S,
            )
        except BackendError:
            continue
        for endpoint in sorted(endpoints):
            result[endpoint] = decoded.get(
                endpoint[2], {"status": "error", "text": None}
            )
    return result


def load_pseudocode(
    path: Path,
    pair_id: int,
    missing: dict[str, int],
    *,
    cache_dir: Path | None,
    install_dir: Path | None,
) -> dict[str, SessionCode]:
    """Decompile the requested sides of one function match."""
    with _read_database(path) as connection:
        requests = collect_project_requests(
            path, connection, ((pair_id, side, rva) for side, rva in missing.items())
        )
    return {
        side: code
        for (_, side, _), code in decompile_project_requests(
            requests, cache_dir=cache_dir, install_dir=install_dir
        ).items()
    }
