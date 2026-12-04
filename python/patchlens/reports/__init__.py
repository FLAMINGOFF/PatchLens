"""Export local PatchLens comparison reports."""

import json
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.session import Candidate, Session, _invalid, _read_database
from patchlens.session.function_diff import FunctionDiff

__all__ = ["report"]

_Identity = tuple[str, list[tuple[int, str, str]]]
_Notes = tuple[tuple[str, str, str], ...]


def triage_payload(
    session: Session,
    candidates: Sequence[Candidate],
    *,
    diffs: Sequence[FunctionDiff] | None = None,
) -> dict[str, object]:
    """Build the shared v1 triage representation."""
    rows = [asdict(candidate) for candidate in candidates]
    for row in rows:
        if diffs is None or row["noise_ratio"] is None:
            row.pop("noise_ratio")
    if diffs is not None:
        for row, diff in zip(rows, diffs, strict=True):
            row["blocks"] = {
                "added": len(diff.blocks.added),
                "removed": len(diff.blocks.removed),
                "modified": len(diff.blocks.modified),
            }
    return {
        "schema": "patchlens.triage/v1",
        "patchlens_version": _core.version(),
        "session": str(session.path) if diffs is None else session.path.name,
        "candidates": rows,
    }


def _metadata(path: Path) -> tuple[_Identity, str | None, _Notes]:
    from patchlens.session.triage import _identity

    with _read_database(path) as connection:
        identity = _identity(connection, path)
        advisories = connection.execute(
            "SELECT id FROM advisory ORDER BY id LIMIT 2"
        ).fetchall()
        notes = tuple(
            connection.execute("SELECT target, kind, value FROM annotation ORDER BY id")
        )
    advisory = advisories[0][0] if len(advisories) == 1 else None
    if advisory is not None and not isinstance(advisory, str):
        raise _invalid(path, "invalid advisory ID")
    if any(not isinstance(value, str) for row in notes for value in row):
        raise _invalid(path, "invalid annotation data")
    return identity, advisory, notes


def _destination(out: str | Path, source: Path | None) -> Path:
    try:
        target = Path(out).expanduser().resolve()
        same = source is not None and (
            target == source
            or target.exists()
            and source.exists()
            and target.samefile(source)
        )
    except (TypeError, ValueError, OSError, RuntimeError) as error:
        raise PatchLensError(
            f"Invalid report destination: {error}", exit_code=1
        ) from error
    if same:
        raise PatchLensError(
            "The report destination must differ from the session", exit_code=1
        )
    return target


def _write(target: Path, contents: str) -> Path:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(
            dir=target.parent, prefix=".patchlens-report-"
        ) as scratch:
            staged = Path(scratch) / "report"
            staged.write_text(contents, encoding="utf-8", newline="\n")
            staged.replace(target)
    except (OSError, UnicodeError) as error:
        raise PatchLensError(
            f"Could not write report {target}: {error}", exit_code=10
        ) from error
    return target


def _language(lang: str) -> None:
    if lang not in ("en", "zh-CN"):
        raise PatchLensError("Report language must be en or zh-CN", exit_code=1)


def report(
    session: Session,
    fmt: str = "html",
    out: str | Path | None = None,
    *,
    lang: str = "en",
) -> Path:
    """Write a single-file HTML report or a structured v1 JSON report."""
    from patchlens.session._function_views import read_report_diffs

    if not isinstance(fmt, str) or (kind := fmt.strip().lower()) not in (
        "html",
        "json",
    ):
        raise PatchLensError(f"Unsupported report format: {fmt!r}", exit_code=1)
    _language(lang)
    target = _destination(
        session.path.with_suffix(f".{kind}") if out is None else out, session.path
    )
    identity, advisory, notes = _metadata(session.path)
    summary = session.summary()
    candidates = session.candidates(top=summary["changed"])
    diffs = read_report_diffs(session, candidates, pseudocode=kind == "html")
    current, _, _ = _metadata(session.path)
    if identity != current:
        raise _invalid(session.path, "session changed while preparing the report")

    if kind == "json":
        payload = triage_payload(session, candidates, diffs=diffs)
        payload["summary"] = summary
        if advisory is not None:
            payload["advisory"] = advisory
        if notes:
            payload["annotations"] = [
                {"target": target, "kind": kind, "value": value}
                for target, kind, value in notes
            ]
        text = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    else:
        from patchlens.reports._html import render_html

        text = render_html(
            session_name=session.path.name,
            summary=summary,
            entries=list(zip(candidates, diffs, strict=True)),
            notes=notes,
            lang=lang,
        )
    return _write(target, text)


def write_function_html(diff: FunctionDiff, path: str | Path, *, lang: str) -> Path:
    """Write a standalone view of one function's changes."""
    from patchlens.reports._html import render_html

    _language(lang)
    target = _destination(path, diff.source_path)
    text = render_html(
        session_name=None, summary=None, entries=[(None, diff)], lang=lang
    )
    return _write(target, text)
