"""Export local PatchLens comparison reports."""

import json
from collections.abc import Iterable, Sequence
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.rules.model import Rule
from patchlens.session import Candidate, Session, _invalid, _read_database
from patchlens.session.function_diff import FunctionDiff

if TYPE_CHECKING:
    from patchlens.reports._sarif import SideInfo

__all__ = ["report"]

_Identity = tuple[str, list[tuple[int, str, str]]]
_Notes = tuple[tuple[str, str, str], ...]


def triage_payload(
    session: Session,
    candidates: Sequence[Candidate],
    *,
    diffs: Iterable[FunctionDiff] | None = None,
) -> dict[str, object]:
    """Build the shared v1 triage representation."""
    rows = [asdict(candidate) for candidate in candidates]
    for row in rows:
        if diffs is None or row["noise_ratio"] is None:
            row.pop("noise_ratio")
        if row["file"] is None:
            row.pop("file")
        if row["llm_rank"] is None:
            row.pop("llm_rank")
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


def _check_identity(path: Path, identity: _Identity) -> None:
    current, _, _ = _metadata(path)
    if identity != current:
        raise _invalid(path, "session changed while preparing the report")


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


_FORMATS = {
    "html": ".html",
    "json": ".json",
    "md": ".md",
    "sarif": ".sarif",
    "bindiff": ".BinDiff",
}
_ALIASES = {"markdown": "md"}


def report_format(fmt: object) -> str:
    """Return the canonical report format name, or raise a usage error."""
    kind = fmt.strip().lower() if isinstance(fmt, str) else None
    kind = _ALIASES.get(kind, kind) if kind is not None else None
    if kind not in _FORMATS:
        raise PatchLensError(f"Unsupported report format: {fmt!r}", exit_code=1)
    return kind


def report(
    session: Session,
    fmt: str = "html",
    out: str | Path | None = None,
    *,
    lang: str = "en",
) -> Path:
    """Write an HTML, JSON, Markdown, SARIF 2.1.0 or BinDiff 8 report."""
    from patchlens.session._function_views import iter_report_diffs, read_report_diffs

    kind = report_format(fmt)
    _language(lang)
    target = _destination(
        session.path.with_suffix(_FORMATS[kind]) if out is None else out, session.path
    )
    if kind == "bindiff":
        from patchlens.reports._bindiff import write_bindiff

        cache_dir = session.cache_dir
        if cache_dir is None:
            from patchlens.config import ConfigError, resolve_settings

            try:
                cache_dir = resolve_settings().cache_dir
            except ConfigError as error:
                raise PatchLensError(str(error), exit_code=1) from error
        return write_bindiff(session.path, target, cache_dir=cache_dir)
    identity, advisory, notes = _metadata(session.path)
    summary = session.summary()
    candidates = session.candidates(top=summary["changed"])
    if kind == "json":
        with closing(iter_report_diffs(session.path, candidates)) as views:
            payload = triage_payload(session, candidates, diffs=views)
        _check_identity(session.path, identity)
        payload["summary"] = summary
        if advisory is not None:
            payload["advisory"] = advisory
        if notes:
            payload["annotations"] = [
                {"target": target, "kind": kind, "value": value}
                for target, kind, value in notes
            ]
        text = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        return _write(target, text)

    diffs = read_report_diffs(session, candidates, pseudocode=kind in ("html", "md"))
    sides = _sides(session.path) if kind == "sarif" else ()
    _check_identity(session.path, identity)
    if kind == "sarif":
        from patchlens.reports._sarif import render_sarif

        log = render_sarif(
            session_name=session.path.name,
            summary=summary,
            sides=sides,
            candidates=candidates,
            rules=_rules(),
            advisory=advisory,
            lang=lang,
        )
        text = json.dumps(log, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    elif kind == "md":
        from patchlens.reports._markdown import render_markdown

        rules = _rules()
        text = render_markdown(
            session_name=session.path.name,
            summary=summary,
            entries=list(zip(candidates, diffs, strict=True)),
            notes=notes,
            advisory=advisory,
            rule_titles=lambda rule_id: _title(rules.get(rule_id), lang),
            lang=lang,
        )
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


def _rules() -> dict[str, Rule]:
    """Built-in rule metadata; reports name unknown rule IDs without titles."""
    from patchlens.rules import load_rules

    return {rule.id: rule for rule in load_rules()}


def _title(rule: Rule | None, lang: str) -> str | None:
    if rule is None:
        return None
    if isinstance(rule.title, str):
        return rule.title
    return rule.title.get(lang) or rule.title.get("en")


def _sides(path: Path) -> tuple["SideInfo", ...]:
    from patchlens.reports._sarif import SideInfo

    with _read_database(path) as connection:
        rows = connection.execute(
            """SELECT side, file_name, sha256, program_json FROM side
               ORDER BY pair_id, side DESC"""
        ).fetchall()
    sides = []
    for side, file_name, sha256, program_json in rows:
        try:
            image_base = json.loads(program_json)["image_base"]
        except (ValueError, TypeError, KeyError) as error:
            raise _invalid(path, f"invalid {side} program metadata") from error
        if type(image_base) is not int or image_base < 0:
            raise _invalid(path, f"invalid {side} image base")
        sides.append(SideInfo(side, file_name, sha256, image_base))
    if [side.side for side in sides] != ["old", "new"]:
        raise PatchLensError(
            "SARIF reports describe exactly one file pair", exit_code=1
        )
    return tuple(sides)


def write_function_html(diff: FunctionDiff, path: str | Path, *, lang: str) -> Path:
    """Write a standalone view of one function's changes."""
    from patchlens.reports._html import render_html

    _language(lang)
    target = _destination(path, diff.source_path)
    text = render_html(
        session_name=None, summary=None, entries=[(None, diff)], lang=lang
    )
    return _write(target, text)
