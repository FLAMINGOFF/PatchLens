"""Render a session report as GitHub Flavored Markdown."""

import re
from collections.abc import Callable, Sequence

from patchlens.reports._html import _MESSAGES, _noise_percent
from patchlens.session import Candidate, CandidateEndpoint, SessionSummary
from patchlens.session.function_diff import Edge, FunctionDiff, InstructionView

_EXTRA = {
    "en": {"advisory_id": "Advisory", "strength": "strength"},
    "zh-CN": {"advisory_id": "公告", "strength": "强度"},
}
_PUNCTUATION = re.compile(r"([!-/:-@\[-`{-~])")
_KINDS = ("matched", "added", "removed", "inlined", "extracted", "merged")
_TERMS = ("rules", "magnitude", "reach", "advisory", "noise")


def render_markdown(
    *,
    session_name: str,
    summary: SessionSummary,
    entries: Sequence[tuple[Candidate, FunctionDiff]],
    notes: Sequence[tuple[str, str, str]] = (),
    advisory: str | None = None,
    rule_titles: Callable[[str], str | None] = lambda _: None,
    lang: str = "en",
) -> str:
    """Return a report with the same sections as the HTML report."""
    if lang not in _MESSAGES:
        raise ValueError(f"Unsupported report language {lang!r}")
    text = {**_MESSAGES[lang], **_EXTRA[lang]}
    lines = [f"# {text['report']}", "", f"{text['session']}: {_code(session_name)}"]
    lines += ["", f"## {text['summary']}", "", "| | |", "|---|---:|"]
    rows = [
        (text["pairs"], str(summary["pairs"])),
        (text["relations"], str(summary["function_matches"])),
        (text["changed"], str(summary["changed"])),
        (text["views"], str(summary["function_views"])),
        *((text[kind], str(summary["by_kind"][kind])) for kind in _KINDS),
    ]
    if "noise_ratio" in summary:
        rows.append((text["noise_ratio"], _noise_percent(summary["noise_ratio"])))
    lines += [f"| {label} | {value} |" for label, value in rows]
    if "noise_ratio" in summary:
        lines += ["", text["noise_overview"]]
    if advisory is not None:
        lines += ["", f"{text['advisory_id']}: {_code(advisory)}"]

    lines += ["", f"## {text['candidates']}", ""]
    measured = any(candidate.noise_ratio is not None for candidate, _ in entries)
    files = any(candidate.file is not None for candidate, _ in entries)
    if entries:
        header = [
            text["rank"],
            text["old_function"],
            text["new_function"],
            text["score"],
            text["rules"],
            text["changed_blocks"],
        ]
        align = ["---:", "---", "---", "---:", "---", "---:"]
        if files:
            header.insert(1, text["file"])
            align.insert(1, "---")
        if measured:
            header.append(text["noise_ratio"])
            align.append("---:")
        lines += [_row(header), _row(align)]
        for candidate, diff in entries:
            cells = [
                str(candidate.rank),
                _endpoint(candidate.old, text, cell=True),
                _endpoint(candidate.new, text, cell=True),
                f"{candidate.score:.4g}",
                ", ".join(_code(hit.rule_id, cell=True) for hit in candidate.rules)
                or "—",
                str(_changed_blocks(diff)),
            ]
            if files:
                cells.insert(
                    1,
                    "—" if candidate.file is None else _code(candidate.file, cell=True),
                )
            if measured:
                cells.append(
                    text["noise_unmeasured"]
                    if candidate.noise_ratio is None
                    else _noise_percent(candidate.noise_ratio)
                )
            lines.append(_row(cells))
    else:
        lines.append(text["empty_candidates"])

    if entries:
        lines += ["", f"## {text['functions']}"]
    for candidate, diff in entries:
        lines += _function(candidate, diff, text, rule_titles)

    if notes:
        lines += ["", f"## {text['notes']}"]
        for target, kind, value in notes:
            lines += ["", f"- {_code(target)} · {_escape(kind)}", ""]
            lines += [f"  {line}" for line in _fenced("text", value).splitlines()]
    return "\n".join(lines) + "\n"


def _function(
    candidate: Candidate,
    diff: FunctionDiff,
    text: dict[str, str],
    rule_titles: Callable[[str], str | None],
) -> list[str]:
    name = candidate.new.name or candidate.old.name
    title = _code(name) if name else f"{text['function']} #{diff.match_id}"
    lines = ["", f"### {candidate.rank}. {title}", ""]
    if candidate.file is not None:
        lines.append(f"- {text['file']}: {_code(candidate.file)}")
    lines.append(f"- {text['old_function']}: {_endpoint(candidate.old, text)}")
    lines.append(f"- {text['new_function']}: {_endpoint(candidate.new, text)}")
    lines.append(f"- {text['score']}: {candidate.score:.4g}")
    terms = ", ".join(
        f"{text[term]} {candidate.breakdown[term]:.6g}" for term in _TERMS
    )
    lines.append(f"- {text['breakdown']}: {terms}")
    if candidate.cwe:
        lines.append(f"- {text['cwe']}: {_code(', '.join(candidate.cwe))}")
    if candidate.noise_ratio is not None:
        lines.append(
            f"- {text['noise_ratio']}: {_noise_percent(candidate.noise_ratio)}"
        )
    for hit in candidate.rules:
        label = rule_titles(hit.rule_id)
        described = (
            f"{_escape(label)} ({_code(hit.rule_id)})" if label else _code(hit.rule_id)
        )
        lines.append(
            f"- {text['rules']}: {described}, {text['strength']} {hit.strength:.4g}"
        )

    blocks = (*diff.blocks.added, *diff.blocks.removed, *diff.blocks.modified)
    lines += ["", f"#### {text['block_changes']}", ""]
    if blocks:
        lines.append(
            _row([text["change"], text["old_block"], text["new_block"], text["cost"]])
        )
        lines.append(_row(["---", "---", "---", "---:"]))
        for block in blocks:
            lines.append(
                _row(
                    [
                        text[block.status],
                        "—" if block.old is None else _code(str(block.old)),
                        "—" if block.new is None else _code(str(block.new)),
                        "—" if block.cost is None else f"{block.cost:.4g}",
                    ]
                )
            )
    else:
        lines.append(text["empty_blocks"])

    if diff.edges:
        lines += ["", f"#### {text['edge_changes']}", ""]
        lines.append(_row([text["change"], text["old_edge"], text["new_edge"]]))
        lines.append(_row(["---", "---", "---"]))
        for change in diff.edges:
            lines.append(
                _row(
                    [
                        text[change.kind],
                        _edge(change.old, text),
                        _edge(change.new, text),
                    ]
                )
            )

    lines += ["", f"#### {text['instruction_changes']}", ""]
    if diff.insns:
        changes = []
        for edit in diff.insns:
            changes += _instruction("-", edit.old) + _instruction("+", edit.new)
        lines += _fenced("diff", "\n".join(changes)).splitlines()
    else:
        lines.append(text["empty_insns"])

    lines += ["", f"#### {text['pseudocode']}", ""]
    pseudocode = diff.pseudocode
    statuses = [
        f"{text[label]}: {text[side.status] if present else text['absent']}"
        for label, side, present in (
            ("old_pseudocode", pseudocode.old, pseudocode.present[0]),
            ("new_pseudocode", pseudocode.new, pseudocode.present[1]),
        )
    ]
    lines += [" · ".join(statuses), ""]
    code = pseudocode.unified()
    if code:
        lines += _fenced("diff", code.rstrip("\n")).splitlines()
    elif all(
        side.status == "ok" or not present
        for side, present in zip(
            (pseudocode.old, pseudocode.new), pseudocode.present, strict=True
        )
    ):
        lines.append(text["empty_pseudocode"])
    else:
        lines.append(text["missing_pseudocode"])
    return lines


def _changed_blocks(diff: FunctionDiff) -> int:
    blocks = diff.blocks
    return len(blocks.added) + len(blocks.removed) + len(blocks.modified)


def _instruction(sign: str, value: InstructionView | None) -> list[str]:
    if value is None:
        return []
    return [f"{sign} 0x{value.rva:x}  {_single_line(value.text)}"]


def _endpoint(
    end: CandidateEndpoint, text: dict[str, str], *, cell: bool = False
) -> str:
    if end.name is None and end.rva is None:
        return "—"
    name = _code(end.name or text["unnamed"], cell=cell)
    return name if end.rva is None else f"{name} RVA {_code(f'0x{end.rva:x}')}"


def _edge(value: Edge | None, text: dict[str, str]) -> str:
    if value is None:
        return "—"
    detail = text.get(value.kind, value.kind)
    if value.case_idx >= 0:
        detail += f" · {text['case']} {value.case_idx}"
    return f"{_code(f'{value.src_block} → {value.dst_block}')} {_escape(detail)}"


def _row(cells: Sequence[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _single_line(value: str) -> str:
    return " ".join(value.splitlines()) if value else value


def _code(value: str, *, cell: bool = False) -> str:
    """An inline code span that keeps backticks, and pipes in table cells, literal."""
    value = _single_line(value)
    if cell:
        value = value.replace("|", "\\|")
    longest = max((len(run) for run in re.findall("`+", value)), default=0)
    fence = "`" * (longest + 1)
    padded = f" {value} " if value.startswith("`") or value.endswith("`") else value
    return f"{fence}{padded}{fence}"


def _escape(value: str) -> str:
    return _PUNCTUATION.sub(r"\\\1", _single_line(value))


def _fenced(info: str, body: str) -> str:
    longest = max((len(run) for run in re.findall("`+", body)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{info}\n{body}\n{fence}"
