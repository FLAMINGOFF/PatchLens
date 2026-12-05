"""Command-line steps of `triage --llm`: settings, preview, consent and cards."""

import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import typer

from patchlens.errors import PatchLensError
from patchlens.llm import (
    Claim,
    Explanation,
    Hypothesis,
    LLMNotConfigured,
    LLMRequest,
    LLMSettings,
    resolve_llm_settings,
)
from patchlens.llm.config import NOT_CONFIGURED_ZH
from patchlens.session import Candidate

_CLAIMS = (
    ("fix", "Fix", "修复点"),
    ("root_cause", "Root cause", "根因推测"),
    ("trigger", "Trigger", "触发条件"),
)
_CONFIDENCE = {"low": "低", "medium": "中", "high": "高"}


def llm_settings(config: Path | None, chinese: bool) -> LLMSettings:
    """Resolve the model settings, with a localized message when none are set."""
    try:
        return resolve_llm_settings(config)
    except LLMNotConfigured as error:
        raise PatchLensError(
            NOT_CONFIGURED_ZH if chinese else str(error), exit_code=1
        ) from error


def _where(settings: LLMSettings) -> str:
    return settings.base_url or f"provider {settings.provider}"


def preview(
    settings: LLMSettings,
    requests: Sequence[LLMRequest],
    reused: int,
    *,
    json_output: bool,
) -> None:
    """Print the requests that would be sent. The API key is never included."""
    payload = {
        "schema": "patchlens.llm-preview/v1",
        "provider": settings.provider,
        "base_url": settings.base_url,
        "model": settings.model,
        "reused": reused,
        "requests": [request.preview() for request in requests],
    }
    typer.echo(_safe_json(payload, indent=None if json_output else 2))


def confirm(
    settings: LLMSettings, requests: Sequence[LLMRequest], *, chinese: bool
) -> None:
    """Ask before sending, or refuse when there is nobody to ask."""
    count = len(requests)
    where = _printable(_where(settings))
    model = _printable(settings.model)
    if chinese:
        notice = (
            f"--llm 会把 {count} 个候选的伪代码差异、规则命中和公告摘要发给 "
            f"{where} 上的模型 {model}。加 --preview 可以先查看完整内容。"
        )
    else:
        notice = (
            f"--llm sends the pseudocode diffs, rule hits and advisory summary of "
            f"{count} candidate{'' if count == 1 else 's'} to the model {model} at "
            f"{where}. Run with --preview to see the full requests."
        )
    if not _interactive():
        raise PatchLensError(
            notice
            + (
                " 确认后加 --yes 发送。"
                if chinese
                else " Add --yes to send them without this question."
            ),
            exit_code=1,
        )
    typer.echo(notice, err=True)
    try:
        send = typer.confirm("现在发送？" if chinese else "Send now?", err=True)
    except typer.Abort:
        send = False
    if not send:
        raise PatchLensError(
            "未发送任何内容。" if chinese else "Nothing was sent.", exit_code=1
        )


def _interactive() -> bool:
    return sys.stdin.isatty()


def progress(request: LLMRequest, chinese: bool) -> None:
    typer.echo(
        f"正在请模型解释第 {request.rank} 名"
        if chinese
        else f"Asking the model about rank {request.rank}",
        err=True,
    )


def report_failures(explanation: Explanation, *, chinese: bool) -> None:
    for failure in explanation.failures:
        reason = _printable(failure.reason)
        typer.echo(
            f"第 {failure.rank} 名没有得到可用的假设卡片：{reason}"
            if chinese
            else f"No usable hypothesis card for rank {failure.rank}: {reason}",
            err=True,
        )


def json_fields(
    explanation: Explanation, ranks: Mapping[int, int]
) -> dict[str, object]:
    """The `hypotheses` and `llm_errors` members of the triage JSON."""
    fields: dict[str, object] = {
        "hypotheses": [
            {**hypothesis.to_json(), "rank": ranks[hypothesis.match_id]}
            for hypothesis in explanation.hypotheses
        ]
    }
    if explanation.failures:
        fields["llm_errors"] = [
            {"match_id": item.match_id, "rank": item.rank, "reason": item.reason}
            for item in explanation.failures
        ]
    return fields


def print_cards(
    explanation: Explanation,
    candidates: Mapping[int, Candidate],
    *,
    chinese: bool,
) -> None:
    """Print each card after the ranking table."""
    if not explanation.hypotheses:
        return
    typer.echo("")
    typer.echo("假设卡片" if chinese else "Hypothesis cards")
    for hypothesis in explanation.hypotheses:
        candidate = candidates[hypothesis.match_id]
        typer.echo(_heading(hypothesis, candidate, chinese))
        for name, english, label in _CLAIMS:
            claim = getattr(hypothesis.card, name)
            if claim is not None:
                typer.echo(
                    f"  {label}：{_claim(claim, chinese)}"
                    if chinese
                    else f"  {english}: {_claim(claim, chinese)}"
                )
        if hypothesis.card.call_path:
            path = " > ".join(_printable(name) for name in hypothesis.card.call_path)
            typer.echo(f"  调用路径：{path}" if chinese else f"  Call path: {path}")
        for item in hypothesis.card.discarded:
            field = next(
                (zh if chinese else en for key, en, zh in _CLAIMS if key == item.field),
                item.field,
            )
            reason = _printable(item.reason)
            typer.echo(
                f"  已丢弃的{field}：{reason}"
                if chinese
                else f"  Discarded {field}: {reason}"
            )


def _heading(hypothesis: Hypothesis, candidate: Candidate, chinese: bool) -> str:
    endpoint = candidate.new if candidate.new.rva is not None else candidate.old
    name = endpoint.name or ("?" if endpoint.rva is None else f"0x{endpoint.rva:x}")
    parts = [f"#{candidate.rank} {_printable(name)}"]
    if candidate.file is not None:
        parts[0] += f" ({_printable(candidate.file)})"
    card = hypothesis.card
    if chinese:
        parts.append(f"置信度 {_CONFIDENCE[card.confidence]}")
    else:
        parts.append(f"confidence {card.confidence}")
    if card.cwe:
        parts.append(", ".join(card.cwe))
    removed = len(card.discarded)
    if chinese:
        parts.append("证据校验通过" if not removed else f"丢弃了 {removed} 条结论")
    else:
        parts.append(
            "evidence checked" if not removed else f"{removed} claims discarded"
        )
    parts.append(_printable(hypothesis.model))
    return " · ".join(parts)


def _claim(claim: Claim, chinese: bool) -> str:
    text = _printable(claim.text)
    if claim.speculative:
        return f"{text}（推测）" if chinese else f"{text} (speculative)"
    cited = []
    for item in claim.evidence:
        side = ("旧版" if item.side == "old" else "新版") if chinese else item.side
        where = []
        if item.rva is not None:
            where.append(f"0x{item.rva:x}")
        if item.line is not None:
            where.append(f"第 {item.line} 行" if chinese else f"line {item.line}")
        cited.append(f"{side} {' '.join(where)}")
    return f"{text} [{'; '.join(cited)}]"


def _printable(text: str) -> str:
    # Model output and binary names must not move the cursor or recolor the terminal.
    return "".join(character if character.isprintable() else " " for character in text)


def _safe_json(value: object, *, indent: int | None) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=indent, sort_keys=True)
    # Escape what a terminal could interpret, keeping readable non-ASCII text.
    return "".join(
        character
        if character.isprintable() or character == "\n"
        else _escape(character)
        for character in text
    )


def _escape(character: str) -> str:
    code = ord(character)
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    code -= 0x10000
    return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"
