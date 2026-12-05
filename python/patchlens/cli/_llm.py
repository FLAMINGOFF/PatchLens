"""Command-line steps of `triage --llm`: settings, preview, consent and cards."""

import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

import typer

from patchlens.errors import PatchLensError
from patchlens.llm import (
    Claim,
    Explanation,
    Hypothesis,
    InvalidResponse,
    LLMNotConfigured,
    LLMRequest,
    LLMSettings,
    Provider,
    RerankRequest,
    explain,
    pending_requests,
    plan_requests,
    rerank,
    rerank_requests,
    resolve_llm_settings,
)
from patchlens.llm._rerank import _read_cache
from patchlens.llm.config import NOT_CONFIGURED_ZH
from patchlens.session import Candidate, Session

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
    reranking: Sequence[RerankRequest],
    calls: int,
    explaining: Sequence[LLMRequest],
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
        "explain_top": settings.top,
        "rerank_calls": calls,
        "reused": reused,
        "requests": [
            *(request.preview() for request in reranking),
            *(request.preview() for request in explaining),
        ],
    }
    typer.echo(_safe_json(payload, indent=None if json_output else 2))


def confirm(
    settings: LLMSettings, candidates: int, calls: int, *, chinese: bool
) -> None:
    """Ask before sending, or refuse when there is nobody to ask."""
    where = _printable(_where(settings))
    model = _printable(settings.model)
    if chinese:
        notice = (
            f"--llm 会把 {candidates} 个候选的伪代码差异、规则命中和公告摘要发给 "
            f"{where} 上的模型 {model}，约 {calls} 个请求。加 --preview 可以先查看完整内容。"
        )
    else:
        notice = (
            f"--llm sends the pseudocode diffs, rule hits and advisory summary of "
            f"{candidates} candidate{'' if candidates == 1 else 's'} to the model "
            f"{model} at {where}, in about {calls} request{'' if calls == 1 else 's'}. "
            f"Run with --preview to see the full requests."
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


@dataclass(frozen=True)
class Outcome:
    """What `triage --llm` produced."""

    explanation: Explanation
    ranks: Mapping[int, int]
    errors: tuple[dict[str, object], ...] = ()

    def json_fields(self) -> dict[str, object]:
        """The `hypotheses` and `llm_errors` members of the triage JSON."""
        fields: dict[str, object] = {
            "hypotheses": [
                {**hypothesis.to_json(), "rank": self.ranks[hypothesis.match_id]}
                for hypothesis in self.explanation.hypotheses
            ]
        }
        errors = [
            *self.errors,
            *(
                {
                    "stage": "explain",
                    "match_id": item.match_id,
                    "rank": item.rank,
                    "reason": item.reason,
                }
                for item in self.explanation.failures
            ),
        ]
        if errors:
            fields["llm_errors"] = errors
        return fields


def run(
    session: Session,
    settings: LLMSettings,
    provider: Provider | None,
    *,
    preview_only: bool,
    yes: bool,
    json_output: bool,
    verbose: bool,
    chinese: bool,
) -> Outcome | None:
    """Rerank, then explain the new top. Returns None after a preview."""
    reranking: list[RerankRequest] = []
    calls = 0
    if settings.rerank_top > 1:
        reranking, calls = rerank_requests(session, settings)
        cached = _read_cache(session)
        if all(request.digest in cached for request in reranking):
            reranking, calls = [], 0
    current = plan_requests(session, settings)
    unsent = pending_requests(session, current)
    if preview_only:
        # Reranking can move any reranked candidate to the top, so show all of them.
        everything = (
            plan_requests(session, settings, top=max(settings.top, settings.rerank_top))
            if reranking
            else current
        )
        waiting = pending_requests(session, everything)
        preview(
            settings,
            reranking,
            calls,
            waiting,
            len(everything) - len(waiting),
            json_output=json_output,
        )
        return None
    if (reranking or unsent) and not yes:
        candidates = len(
            {match for request in reranking for match in request.match_ids}
        )
        confirm(
            settings,
            max(candidates, len(unsent)),
            calls + len(unsent) if not reranking else calls + settings.top,
            chinese=chinese,
        )
    errors: list[dict[str, object]] = []
    if settings.rerank_top > 1:
        try:
            done = rerank(
                session,
                settings,
                provider=provider,
                progress=(lambda number: _rerank_progress(number, calls, chinese))
                if verbose
                else None,
            )
        except InvalidResponse as error:
            errors.append({"stage": "rerank", "reason": str(error)})
            reason = _printable(str(error))
            typer.echo(
                f"模型重排失败，保留原有名次：{reason}"
                if chinese
                else "The model reranking failed, so the ranks stay as they were: "
                + reason,
                err=True,
            )
        else:
            if verbose:
                typer.echo(
                    f"已保存前 {len(done.order)} 个候选的模型名次"
                    f"（发送 {done.calls} 个请求，复用 {done.reused} 个）"
                    if chinese
                    else f"Saved the model order of the top {len(done.order)} "
                    f"candidates ({done.calls} requests sent, {done.reused} reused)",
                    err=True,
                )
    requests = plan_requests(session, settings)
    explanation = explain(
        session,
        settings,
        requests=requests,
        provider=provider,
        progress=(lambda request: progress(request, chinese)) if verbose else None,
    )
    report_failures(explanation, chinese=chinese)
    return Outcome(
        explanation,
        {request.match_id: request.rank for request in requests},
        tuple(errors),
    )


def _rerank_progress(number: int, calls: int, chinese: bool) -> None:
    typer.echo(
        f"模型重排：第 {number} 个请求（约 {calls} 个）"
        if chinese
        else f"Reranking: request {number} of about {calls}",
        err=True,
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
    if candidate.llm_rank is not None:
        parts.append(
            f"模型名次 {candidate.llm_rank}"
            if chinese
            else f"model rank {candidate.llm_rank}"
        )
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
