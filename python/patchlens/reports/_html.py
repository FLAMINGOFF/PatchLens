"""Render self-contained comparison documents from local session data."""

import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from patchlens.session import Candidate, SessionSummary
from patchlens.session.function_diff import FunctionDiff, PseudocodeStatus

_CFG_BUNDLE = Path(__file__).resolve().parents[1] / "server" / "_web" / "report"
_ENVIRONMENT = Environment(
    loader=FileSystemLoader(Path(__file__).with_name("templates")),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

_MESSAGES = {
    "en": {
        "report": "PatchLens comparison report",
        "single": "PatchLens function diff",
        "session": "Session",
        "skip": "Skip to report",
        "sections": "Report sections",
        "summary": "Summary",
        "pairs": "File pairs",
        "relations": "Function relations",
        "changed": "Changed functions",
        "views": "Stored function views",
        "matched": "Matched",
        "added": "Added",
        "removed": "Removed",
        "modified": "Modified",
        "inlined": "Inlined",
        "extracted": "Extracted",
        "merged": "Merged",
        "retargeted": "Retargeted",
        "inverted": "Inverted",
        "fallthrough": "Fallthrough",
        "true": "True branch",
        "false": "False branch",
        "jump": "Jump",
        "switch": "Switch",
        "case": "Case",
        "candidates": "Ranked candidates",
        "empty_candidates": "No ranked candidates.",
        "functions": "Function differences",
        "function": "Function match",
        "unnamed": "Unnamed function",
        "rank": "Rank",
        "file": "File",
        "score": "Score",
        "rules": "Rules",
        "cwe": "CWE",
        "changed_blocks": "Changed blocks",
        "old_function": "Old function",
        "new_function": "New function",
        "old_block": "Old block",
        "new_block": "New block",
        "old_edge": "Old edge",
        "new_edge": "New edge",
        "old_instruction": "Old instruction",
        "new_instruction": "New instruction",
        "old_pseudocode": "Old pseudocode",
        "new_pseudocode": "New pseudocode",
        "breakdown": "Score breakdown",
        "magnitude": "Change magnitude",
        "reach": "Reachability",
        "advisory": "Advisory",
        "noise": "Noise adjustment",
        "noise_ratio": "Change noise",
        "noise_overview": "Estimated share of analyzed changes classified as noise.",
        "noise_function": "Estimated share of changes in this function classified as noise.",
        "noise_unmeasured": "Not measured",
        "block_changes": "Block changes",
        "edge_changes": "Edge changes",
        "instruction_changes": "Instruction changes",
        "pseudocode": "Pseudocode diff",
        "change": "Change",
        "cost": "Match cost",
        "empty_blocks": "No block changes.",
        "empty_insns": "No instruction changes.",
        "empty_pseudocode": "No pseudocode changes to display.",
        "missing_pseudocode": "No unified diff is available for these pseudocode results.",
        "ok": "Available",
        "timeout": "Timed out",
        "error": "Failed",
        "unavailable": "Unavailable",
        "absent": "Not present",
        "notes": "Annotations",
        "target": "Target",
        "kind": "Kind",
        "note": "Note",
    },
    "zh-CN": {
        "report": "PatchLens 对比报告",
        "single": "PatchLens 函数差异",
        "session": "会话",
        "skip": "跳到报告正文",
        "sections": "报告章节",
        "summary": "会话概览",
        "pairs": "文件对",
        "relations": "函数关系",
        "changed": "变更函数",
        "views": "已保存的函数视图",
        "matched": "已匹配",
        "added": "新增",
        "removed": "删除",
        "modified": "修改",
        "inlined": "已内联",
        "extracted": "已提取",
        "merged": "已合并",
        "retargeted": "目标变更",
        "inverted": "分支反转",
        "fallthrough": "顺序执行",
        "true": "真分支",
        "false": "假分支",
        "jump": "跳转",
        "switch": "跳转表",
        "case": "分支编号",
        "candidates": "候选函数",
        "empty_candidates": "没有已排序的候选函数。",
        "functions": "函数差异",
        "function": "函数配对",
        "unnamed": "未命名函数",
        "rank": "名次",
        "file": "文件",
        "score": "分数",
        "rules": "规则",
        "cwe": "CWE",
        "changed_blocks": "变更块数",
        "old_function": "旧版函数",
        "new_function": "新版函数",
        "old_block": "旧版基本块",
        "new_block": "新版基本块",
        "old_edge": "旧版边",
        "new_edge": "新版边",
        "old_instruction": "旧版指令",
        "new_instruction": "新版指令",
        "old_pseudocode": "旧版伪代码",
        "new_pseudocode": "新版伪代码",
        "breakdown": "评分分解",
        "magnitude": "变化幅度",
        "reach": "可达性",
        "advisory": "公告",
        "noise": "噪声调整",
        "noise_ratio": "变更噪声比例",
        "noise_overview": "本次分析中被归为噪声的变更比例估计。",
        "noise_function": "此函数中被归为噪声的变更比例估计。",
        "noise_unmeasured": "未测量",
        "block_changes": "基本块变化",
        "edge_changes": "控制流边变化",
        "instruction_changes": "指令变化",
        "pseudocode": "伪代码差异",
        "change": "变化",
        "cost": "匹配代价",
        "empty_blocks": "基本块没有变化。",
        "empty_insns": "指令没有变化。",
        "empty_pseudocode": "没有可显示的伪代码变化。",
        "missing_pseudocode": "当前伪代码结果无法生成统一差异。",
        "ok": "可用",
        "timeout": "超时",
        "error": "失败",
        "unavailable": "不可用",
        "absent": "不存在",
        "notes": "人工标注",
        "target": "目标",
        "kind": "类型",
        "note": "内容",
    },
}


@dataclass(frozen=True, slots=True)
class _Entry:
    candidate: Candidate | None
    diff: FunctionDiff
    code: str
    old_status: PseudocodeStatus
    new_status: PseudocodeStatus
    cfg: dict[str, object] | None

    @property
    def changed_blocks(self) -> int:
        blocks = self.diff.blocks
        return len(blocks.added) + len(blocks.removed) + len(blocks.modified)


@dataclass(frozen=True, slots=True)
class _CfgBundle:
    script: str
    style: str
    script_hash: str


def _cfg_bundle() -> _CfgBundle | None:
    try:
        script = (_CFG_BUNDLE / "cfg.js").read_text(encoding="utf-8")
        style = (_CFG_BUNDLE / "cfg.css").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    if "</script" in script.lower() or "</style" in style.lower():
        raise ValueError("The report CFG bundle contains an inline HTML closing tag")
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest())
    return _CfgBundle(script, style, digest.decode("ascii"))


def _entry(
    candidate: Candidate | None, diff: FunctionDiff, *, include_cfg: bool
) -> _Entry:
    pseudocode = diff.pseudocode
    code = pseudocode.unified()
    cfg = None
    if include_cfg:
        from patchlens.server.read import build_cfg_response

        graph = build_cfg_response(diff)
        if graph.view_available:
            cfg = graph.model_dump(mode="json")
    return _Entry(
        candidate, diff, code, pseudocode.old.status, pseudocode.new.status, cfg
    )


def _noise_percent(ratio: float) -> str:
    if 0 < ratio < 0.001:
        return "<0.1%"
    return f"{ratio:.1%}".replace(".0%", "%")


def render_html(
    *,
    session_name: str | None,
    summary: SessionSummary | None,
    entries: Sequence[tuple[Candidate | None, FunctionDiff]],
    notes: Sequence[tuple[str, str, str]] = (),
    lang: str = "en",
) -> str:
    """Render a session report or one function diff without external resources."""
    if lang not in _MESSAGES:
        raise ValueError(f"Unsupported report language {lang!r}")
    bundle = _cfg_bundle() if entries else None
    records = tuple(
        _entry(candidate, diff, include_cfg=bundle is not None)
        for candidate, diff in entries
    )
    return _ENVIRONMENT.get_template("report.html").render(
        lang=lang,
        text=_MESSAGES[lang],
        session_name=session_name,
        summary=summary,
        session_noise=summary.get("noise_ratio") if summary is not None else None,
        candidate_noise=any(
            candidate is not None and candidate.noise_ratio is not None
            for candidate, _ in entries
        ),
        candidate_files=any(
            candidate is not None and candidate.file is not None
            for candidate, _ in entries
        ),
        noise_percent=_noise_percent,
        entries=records,
        notes=notes,
        cfg_bundle=bundle
        if any(record.cfg is not None for record in records)
        else None,
    )
