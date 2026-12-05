"""Check the M3 Beta acceptance from benchmark reports and tester feedback.

``bench`` reads two ``patchlens bench run --tool patchlens --json`` reports over
the same PatchBench cases, one without and one with ``--llm``. The Beta needs
Top-5 of at least 60% without the model and at least 75% with it.

``feedback`` reads the issues that the "Beta feedback" form created, as the
GitHub REST API returns them (one or more pages saved as JSON). The Beta needs
feedback from at least 20 external testers.

Both commands print a bilingual Markdown summary, write it with ``--out``, and
exit with status 1 when the bar is not met.
"""

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from patchlens.bench.comparison import parse_report

PLAIN_TOP_5 = 0.60
LLM_TOP_5 = 0.75
MIN_TESTERS = 20
FEEDBACK_LABEL = "beta-feedback"
# Headings of the issue form, as GitHub renders them in the issue body.
FIELDS = {
    "os": "操作系统 / Operating system",
    "version": "PatchLens 版本 / PatchLens version",
    "backend": "分析后端 / Analysis backend",
    "input": "对比的输入 / What you compared",
    "outcome": "修复函数是否在前五 / Was the fixed function in the top five?",
    "rating": "有用程度 / Usefulness",
    "minutes": "得到第一个结果的时间（分钟） / Minutes to the first result",
    "problems": "遇到的问题 / Problems",
    "suggestions": "建议 / Suggestions",
}
_NO_RESPONSE = "_No response_"
_HEADING = re.compile(r"^### (.+?)\s*$", re.M)


@dataclass(frozen=True)
class Summary:
    text: str
    passed: bool


def _percent(value: float | None) -> str:
    return "-" if value is None else f"{value:.1%}"


def _number(value: float | None) -> str:
    return "-" if value is None else f"{value:.3f}"


def _verdict(passed: bool) -> str:
    return "通过 / Pass" if passed else "未通过 / Fail"


# Benchmark -----------------------------------------------------------------


def _report(path: Path) -> tuple[Mapping[str, Any], list[Any]]:
    value = json.loads(path.read_text(encoding="utf-8"))
    tool, rows = parse_report(value)
    if tool != "patchlens":
        raise ValueError(f"{path} is a {tool} report; run bench with --tool patchlens")
    return value, rows


def check_bench(plain_path: Path, llm_path: Path, *, day: date) -> Summary:
    plain, plain_rows = _report(plain_path)
    llm, llm_rows = _report(llm_path)
    if "llm" in plain:
        raise ValueError(f"{plain_path} was run with --llm; give the plain run first")
    if "llm" not in llm:
        raise ValueError(f"{llm_path} was run without --llm")
    plain_cases = [row.case_id for row in plain_rows]
    if plain_cases != [row.case_id for row in llm_rows]:
        raise ValueError("The two reports cover different cases")
    if plain["patchlens_version"] != llm["patchlens_version"]:
        raise ValueError("The two reports come from different PatchLens versions")

    plain_summary, llm_summary = plain["summary"], llm["summary"]
    plain_top_5, llm_top_5 = plain_summary["top_5"], llm_summary["top_5"]
    if plain_top_5 is None or llm_top_5 is None:
        raise ValueError("The reports have no case with a labeled fix")
    plain_ok = plain_top_5 >= PLAIN_TOP_5
    llm_ok = llm_top_5 >= LLM_TOP_5
    usage = llm["llm"]
    lines = [
        "# M3 Beta 基准验收 / M3 Beta benchmark acceptance",
        "",
        f"- 日期 / Date: {day.isoformat()}",
        f"- PatchLens: {plain['patchlens_version']}",
        f"- 样本 / Cases: {plain_summary['cases']}"
        f" (带修复标签 / with a labeled fix: {plain_summary['patch_cases']})",
        f"- 模型 / Model: {usage['model']} ({usage['provider']}, {usage['base_url']})",
        "- 服务端模型 / Served models: " + (", ".join(usage["served_models"]) or "-"),
        f"- 模型调用 / Model calls: {usage['calls']}",
        "- 重排失败的样本 / Cases where reranking failed: "
        + (", ".join(usage["failed_cases"]) or "-"),
        "",
        "| 运行 / Run | Top-1 | Top-5 | Top-25 | MRR | 门槛 / Bar | 结果 / Result |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, summary, bar, ok in (
        ("不开模型 / Without model", plain_summary, PLAIN_TOP_5, plain_ok),
        ("开模型 / With model", llm_summary, LLM_TOP_5, llm_ok),
    ):
        lines.append(
            f"| {name} | {_percent(summary['top_1'])} | {_percent(summary['top_5'])} "
            f"| {_percent(summary['top_25'])} | {_number(summary['mrr'])} "
            f"| Top-5 ≥ {bar:.0%} | {_verdict(ok)} |"
        )
    missed = [
        row.case_id
        for row in llm_rows
        if row.metrics.mrr is not None and not row.metrics.top_5
    ]
    lines += [
        "",
        "开模型后仍不在前五的样本 / Cases still outside the top five with the model: "
        + (", ".join(missed) or "-"),
        "",
        f"**{_verdict(plain_ok and llm_ok)}**",
        "",
    ]
    return Summary("\n".join(lines), plain_ok and llm_ok)


# Feedback ------------------------------------------------------------------


def _fields(body: str) -> dict[str, str]:
    """Read the answers of the issue form from its rendered body."""
    headings = list(_HEADING.finditer(body))
    answers: dict[str, str] = {}
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        value = body[heading.end() : end].strip()
        answers[heading.group(1).strip()] = "" if value == _NO_RESPONSE else value
    return {key: answers.get(label, "") for key, label in FIELDS.items()}


def _issues(pages: Iterable[Path]) -> list[Mapping[str, Any]]:
    issues: dict[int, Mapping[str, Any]] = {}
    for page in pages:
        value = json.loads(page.read_text(encoding="utf-8"))
        if not isinstance(value, list):
            raise ValueError(f"{page} is not a list of issues")
        for issue in value:
            if not isinstance(issue, Mapping) or "pull_request" in issue:
                continue
            labels = {
                label.get("name") if isinstance(label, Mapping) else label
                for label in issue.get("labels", [])
            }
            if FEEDBACK_LABEL in labels:
                issues[int(issue["number"])] = issue
    return [issues[number] for number in sorted(issues)]


def _counts(values: Iterable[str]) -> str:
    counts = Counter(value or "-" for value in values)
    return ", ".join(f"{value} {count}" for value, count in counts.most_common()) or "-"


def check_feedback(
    pages: Sequence[Path], *, maintainers: Iterable[str], day: date
) -> Summary:
    excluded = {login.lower() for login in maintainers}
    reports: list[tuple[str, int, dict[str, str]]] = []
    for issue in _issues(pages):
        user = issue.get("user") or {}
        login = str(user.get("login", ""))
        if not login or login.lower() in excluded or user.get("type") == "Bot":
            continue
        reports.append((login, int(issue["number"]), _fields(issue.get("body") or "")))
    # GitHub logins ignore case.
    testers = {login.lower() for login, _, _ in reports}
    ratings = [
        int(answers["rating"][0])
        for _, _, answers in reports
        if answers["rating"][:1] in {"1", "2", "3", "4", "5"}
    ]
    passed = len(testers) >= MIN_TESTERS
    lines = [
        "# M3 Beta 试用反馈 / M3 Beta tester feedback",
        "",
        f"- 日期 / Date: {day.isoformat()}",
        f"- 外部测试者 / External testers: {len(testers)}"
        f" (门槛 / bar: {MIN_TESTERS}) — {_verdict(passed)}",
        f"- 反馈 / Reports: {len(reports)}",
        "- 平均有用程度 / Mean usefulness: "
        + (f"{sum(ratings) / len(ratings):.2f} / 5" if ratings else "-"),
        "- 操作系统 / Operating systems: "
        + _counts(answers["os"] for _, _, answers in reports),
        "- 分析后端 / Backends: "
        + _counts(answers["backend"] for _, _, answers in reports),
        "- 输入 / Inputs: " + _counts(answers["input"] for _, _, answers in reports),
        "- 修复函数在前五 / Fixed function in the top five: "
        + _counts(answers["outcome"] for _, _, answers in reports),
        "",
        "| # | 测试者 / Tester | 版本 / Version | 问题 / Problems |",
        "| --- | --- | --- | --- |",
    ]
    for login, number, answers in reports:
        problem = " ".join(answers["problems"].split())
        if len(problem) > 120:
            problem = problem[:119] + "…"
        problem = problem.replace("|", "\\|")
        lines.append(
            f"| #{number} | {login} | {answers['version'] or '-'} | {problem or '-'} |"
        )
    lines += ["", f"**{_verdict(passed)}**", ""]
    return Summary("\n".join(lines), passed)


# Command line --------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bench = commands.add_parser("bench", help="Check the PatchBench Top-5 bars.")
    bench.add_argument("plain", type=Path, help="bench run --json without --llm")
    bench.add_argument("llm", type=Path, help="bench run --json with --llm")
    feedback = commands.add_parser("feedback", help="Count the external testers.")
    feedback.add_argument("pages", type=Path, nargs="+", help="saved issue pages")
    feedback.add_argument(
        "--maintainer",
        action="append",
        default=[],
        help="GitHub login to leave out (repeatable); FLAMINGOFF is always left out",
    )
    for command in (bench, feedback):
        command.add_argument("--out", type=Path, help="also write the summary here")
        command.add_argument(
            "--date",
            type=date.fromisoformat,
            default=date.today(),
            help=argparse.SUPPRESS,
        )
    args = parser.parse_args(argv)
    try:
        if args.command == "bench":
            summary = check_bench(args.plain, args.llm, day=args.date)
        else:
            summary = check_feedback(
                args.pages, maintainers=["FLAMINGOFF", *args.maintainer], day=args.date
            )
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"beta_acceptance: {error}", file=sys.stderr)
        return 2
    print(summary.text, end="")
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(summary.text, encoding="utf-8")
    return 0 if summary.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
