"""Check the Beta acceptance script on generated reports and issue pages."""

import json
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml
from patchlens.bench.metrics import Metrics
from patchlens.bench.runner import BenchmarkResult, summarize

from scripts.beta_acceptance import FEEDBACK_LABEL, FIELDS, main

ROOT = Path(__file__).resolve().parents[1]
DAY = "2026-12-05"


def _report(ranks: list[int | None], *, llm: bool = False) -> dict[str, Any]:
    """A PatchLens report with one case per rank of the fixed function."""
    rows = []
    for index, rank in enumerate(ranks):
        metrics = Metrics(
            0.98,
            None if rank is None else rank == 1,
            None if rank is None else rank <= 5,
            None if rank is None else rank <= 25,
            None if rank is None else 1.0 / rank,
        )
        rows.append(
            BenchmarkResult(f"case-{index:02d}", "pe-x64", "debug", metrics, 2.0)
        )
    report: dict[str, Any] = {
        "schema": "patchlens.bench/v1",
        "patchlens_version": "0.2.0b1",
        "tool": "patchlens",
        "rows": [asdict(row) for row in rows],
        "summary": asdict(summarize(rows)),
    }
    if llm:
        report["llm"] = {
            "provider": "openai",
            "base_url": "http://localhost:11434/v1",
            "model": "qwen2.5-coder:14b",
            "served_models": ["qwen2.5-coder:14b"],
            "calls": 42,
            "failed_cases": ["case-03"],
            "rerank_top": 20,
            "batch_size": 10,
            "passes": 5,
            "refine_ratio": 0.5,
        }
    return report


def _write(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_bench_passes_at_both_bars(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Three of five (60%) without the model, four of five (80%) with it.
    plain = _write(tmp_path / "plain.json", _report([1, 3, 5, 9, 30, None]))
    llm = _write(tmp_path / "llm.json", _report([1, 2, 3, 4, 30, None], llm=True))
    out = tmp_path / "docs" / "beta.md"
    assert main(["bench", str(plain), str(llm), "--out", str(out), "--date", DAY]) == 0
    text = capsys.readouterr().out
    assert text == out.read_text(encoding="utf-8")
    assert "| 不开模型 / Without model | 20.0% | 60.0% | 80.0% |" in text
    assert "| 开模型 / With model | 20.0% | 80.0% | 80.0% |" in text
    assert "Top-5 ≥ 60% | 通过 / Pass" in text and "Top-5 ≥ 75% | 通过 / Pass" in text
    assert "qwen2.5-coder:14b" in text and "case-03" in text
    assert "outside the top five with the model: case-04" in text
    assert "- 日期 / Date: 2026-12-05" in text
    assert text.rstrip().endswith("**通过 / Pass**")


def test_bench_fails_below_a_bar(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plain = _write(tmp_path / "plain.json", _report([1, 3, 9, 9, 30]))
    llm = _write(tmp_path / "llm.json", _report([1, 2, 3, 9, 30], llm=True))
    assert main(["bench", str(plain), str(llm), "--date", DAY]) == 1
    text = capsys.readouterr().out
    assert "Top-5 ≥ 60% | 未通过 / Fail" in text
    assert "Top-5 ≥ 75% | 未通过 / Fail" in text


@pytest.mark.parametrize(
    ("plain", "llm", "message"),
    [
        (_report([1]), _report([1]), "without --llm"),
        (_report([1], llm=True), _report([1], llm=True), "was run with --llm"),
        (_report([1]), _report([1, 2], llm=True), "different cases"),
        (_report([None]), _report([None], llm=True), "no case with a labeled fix"),
        (
            {**_report([1]), "tool": "ghidriff"},
            _report([1], llm=True),
            "--tool patchlens",
        ),
        (
            {**_report([1]), "summary": {**_report([2])["summary"]}},
            _report([1], llm=True),
            "does not match",
        ),
    ],
)
def test_bench_rejects_mismatched_reports(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    plain: dict[str, Any],
    llm: dict[str, Any],
    message: str,
) -> None:
    arguments = [
        "bench",
        str(_write(tmp_path / "plain.json", plain)),
        str(_write(tmp_path / "llm.json", llm)),
    ]
    assert main(arguments) == 2
    assert message in capsys.readouterr().err


# Feedback ------------------------------------------------------------------


def _body(**answers: str) -> str:
    return "\n\n".join(
        f"### {label}\n\n{answers.get(key, '_No response_')}"
        for key, label in FIELDS.items()
    )


def _issue(number: int, login: str, **answers: str) -> dict[str, Any]:
    return {
        "number": number,
        "user": {"login": login, "type": "User"},
        "labels": [{"name": FEEDBACK_LABEL}],
        "body": _body(**answers),
    }


def test_form_headings_match_the_script() -> None:
    form = yaml.safe_load(
        (ROOT / ".github/ISSUE_TEMPLATE/beta-feedback.yml").read_text("utf-8")
    )
    fields = {
        item["id"]: item["attributes"]["label"]
        for item in form["body"]
        if item["type"] != "markdown"
    }
    assert fields == FIELDS
    assert form["labels"] == [FEEDBACK_LABEL]
    ratings = next(item for item in form["body"] if item.get("id") == "rating")
    assert [option[0] for option in ratings["attributes"]["options"]] == list("54321")
    guide = ROOT / "docs/beta/tester-guide.md"
    assert "template=beta-feedback.yml" in guide.read_text(encoding="utf-8")


def test_feedback_counts_distinct_external_testers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = [
        _issue(
            index,
            f"tester{index}",
            os="Linux",
            version="patchlens 0.2.0b1",
            backend="Ghidra",
            outcome="是 / Yes",
            rating="4 有用 / Useful",
            problems="Ghidra | ran out of memory " + "x" * 200,
        )
        for index in range(1, 11)
    ]
    second = [
        _issue(index, f"tester{index}", os="Windows", rating="5 很有用 / Very useful")
        for index in range(11, 21)
    ]
    extras = [
        # A second report from the same tester, a maintainer, a bot and a PR.
        _issue(21, "Tester1", os="macOS"),
        _issue(22, "flamingoff"),
        {**_issue(23, "dependabot[bot]"), "user": {"login": "x", "type": "Bot"}},
        {**_issue(24, "tester99"), "pull_request": {}},
        {**_issue(25, "tester98"), "labels": [{"name": "bug"}]},
        {**_issue(26, "reviewer")},
    ]
    pages = [
        _write(tmp_path / "page-1.json", first + extras[:3]),
        _write(tmp_path / "page-2.json", second + extras[3:] + first[:1]),
    ]
    arguments = ["feedback", *map(str, pages), "--maintainer", "reviewer"]
    assert main([*arguments, "--date", DAY]) == 0
    text = capsys.readouterr().out
    assert "- 外部测试者 / External testers: 20 (门槛 / bar: 20)" in text
    assert "- 反馈 / Reports: 21" in text
    assert "- 平均有用程度 / Mean usefulness: 4.50 / 5" in text
    assert "- 操作系统 / Operating systems: Linux 10, Windows 10, macOS 1" in text
    assert "前五 / Fixed function in the top five: - 11, 是 / Yes 10" in text
    row = next(line for line in text.splitlines() if line.startswith("| #1 |"))
    assert "Ghidra \\| ran out" in row and row.endswith("… |")
    assert "| #22 |" not in text and "| #26 |" not in text

    assert main(["feedback", str(pages[0]), "--date", DAY]) == 1
    assert "External testers: 10" in capsys.readouterr().out


def test_feedback_rejects_other_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    page = _write(tmp_path / "page.json", {"message": "Bad credentials"})
    assert main(["feedback", str(page)]) == 2
    assert "not a list of issues" in capsys.readouterr().err


def test_today_is_the_default_date(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    page = _write(tmp_path / "page.json", [])
    assert main(["feedback", str(page)]) == 1
    assert f"Date: {date.today().isoformat()}" in capsys.readouterr().out
