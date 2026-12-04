import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.bench.comparison import compare_reports
from patchlens.bench.metrics import Metrics
from patchlens.bench.runner import BenchmarkResult, summarize

_PATCH = "added-length-check"
_NOISE = "function-layout"
_SCHEMA = Path(__file__).resolve().parents[1] / "schemas/bench-v1.schema.json"


def _row(case: str, metrics: Metrics, elapsed: float) -> BenchmarkResult:
    return BenchmarkResult(case, "elf-x86_64-gcc", "stripped", metrics, elapsed)


def _report(tool: str, *rows: BenchmarkResult) -> dict[str, Any]:
    return {
        "schema": "patchlens.bench/v1",
        "patchlens_version": "0.1.0",
        "tool": tool,
        "rows": [asdict(row) for row in rows],
        "summary": asdict(summarize(rows)),
    }


def _sample_reports() -> list[dict[str, Any]]:
    return [
        _report(
            "patchlens",
            _row(_PATCH, Metrics(0.9, True, True, True, 1.0), 0.4),
            _row(_NOISE, Metrics(1.0, None, None, None, None), 0.1),
        ),
        _report(
            "ghidriff",
            _row(_PATCH, Metrics(0.7, False, True, True, 0.25), 1.0),
            _row(_NOISE, Metrics(0.9, None, None, None, None), 2.0),
        ),
        _report(
            "bindiff",
            _row(_PATCH, Metrics(0.7, False, False, False, 1 / 26), 1.0),
            _row(_NOISE, Metrics(0.7, None, None, None, None), 1.1),
        ),
    ]


def test_comparison_renders_three_tools_in_stable_order() -> None:
    reports = _sample_reports()
    validator = Draft202012Validator(json.loads(_SCHEMA.read_text(encoding="utf-8")))
    for report in reports:
        validator.validate(report)

    expected = compare_reports(reports)
    for report in reports:
        report["rows"].reverse()
    assert expected == compare_reports(list(reversed(reports)))
    assert expected.startswith("# Benchmark comparison\n")
    assert expected.endswith("\n")

    summary, details = expected.split("## Results by case")
    assert (
        "| PatchLens | 0.1.0 | 2 | 1 | 0.9500 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.500 |"
        in summary
    )
    assert (
        "| ghidriff | 0.1.0 | 2 | 1 | 0.8000 | 0.0000 | 1.0000 | 1.0000 | 0.2500 | 3.000 |"
        in summary
    )
    assert (
        "| BinDiff | 0.1.0 | 2 | 1 | 0.7000 | 0.0000 | 0.0000 | 0.0000 | 0.0385 | 2.100 |"
        in summary
    )
    ordered = [
        f"| {case} | elf-x86_64-gcc | stripped | {tool} |"
        for case in (_PATCH, _NOISE)
        for tool in ("PatchLens", "ghidriff", "BinDiff")
    ]
    indices = [details.index(row) for row in ordered]
    assert indices == sorted(indices)
    assert "| 0.9000 | 1 | 1 | 1 | 1.0000 | 0.400 |" in details
    assert "| 1.0000 | - | - | - | - | 0.100 |" in details


def test_noise_only_report_preserves_missing_ranking_metrics() -> None:
    rows = _row(_NOISE, Metrics(1.0, None, None, None, None), 0.1)
    reports = [_report(tool, rows) for tool in ("patchlens", "ghidriff", "bindiff")]
    reports[0]["patchlens_version"] = "1.0 | [<em>x</em>](https://example.test)\n"
    rendered = compare_reports(reports, lang="zh-CN")
    assert rendered.startswith("# 基准对比\n")
    assert "逐样本结果" in rendered
    assert "| PatchLens | 1.0 &#124;" in rendered
    assert "<em>" not in rendered and "](https://" not in rendered
    assert "| 1 | 0 | 1.0000 | - | - | - | - | 0.100 |" in rendered


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("case_id", "different-case", "case IDs differ"),
        ("target", "elf-aarch64", "target or symbols differ"),
        ("symbols", "debug", "target or symbols differ"),
        ("elapsed_seconds", float("nan"), "expected a finite number"),
    ],
)
def test_report_rejects_different_or_invalid_case_metadata(
    field: str, replacement: object, message: str
) -> None:
    reports = _sample_reports()
    reports[1]["rows"][0][field] = replacement
    with pytest.raises(ValueError, match=message):
        compare_reports(reports)


def test_comparison_rejects_incompatible_patch_truth_scope() -> None:
    reports = _sample_reports()
    reports[1] = _report(
        "ghidriff",
        _row(_PATCH, Metrics(0.7, None, None, None, None), 1.0),
        _row(_NOISE, Metrics(0.9, None, None, None, None), 2.0),
    )
    with pytest.raises(ValueError, match="patch-truth scope differs"):
        compare_reports(reports)


def test_comparison_validates_distinct_tools_and_case_ids() -> None:
    reports = _sample_reports()
    with pytest.raises(ValueError, match="exactly one report"):
        compare_reports(reports[:-1])
    with pytest.raises(ValueError, match="Duplicate benchmark report for patchlens"):
        compare_reports([reports[0], reports[0], reports[1]])
    reports[1]["rows"].append(reports[1]["rows"][0])
    with pytest.raises(ValueError, match="Duplicate ghidriff case ID"):
        compare_reports(reports)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [("cases", True), ("patch_cases", 2), ("top_5", 0.0), ("elapsed_seconds", 9.0)],
)
def test_comparison_recomputes_each_report_summary(
    field: str, replacement: object
) -> None:
    reports = _sample_reports()
    reports[0]["summary"][field] = replacement
    with pytest.raises(ValueError, match=rf"summary {field} does not match"):
        compare_reports(reports)


def test_comparison_rejects_incomplete_or_impossible_rank_metrics() -> None:
    reports = _sample_reports()
    metrics = reports[1]["rows"][0]["metrics"]
    metrics["mrr"] = None
    with pytest.raises(ValueError, match="Incomplete ranking metrics"):
        compare_reports(reports)
    metrics["mrr"] = 0.01
    with pytest.raises(ValueError, match="Ranking hits disagree"):
        compare_reports(reports)
