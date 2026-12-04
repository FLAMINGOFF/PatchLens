"""Compare benchmark results with a baseline and flag metric regressions."""

import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass

from patchlens.bench.comparison import parse_report
from patchlens.bench.runner import BenchmarkResult, BenchmarkSummary, summarize

SUITE_SCHEMA = "patchlens.bench-suite/v1"
DEFAULT_THRESHOLD = 0.02
METRICS = ("match_f1", "top_1", "top_5", "top_25", "mrr")
_NAMES = {
    "match_f1": "Match F1",
    "top_1": "Top-1",
    "top_5": "Top-5",
    "top_25": "Top-25",
    "mrr": "MRR",
}
# Means of the same rows summed in another order can differ in the last bits.
_TOLERANCE = 1e-9

Key = tuple[str, str, str]


@dataclass(frozen=True, slots=True)
class MetricChange:
    name: str
    baseline: float | None
    current: float | None
    delta: float | None
    regressed: bool


@dataclass(frozen=True, slots=True)
class CaseChange:
    target: str
    symbols: str
    case_id: str
    baseline: BenchmarkResult
    current: BenchmarkResult


@dataclass(frozen=True, slots=True)
class GateResult:
    threshold: float
    baseline: BenchmarkSummary
    current: BenchmarkSummary
    metrics: tuple[MetricChange, ...]
    cases: tuple[CaseChange, ...]

    @property
    def passed(self) -> bool:
        return not any(metric.regressed for metric in self.metrics)


def load_rows(documents: Sequence[Mapping[str, object]]) -> dict[Key, BenchmarkResult]:
    """Combine PatchLens reports, or suites of them, keyed by target, symbols, case."""
    rows: dict[Key, BenchmarkResult] = {}
    for document in documents:
        if document.get("schema") == SUITE_SCHEMA:
            if set(document) != {"schema", "suite", "reports"}:
                raise ValueError("Invalid benchmark suite fields")
            name, reports = document["suite"], document["reports"]
            if not isinstance(name, str) or not name.strip():
                raise ValueError("A benchmark suite needs a name")
            if not isinstance(reports, list) or not reports:
                raise ValueError("A benchmark suite needs at least one report")
        else:
            reports = [document]
        for report in reports:
            if not isinstance(report, Mapping):
                raise ValueError("Benchmark reports must be JSON objects")
            tool, parsed = parse_report(report)
            if tool != "patchlens":
                raise ValueError(f"The gate compares PatchLens reports, not {tool}")
            for row in parsed:
                key = (row.target, row.symbols, row.case_id)
                if key in rows:
                    raise ValueError(f"Duplicate benchmark case {'/'.join(key)}")
                rows[key] = row
    if not rows:
        raise ValueError("No benchmark reports to compare")
    return dict(sorted(rows.items()))


def gate(
    baseline: Mapping[Key, BenchmarkResult],
    current: Mapping[Key, BenchmarkResult],
    *,
    threshold: float = DEFAULT_THRESHOLD,
) -> GateResult:
    """Flag every summary metric that drops by more than ``threshold``."""
    if not math.isfinite(threshold) or not 0 <= threshold < 1:
        raise ValueError("The threshold must be at least 0 and below 1")
    missing, extra = baseline.keys() - current.keys(), current.keys() - baseline.keys()
    if missing or extra:
        raise ValueError(
            "The baseline and current results cover different cases "
            f"(missing {', '.join('/'.join(key) for key in sorted(missing)) or '-'}, "
            f"extra {', '.join('/'.join(key) for key in sorted(extra)) or '-'})"
        )
    keys = sorted(baseline)
    for key in keys:
        if (baseline[key].metrics.mrr is None) != (current[key].metrics.mrr is None):
            raise ValueError(f"Patch truth differs for case {'/'.join(key)}")
    before = summarize([baseline[key] for key in keys])
    after = summarize([current[key] for key in keys])
    metrics = []
    for name in METRICS:
        old, new = getattr(before, name), getattr(after, name)
        delta = None if old is None or new is None else new - old
        regressed = delta is not None and delta < -threshold - _TOLERANCE
        metrics.append(MetricChange(name, old, new, delta, regressed))
    cases = tuple(
        CaseChange(*key, baseline[key], current[key])
        for key in keys
        if baseline[key].metrics != current[key].metrics
    )
    return GateResult(threshold, before, after, tuple(metrics), cases)


def gate_json(result: GateResult) -> dict[str, object]:
    """Return the fields of a ``patchlens.bench-gate/v1`` document."""
    return {
        "threshold": result.threshold,
        "passed": result.passed,
        "baseline": asdict(result.baseline),
        "current": asdict(result.current),
        "metrics": [asdict(metric) for metric in result.metrics],
        "changed_cases": [
            {
                "target": case.target,
                "symbols": case.symbols,
                "case_id": case.case_id,
                "baseline": asdict(case.baseline.metrics),
                "current": asdict(case.current.metrics),
            }
            for case in result.cases
        ],
    }


def _value(value: float | bool | None) -> str:
    if value is None:
        return "-"
    return str(int(value)) if isinstance(value, bool) else f"{value:.4f}"


def _delta(value: float | None) -> str:
    return "-" if value is None else f"{value:+.4f}"


def render_markdown(result: GateResult) -> str:
    """Write the gate outcome in English and Chinese, for a CI job summary."""
    status = (
        "Passed / 通过"
        if result.passed
        else "Failed: a metric dropped by more than the threshold / "
        "未通过：有指标的降幅超过阈值"
    )
    lines = [
        "# Benchmark gate / 基准门禁",
        "",
        f"{status}. Threshold / 阈值 {result.threshold:.4f}; "
        f"cases / 样本 {result.current.cases}, "
        f"patch cases / 补丁样本 {result.current.patch_cases}.",
        "",
        "| Metric / 指标 | Baseline / 基线 | Current / 当前 | Change / 变化 | |",
        "| --- | --- | --- | --- | --- |",
    ]
    for metric in result.metrics:
        lines.append(
            f"| {_NAMES[metric.name]} | {_value(metric.baseline)} | "
            f"{_value(metric.current)} | {_delta(metric.delta)} | "
            f"{'regressed / 下降' if metric.regressed else ''} |"
        )
    lines.extend(
        (
            "",
            f"Seconds / 秒: {result.baseline.elapsed_seconds:.1f} → "
            f"{result.current.elapsed_seconds:.1f} (not gated / 不计入门禁)",
            "",
        )
    )
    if result.cases:
        lines.extend(
            (
                "## Changed cases / 有变化的样本",
                "",
                "| Target / 目标 | Symbols / 符号 | Case / 样本 | Match F1 | Top-5 | MRR |",
                "| --- | --- | --- | --- | --- | --- |",
            )
        )
        for case in result.cases:
            old, new = case.baseline.metrics, case.current.metrics
            lines.append(
                f"| {case.target} | {case.symbols} | {case.case_id} | "
                f"{_value(old.match_f1)} → {_value(new.match_f1)} | "
                f"{_value(old.top_5)} → {_value(new.top_5)} | "
                f"{_value(old.mrr)} → {_value(new.mrr)} |"
            )
        lines.append("")
    else:
        lines.extend(("No case changed. / 没有样本发生变化。", ""))
    return "\n".join(lines)
