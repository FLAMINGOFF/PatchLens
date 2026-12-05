"""Validate and compare saved v1 benchmark reports."""

import math
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass

from patchlens.bench.metrics import Metrics
from patchlens.bench.runner import BenchmarkResult, BenchmarkSummary, summarize
from patchlens.bench.synth import CASE_ID, TARGETS

_TOOLS = {"patchlens": "PatchLens", "ghidriff": "ghidriff", "bindiff": "BinDiff"}
_METRIC_FIELDS = {"match_f1", "top_1", "top_5", "top_25", "mrr"}
_SUMMARY_FIELDS = _METRIC_FIELDS | {"cases", "patch_cases", "elapsed_seconds"}
_METRIC_HEADERS = ("Match F1", "Top-1", "Top-5", "Top-25", "MRR")
_TEXT = {
    "en": {
        "title": "Benchmark comparison",
        "summary": "Summary",
        "details": "Results by case",
        "tool": "Tool",
        "version": "Producer version",
        "cases": "Cases",
        "patches": "Patch cases",
        "case": "Case",
        "target": "Target",
        "symbols": "Symbols",
        "seconds": "Seconds",
        "scope": (
            "Match F1 is averaged across all cases. Ranking metrics are averaged "
            "across patch cases. A dash marks an unavailable ranking metric. "
            "Seconds are the summed wall-clock time in the input reports."
        ),
    },
    "zh-CN": {
        "title": "基准对比",
        "summary": "汇总",
        "details": "逐样本结果",
        "tool": "工具",
        "version": "报告生成器版本",
        "cases": "样本数",
        "patches": "补丁样本数",
        "case": "样本",
        "target": "构建目标",
        "symbols": "符号配置",
        "seconds": "秒",
        "scope": (
            "Match F1 对所有样本取均值，排名指标对补丁样本取均值。横线表示没有可用的"
            "排名指标。耗时为输入报告中记录的实际耗时之和。"
        ),
    },
}


@dataclass(frozen=True, slots=True)
class _Report:
    version: str
    rows: dict[str, BenchmarkResult]
    summary: BenchmarkSummary


def compare_reports(
    reports: Sequence[Mapping[str, object]], *, lang: str = "en"
) -> str:
    """Render one report per tool for the same v1 benchmark case scopes.

    The v1 document identifies cases, build targets, symbol profiles and whether
    patch truth was present. Its producer must ensure the binaries and labels
    underlying each matching case are identical across runs.
    """
    if lang not in _TEXT:
        raise ValueError(f"Unsupported comparison language {lang!r}")
    if len(reports) != len(_TOOLS):
        raise ValueError(
            "Expected exactly one report from PatchLens, ghidriff, and BinDiff"
        )

    verified: dict[str, _Report] = {}
    for value in reports:
        tool, report = _parse_report(value)
        if tool in verified:
            raise ValueError(f"Duplicate benchmark report for {tool}")
        verified[tool] = report

    reference = verified["patchlens"].rows
    for tool in ("ghidriff", "bindiff"):
        rows = verified[tool].rows
        missing, extra = reference.keys() - rows.keys(), rows.keys() - reference.keys()
        if missing or extra:
            raise ValueError(
                f"{tool} case IDs differ from PatchLens "
                f"(missing {', '.join(sorted(missing)) or '-'}, "
                f"extra {', '.join(sorted(extra)) or '-'})"
            )
        for case, expected in reference.items():
            actual = rows[case]
            if (actual.target, actual.symbols) != (expected.target, expected.symbols):
                raise ValueError(f"{tool} target or symbols differ for case {case}")
            if (actual.metrics.mrr is None) != (expected.metrics.mrr is None):
                raise ValueError(f"{tool} patch-truth scope differs for case {case}")

    return _render(verified, _TEXT[lang])


def parse_report(value: Mapping[str, object]) -> tuple[str, list[BenchmarkResult]]:
    """Validate one v1 report and return its tool and rows sorted by case ID."""
    tool, report = _parse_report(value)
    return tool, list(report.rows.values())


def _parse_report(value: Mapping[str, object]) -> tuple[str, _Report]:
    fields = {"schema", "patchlens_version", "tool", "rows", "summary"}
    # A run with model reranking also records the model it used.
    if not isinstance(value, Mapping) or not fields <= value.keys() <= fields | {"llm"}:
        raise ValueError("Invalid report fields")
    report = value
    if report["schema"] != "patchlens.bench/v1":
        raise ValueError("Expected benchmark schema patchlens.bench/v1")
    tool, version, raw_rows = (
        report["tool"],
        report["patchlens_version"],
        report["rows"],
    )
    if not isinstance(tool, str) or tool not in _TOOLS:
        raise ValueError(f"Unknown benchmark tool {tool!r}")
    if not isinstance(version, str) or not version.strip():
        raise ValueError(f"Missing producer version in {tool} report")
    if not isinstance(raw_rows, list) or not raw_rows:
        raise ValueError(f"Missing case rows in {tool} report")

    rows: dict[str, BenchmarkResult] = {}
    for value_row in raw_rows:
        row = _parse_row(value_row, tool)
        if row.case_id in rows:
            raise ValueError(f"Duplicate {tool} case ID {row.case_id}")
        rows[row.case_id] = row
    rows = dict(sorted(rows.items()))
    totals = summarize(list(rows.values()))
    _check_summary(report["summary"], totals, tool)
    return tool, _Report(version, rows, totals)


def _parse_row(value: object, tool: str) -> BenchmarkResult:
    row = _object(
        value,
        {"case_id", "target", "symbols", "metrics", "elapsed_seconds"},
        f"{tool} row",
    )
    case, target, symbols = row["case_id"], row["target"], row["symbols"]
    if not isinstance(case, str) or not CASE_ID.fullmatch(case):
        raise ValueError(f"Invalid {tool} case ID {case!r}")
    label = f"{tool} case {case}"
    if not isinstance(target, str) or target not in TARGETS:
        raise ValueError(f"Invalid {label} target {target!r}")
    if not isinstance(symbols, str) or symbols not in ("debug", "stripped"):
        raise ValueError(f"Invalid {label} symbols {symbols!r}")

    elapsed = _number(row["elapsed_seconds"], f"{label} elapsed_seconds")
    metrics = _object(row["metrics"], _METRIC_FIELDS, f"{label} metrics")
    f1 = _number(metrics["match_f1"], f"{label} match_f1", maximum=1.0)
    mrr = metrics["mrr"]
    top_1, top_5, top_25 = (metrics["top_1"], metrics["top_5"], metrics["top_25"])
    if mrr is None:
        if any(hit is not None for hit in (top_1, top_5, top_25)):
            raise ValueError(f"Incomplete ranking metrics in {label}")
        return BenchmarkResult(
            case, target, symbols, Metrics(f1, None, None, None, None), elapsed
        )
    if not all(isinstance(hit, bool) for hit in (top_1, top_5, top_25)):
        raise ValueError(f"Incomplete ranking metrics in {label}")
    rr = _number(mrr, f"{label} mrr", maximum=1.0)
    if (top_1, top_5, top_25) != (rr == 1.0, rr >= 1.0 / 5, rr >= 1.0 / 25):
        raise ValueError(f"Ranking hits disagree with reciprocal rank in {label}")
    return BenchmarkResult(
        case,
        target,
        symbols,
        Metrics(f1, bool(top_1), bool(top_5), bool(top_25), rr),
        elapsed,
    )


def _check_summary(value: object, totals: BenchmarkSummary, tool: str) -> None:
    summary = _object(value, _SUMMARY_FIELDS, f"{tool} summary")
    for key, expected in asdict(totals).items():
        actual = summary[key]
        if key in ("cases", "patch_cases"):
            matches = type(actual) is int and actual == expected
        elif expected is None:
            matches = actual is None
        else:
            number = _number(
                actual,
                f"{tool} summary {key}",
                maximum=1.0 if key in _METRIC_FIELDS else sys.float_info.max,
            )
            matches = math.isclose(number, expected, rel_tol=1e-12, abs_tol=0.0)
        if not matches:
            raise ValueError(f"{tool} summary {key} does not match its case rows")


def _object(value: object, keys: set[str], name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or value.keys() != keys:
        raise ValueError(f"Invalid {name} fields")
    return value


def _number(value: object, name: str, *, maximum: float = sys.float_info.max) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not 0 <= value <= maximum
    ):
        raise ValueError(
            f"Invalid {name}, expected a finite number between 0 and {maximum:g}"
        )
    return float(value)


def _numeric(value: float | bool | None) -> str:
    if value is None:
        return "-"
    return str(int(value)) if isinstance(value, bool) else f"{value:.4f}"


def _metrics(values: Metrics | BenchmarkSummary) -> tuple[str, ...]:
    return tuple(
        _numeric(number)
        for number in (
            values.match_f1,
            values.top_1,
            values.top_5,
            values.top_25,
            values.mrr,
        )
    )


def _table_row(items: Sequence[str]) -> str:
    return "| " + " | ".join(items) + " |"


_MARKDOWN_ENTITIES = str.maketrans(
    {char: f"&#{ord(char)};" for char in r"&<>\|[]!*_`()"}
)


def _render(reports: Mapping[str, _Report], text: Mapping[str, str]) -> str:
    summary_header = (
        text["tool"],
        text["version"],
        text["cases"],
        text["patches"],
        *_METRIC_HEADERS,
        text["seconds"],
    )
    details_header = (
        text["case"],
        text["target"],
        text["symbols"],
        text["tool"],
        *_METRIC_HEADERS,
        text["seconds"],
    )
    lines = [f"# {text['title']}", "", text["scope"], "", f"## {text['summary']}", ""]
    lines.extend(
        (_table_row(summary_header), _table_row(("---",) * len(summary_header)))
    )
    for tool, name in _TOOLS.items():
        report = reports[tool]
        summary = report.summary
        version = " ".join(report.version.split()).translate(_MARKDOWN_ENTITIES)
        lines.append(
            _table_row(
                (
                    name,
                    version,
                    str(summary.cases),
                    str(summary.patch_cases),
                    *_metrics(summary),
                    f"{summary.elapsed_seconds:.3f}",
                )
            )
        )

    lines.extend(
        (
            "",
            f"## {text['details']}",
            "",
            _table_row(details_header),
            _table_row(("---",) * len(details_header)),
        )
    )
    for case in reports["patchlens"].rows:
        for tool, name in _TOOLS.items():
            row = reports[tool].rows[case]
            lines.append(
                _table_row(
                    (
                        case,
                        row.target,
                        row.symbols,
                        name,
                        *_metrics(row.metrics),
                        f"{row.elapsed_seconds:.3f}",
                    )
                )
            )
    return "\n".join(lines) + "\n"
