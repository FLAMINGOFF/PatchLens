"""CLI for synthetic benchmark comparisons."""

import json
import math
import subprocess
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from patchlens import _core
from patchlens.bench.comparison import compare_reports
from patchlens.bench.patchlens import run_patchlens
from patchlens.bench.runner import (
    BaselineTool,
    BenchmarkResult,
    BenchmarkSummary,
    run_baseline,
    summarize,
)
from patchlens.bench.synth import load_synthetic_pairs
from patchlens.cli._options import GlobalOptions
from patchlens.config import ConfigError
from patchlens.errors import PatchLensError
from patchlens.reports import _write as write_report_text

bench = typer.Typer(
    help="Benchmark comparison tools. 运行对比工具基准测试。", no_args_is_help=True
)


class BenchmarkTool(StrEnum):
    PATCHLENS = "patchlens"
    GHIDRIFF = BaselineTool.GHIDRIFF.value
    BINDIFF = BaselineTool.BINDIFF.value


def _number(value: float | None) -> str:
    return "-" if value is None else f"{value:.4f}"


def _hit(value: bool | None) -> str:
    return "-" if value is None else str(int(value))


def _echo(localized: str, english: str, *, err: bool = False) -> None:
    stream = typer.get_text_stream("stderr" if err else "stdout")
    encoding = stream.encoding or "utf-8"
    try:
        localized.encode(encoding)
    except UnicodeEncodeError:
        localized = english.encode(encoding, errors="backslashreplace").decode(encoding)
    typer.echo(localized, file=stream)


def _error(english: str, chinese: str, error: Exception) -> None:
    _echo(f"{english} / {chinese} ({error})", f"{english} ({error})", err=True)


def _print_table(
    tool: BenchmarkTool | BaselineTool,
    rows: list[BenchmarkResult],
    totals: BenchmarkSummary,
) -> None:
    _echo(
        "Tool/工具\tCase/样本\tTarget/目标\tSymbols/符号\tMatch F1\t"
        "Top-1\tTop-5\tTop-25\tMRR\tSeconds/秒",
        "Tool\tCase\tTarget\tSymbols\tMatch F1\tTop-1\tTop-5\tTop-25\tMRR\tSeconds",
    )
    for row in rows:
        metrics = row.metrics
        typer.echo(
            "\t".join(
                (
                    tool.value,
                    row.case_id,
                    row.target,
                    row.symbols,
                    _number(metrics.match_f1),
                    _hit(metrics.top_1),
                    _hit(metrics.top_5),
                    _hit(metrics.top_25),
                    _number(metrics.mrr),
                    f"{row.elapsed_seconds:.3f}",
                )
            )
        )
    values = (
        "-",
        "-",
        _number(totals.match_f1),
        _number(totals.top_1),
        _number(totals.top_5),
        _number(totals.top_25),
        _number(totals.mrr),
        f"{totals.elapsed_seconds:.3f}",
    )
    _echo(
        "\t".join((tool.value, f"Mean/均值 ({totals.cases})", *values)),
        "\t".join((tool.value, f"Mean ({totals.cases})", *values)),
    )


@bench.command("run")
def run(
    ctx: typer.Context,
    manifest: Annotated[
        Path,
        typer.Argument(help="Generated synthetic manifest. 生成的合成样本清单。"),
    ],
    tool: Annotated[BenchmarkTool, typer.Option(help="Comparison tool. 比较工具。")],
    truth: Annotated[
        Path, typer.Option(help="Synthetic truth labels. 合成样本真值标签。")
    ] = Path("testdata/synth/truth.json"),
    target: Annotated[
        str, typer.Option(help="Synthetic build target. 合成样本构建目标。")
    ] = "elf-x86_64-gcc",
    symbols: Annotated[
        str, typer.Option(help="Symbol profile: debug or stripped. 符号构建类型。")
    ] = "stripped",
    case: Annotated[
        list[str] | None, typer.Option(help="Run selected cases. 仅运行指定样本。")
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(min=0.001, help="Comparison timeout in seconds. 比较超时秒数。"),
    ] = 300.0,
    json_output: Annotated[
        bool | None,
        typer.Option("--json/--no-json", help="Emit JSON metrics. 输出 JSON 指标。"),
    ] = None,
    features: Annotated[
        Path | None,
        typer.Option(
            "--features",
            help="Write labeled weight-fitting rows as JSON Lines (PatchLens only). "
            "写出用于拟合权重的带标签特征（JSON Lines，仅限 PatchLens）。",
        ),
    ] = None,
) -> None:
    """Compare generated synthetic pairs. 比较生成的合成样本对。"""
    options = ctx.find_root().ensure_object(GlobalOptions)
    try:
        settings = options.resolve(json_output=json_output)
    except ConfigError as error:
        _error("Invalid configuration", "配置无效", error)
        raise typer.Exit(1) from error
    if features is not None and tool is not BenchmarkTool.PATCHLENS:
        raise typer.BadParameter(
            "Features come from PatchLens runs only. 仅 PatchLens 运行可导出特征。",
            param_hint="--features",
        )
    if not math.isfinite(timeout):
        raise typer.BadParameter(
            "Use a finite timeout. 超时必须为有限值。", param_hint="--timeout"
        )
    try:
        pairs = load_synthetic_pairs(
            manifest, truth, target=target, symbols=symbols, cases=case
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        _error("Invalid synthetic inputs", "合成样本输入无效", error)
        raise typer.Exit(2) from error
    failure = (
        ("PatchLens benchmark failed", "PatchLens 基准测试失败")
        if tool is BenchmarkTool.PATCHLENS
        else ("Baseline failed", "基线运行失败")
    )
    try:
        if tool is BenchmarkTool.PATCHLENS:
            collected: list[dict[str, Any]] | None = (
                [] if features is not None else None
            )
            rows = run_patchlens(
                pairs, timeout_s=timeout, settings=settings, features=collected
            )
            if features is not None and collected is not None:
                write_report_text(
                    features,
                    "".join(
                        json.dumps(row, sort_keys=True, allow_nan=False) + "\n"
                        for row in collected
                    ),
                )
        else:
            rows = run_baseline(BaselineTool(tool.value), pairs, timeout_s=timeout)
    except PatchLensError as error:
        _error(*failure, error)
        raise typer.Exit(error.exit_code) from error
    except (OSError, subprocess.SubprocessError) as error:
        _error(*failure, error)
        raise typer.Exit(3) from error
    except ValueError as error:
        _error("Invalid benchmark result", "基准结果无效", error)
        raise typer.Exit(5) from error

    totals = summarize(rows)
    if settings.json_output:
        result = {
            "schema": "patchlens.bench/v1",
            "patchlens_version": _core.version(),
            "tool": tool.value,
            "rows": [asdict(row) for row in rows],
            "summary": asdict(totals),
        }
        typer.echo(json.dumps(result, sort_keys=True, allow_nan=False))
    else:
        _print_table(tool, rows, totals)


@bench.command("compare")
def compare(
    ctx: typer.Context,
    reports: Annotated[
        list[Path],
        typer.Argument(
            help="JSON results from all three tools. 三种工具的 JSON 结果。"
        ),
    ],
    out: Annotated[
        Path,
        typer.Option("--out", "-o", help="Write Markdown here. 写入 Markdown 的路径。"),
    ],
) -> None:
    """Write a comparison from matching runs. 汇总使用同组输入的基准结果。"""
    try:
        settings = ctx.find_root().ensure_object(GlobalOptions).resolve()
    except ConfigError as error:
        _error("Invalid configuration", "配置无效", error)
        raise typer.Exit(1) from error
    try:
        target = out.expanduser().resolve()
        inputs = [path.expanduser().resolve(strict=True) for path in reports]
        if (
            target in inputs
            or target.exists()
            and any(target.samefile(path) for path in inputs)
        ):
            raise ValueError("The output path also names an input report")
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in inputs]
        if any(not isinstance(document, dict) for document in documents):
            raise ValueError("Benchmark reports must be JSON objects")
        markdown = compare_reports(documents, lang=settings.lang)
    except (OSError, RuntimeError, ValueError) as error:
        _error("Invalid benchmark reports", "基准报告无效", error)
        raise typer.Exit(2) from error
    try:
        write_report_text(target, markdown)
    except PatchLensError as error:
        _error("Cannot write comparison", "无法写入对比表", error)
        raise typer.Exit(error.exit_code) from error
    if settings.json_output:
        typer.echo(
            json.dumps(
                {
                    "schema": "patchlens.bench-compare/v1",
                    "patchlens_version": _core.version(),
                    "comparison": str(target),
                },
                sort_keys=True,
            )
        )
    else:
        typer.echo(target)
