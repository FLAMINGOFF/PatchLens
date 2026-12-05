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
from patchlens.bench import patchbench
from patchlens.bench.comparison import compare_reports
from patchlens.bench.gate import (
    DEFAULT_THRESHOLD,
    gate,
    gate_json,
    load_rows,
    render_markdown,
)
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
        typer.Argument(
            help="Synthetic manifest (JSON), PatchBench manifest (YAML), or old "
            "cached PLX with --performance. 合成样本清单（JSON）、PatchBench 清单"
            "（YAML），或性能测试的旧版 PLX。"
        ),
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
    llm: Annotated[
        bool,
        typer.Option(
            "--llm",
            help="Rerank each case's top candidates with the configured model "
            "before measuring (PatchLens only); this sends their pseudocode diffs, "
            "rule hits and advisory summary to the model. "
            "测量前用配置的模型重排每个样本靠前的候选（仅限 PatchLens），"
            "会把它们的伪代码差异、规则命中和公告摘要发给模型。",
        ),
    ] = False,
    performance: Annotated[
        Path | None,
        typer.Option(
            "--performance",
            help="New cached PLX for a performance run. 性能测试的新版 PLX。",
        ),
    ] = None,
    allow_unreviewed: Annotated[
        bool,
        typer.Option(
            "--allow-unreviewed",
            help="Measure PatchBench samples whose ground truth still has draft "
            "reviewers. 允许使用真值尚未经两人复核的 PatchBench 样本。",
        ),
    ] = False,
) -> None:
    """Compare synthetic or PatchBench pairs. 比较合成样本或 PatchBench 样本对。

    A PatchBench manifest reads the files that `bench fetch` placed in the cache.
    使用 PatchBench 清单时，读取 bench fetch 放进缓存的文件。
    """
    options = ctx.find_root().ensure_object(GlobalOptions)
    try:
        settings = options.resolve(json_output=json_output)
    except ConfigError as error:
        _error("Invalid configuration", "配置无效", error)
        raise typer.Exit(1) from error
    if not math.isfinite(timeout):
        raise typer.BadParameter(
            "Use a finite timeout. 超时必须为有限值。", param_hint="--timeout"
        )
    if performance is not None:
        if tool is not BenchmarkTool.PATCHLENS or llm or features is not None or case:
            raise typer.BadParameter(
                "Performance runs require --tool patchlens and two cached PLXs. "
                "性能测试使用 --tool patchlens 和两份缓存 PLX。",
                param_hint="--performance",
            )
        from patchlens.bench.performance import run_performance

        try:
            result = run_performance(manifest, performance, settings, timeout_s=timeout)
        except PatchLensError as error:
            _error("Performance run failed", "性能测试失败", error)
            raise typer.Exit(error.exit_code) from error
        except OSError as error:
            _error("Could not run performance benchmark", "无法运行性能测试", error)
            raise typer.Exit(3) from error
        if settings.json_output:
            typer.echo(json.dumps(result, sort_keys=True, allow_nan=False))
        else:
            elapsed = result["elapsed_seconds"]
            peak = result["peak_rss_bytes"]
            _echo(
                f"Wall time / 墙钟耗时\t{elapsed['wall']:.3f} s",
                f"Wall time\t{elapsed['wall']:.3f} s",
            )
            _echo(
                f"Peak RSS (bytes) / 峰值驻留内存（字节）\t{peak if peak is not None else '-'}",
                f"Peak RSS (bytes)\t{peak if peak is not None else '-'}",
            )
            _echo("Stage / 阶段\tSeconds / 秒", "Stage\tSeconds")
            for key, english, chinese in (
                ("comparison", "Comparison", "对比总耗时"),
                ("validation_and_features", "Validation and features", "校验与特征"),
                ("matching", "Matching", "匹配"),
                ("diff", "Diff", "差异计算"),
                ("write", "Session write", "写入会话"),
                ("triage", "Triage", "研判"),
                ("report", "Report", "报告"),
            ):
                _echo(
                    f"{english} / {chinese}\t{elapsed[key]:.3f}",
                    f"{english}\t{elapsed[key]:.3f}",
                )
        return
    if features is not None and tool is not BenchmarkTool.PATCHLENS:
        raise typer.BadParameter(
            "Features come from PatchLens runs only. 仅 PatchLens 运行可导出特征。",
            param_hint="--features",
        )
    if llm and tool is not BenchmarkTool.PATCHLENS:
        raise typer.BadParameter(
            "Model reranking applies to PatchLens runs only. 仅 PatchLens 运行可用模型重排。",
            param_hint="--llm",
        )
    model = None
    usage = None
    if llm:
        from patchlens.bench.patchlens import LLMUsage
        from patchlens.cli._llm import llm_settings

        try:
            model = llm_settings(options.config, settings.lang == "zh-CN")
        except PatchLensError as error:
            _error("Invalid configuration", "配置无效", error)
            raise typer.Exit(1) from error
        usage = LLMUsage()
    try:
        if patchbench.is_patchbench(manifest):
            pairs = patchbench.load_pairs(
                patchbench.select(patchbench.load_manifest(manifest), case),
                settings.cache_dir,
                allow_unreviewed=allow_unreviewed,
            )
        else:
            pairs = load_synthetic_pairs(
                manifest, truth, target=target, symbols=symbols, cases=case
            )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        _error("Invalid benchmark inputs", "基准样本输入无效", error)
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
            # Only a model run passes the model, so the plain call stays as before.
            extra: dict[str, Any] = (
                {} if model is None else {"llm": model, "usage": usage}
            )
            rows = run_patchlens(
                pairs,
                timeout_s=timeout,
                settings=settings,
                features=collected,
                **extra,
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
        if model is not None and usage is not None:
            result["llm"] = {
                "provider": model.provider,
                "base_url": model.base_url,
                "model": model.model,
                "served_models": sorted(usage.served_models),
                "calls": usage.calls,
                "failed_cases": usage.failed_cases,
                "rerank_top": model.rerank_top,
                "batch_size": model.batch_size,
                "passes": model.passes,
                "refine_ratio": model.refine_ratio,
            }
        typer.echo(json.dumps(result, sort_keys=True, allow_nan=False))
    else:
        _print_table(tool, rows, totals)
        if model is not None and usage is not None:
            served = ", ".join(sorted(usage.served_models)) or "-"
            failed = ", ".join(usage.failed_cases) or "-"
            _echo(
                f"Model/模型 {model.model}\tServed/服务端 {served}\t"
                f"Requests/请求 {usage.calls}\tRerank failed/重排失败 {failed}",
                f"Model {model.model}\tServed {served}\t"
                f"Requests {usage.calls}\tRerank failed {failed}",
            )


@bench.command("fetch")
def fetch(
    ctx: typer.Context,
    manifest: Annotated[
        Path,
        typer.Argument(help="PatchBench manifest (YAML). PatchBench 清单（YAML）。"),
    ],
    case: Annotated[
        list[str] | None, typer.Option(help="Fetch selected samples. 仅下载指定样本。")
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option(
            "--refresh", help="Download again even when cached. 忽略缓存重新下载。"
        ),
    ] = False,
    json_output: Annotated[
        bool | None,
        typer.Option("--json/--no-json", help="Emit JSON. 输出 JSON。"),
    ] = None,
) -> None:
    """Download PatchBench samples and check their hashes. 下载 PatchBench 样本并核对哈希。

    Files stay in the local cache (--cache-dir) and are never committed.
    文件只保存在本地缓存（--cache-dir），不入库。Exit code 4 means a download failed.
    """
    options = ctx.find_root().ensure_object(GlobalOptions)
    try:
        settings = options.resolve(json_output=json_output)
    except ConfigError as error:
        _error("Invalid configuration", "配置无效", error)
        raise typer.Exit(1) from error
    try:
        samples = patchbench.select(patchbench.load_manifest(manifest), case)
    except (OSError, ValueError) as error:
        _error("Invalid PatchBench manifest", "PatchBench 清单无效", error)
        raise typer.Exit(2) from error
    try:
        outcomes = patchbench.fetch_samples(
            samples, settings.cache_dir, refresh=refresh
        )
    except PatchLensError as error:
        _error("PatchBench download failed", "PatchBench 下载失败", error)
        raise typer.Exit(error.exit_code) from error
    root = patchbench.store_root(settings.cache_dir)
    failed = [outcome for outcome in outcomes if outcome.status == "failed"]
    unreviewed = [sample.id for sample in samples if not sample.reviewed]
    if settings.json_output:
        typer.echo(
            json.dumps(
                {
                    "schema": "patchlens.bench-fetch-summary/v1",
                    "patchlens_version": _core.version(),
                    "cache": str(root),
                    "samples": [asdict(outcome) for outcome in outcomes],
                    "unreviewed": unreviewed,
                },
                sort_keys=True,
            )
        )
    else:
        _echo("Sample/样本\tStatus/状态\tDetail/说明", "Sample\tStatus\tDetail")
        for outcome in outcomes:
            typer.echo(f"{outcome.id}\t{outcome.status}\t{outcome.detail or '-'}")
        counts = {
            status: sum(outcome.status == status for outcome in outcomes)
            for status in ("fetched", "cached", "skipped", "failed")
        }
        summary = ", ".join(f"{key}={value}" for key, value in counts.items())
        _echo(f"Cache/缓存 {root}\t{summary}", f"Cache {root}\t{summary}")
        if unreviewed:
            _echo(
                f"{len(unreviewed)} samples still have draft reviewers / "
                f"{len(unreviewed)} 个样本的真值尚未经两人复核",
                f"{len(unreviewed)} samples still have draft reviewers",
                err=True,
            )
    if failed:
        raise typer.Exit(4)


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


def _read_documents(paths: list[Path], name: str) -> list[dict[str, Any]]:
    documents = []
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"{name} {path} is not a JSON object")
        documents.append(document)
    return documents


@bench.command("gate")
def gate_command(
    ctx: typer.Context,
    current: Annotated[
        list[Path],
        typer.Argument(
            help="Current PatchLens results: bench run JSON or suite files. "
            "当前的 PatchLens 结果：bench run JSON 或基准组文件。"
        ),
    ],
    baseline: Annotated[
        list[Path],
        typer.Option(
            "--baseline",
            help="Baseline results covering the same cases. 覆盖相同样本的基线结果。",
        ),
    ],
    threshold: Annotated[
        float,
        typer.Option(
            help="Largest allowed drop of a summary metric, as a fraction. "
            "汇总指标允许的最大降幅（小数）。"
        ),
    ] = DEFAULT_THRESHOLD,
    markdown: Annotated[
        Path | None,
        typer.Option(
            "--markdown",
            help="Write a bilingual Markdown summary here. 写入中英文 Markdown 摘要。",
        ),
    ] = None,
    json_output: Annotated[
        bool | None,
        typer.Option("--json/--no-json", help="Emit JSON. 输出 JSON。"),
    ] = None,
) -> None:
    """Fail when a metric drops below its baseline. 指标较基线下降超过阈值时失败。"""
    try:
        settings = (
            ctx.find_root()
            .ensure_object(GlobalOptions)
            .resolve(json_output=json_output)
        )
    except ConfigError as error:
        _error("Invalid configuration", "配置无效", error)
        raise typer.Exit(1) from error
    if not math.isfinite(threshold) or not 0 <= threshold < 1:
        raise typer.BadParameter(
            "Use a threshold from 0 to below 1. 阈值须在 0 到 1 之间（不含 1）。",
            param_hint="--threshold",
        )
    try:
        inputs = [
            path.expanduser().resolve(strict=True) for path in (*current, *baseline)
        ]
        target = markdown.expanduser().resolve() if markdown is not None else None
        if target is not None and (
            target in inputs
            or target.exists()
            and any(target.samefile(path) for path in inputs)
        ):
            raise ValueError("The Markdown path also names an input file")
        result = gate(
            load_rows(_read_documents(baseline, "Baseline")),
            load_rows(_read_documents(current, "Result")),
            threshold=threshold,
        )
    except (OSError, RuntimeError, ValueError) as error:
        _error("Invalid benchmark results", "基准结果无效", error)
        raise typer.Exit(2) from error
    if target is not None:
        try:
            write_report_text(target, render_markdown(result))
        except PatchLensError as error:
            _error("Cannot write gate summary", "无法写入门禁摘要", error)
            raise typer.Exit(error.exit_code) from error

    if settings.json_output:
        typer.echo(
            json.dumps(
                {
                    "schema": "patchlens.bench-gate/v1",
                    "patchlens_version": _core.version(),
                    **gate_json(result),
                    "markdown": str(target) if target is not None else None,
                },
                sort_keys=True,
                allow_nan=False,
            )
        )
    else:
        _echo(
            "Metric/指标\tBaseline/基线\tCurrent/当前\tChange/变化\tStatus/状态",
            "Metric\tBaseline\tCurrent\tChange\tStatus",
        )
        for metric in result.metrics:
            values = (
                metric.name,
                _number(metric.baseline),
                _number(metric.current),
                "-" if metric.delta is None else f"{metric.delta:+.4f}",
            )
            _echo(
                "\t".join((*values, "regressed/下降" if metric.regressed else "ok")),
                "\t".join((*values, "regressed" if metric.regressed else "ok")),
            )
    if not result.passed:
        names = ", ".join(metric.name for metric in result.metrics if metric.regressed)
        _echo(
            f"Benchmark gate failed / 基准门禁未通过: {names} "
            f"dropped by more than {threshold:.4f} / 降幅超过 {threshold:.4f}",
            f"Benchmark gate failed: {names} dropped by more than {threshold:.4f}",
            err=True,
        )
        raise typer.Exit(5)
