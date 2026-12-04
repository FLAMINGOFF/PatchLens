"""Run a baseline and report comparable metrics for generated samples."""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from statistics import fmean
from tempfile import TemporaryDirectory
from time import perf_counter

from patchlens.backends.base import BackendError
from patchlens.bench import _bindiff, _ghidriff
from patchlens.bench.metrics import Metrics, measure
from patchlens.bench.synth import SyntheticPair


class BaselineTool(StrEnum):
    GHIDRIFF = "ghidriff"
    BINDIFF = "bindiff"


@dataclass(frozen=True)
class BenchmarkResult:
    case_id: str
    target: str
    symbols: str
    metrics: Metrics
    elapsed_seconds: float


@dataclass(frozen=True)
class BenchmarkSummary:
    cases: int
    patch_cases: int
    match_f1: float
    top_1: float | None
    top_5: float | None
    top_25: float | None
    mrr: float | None
    elapsed_seconds: float


def summarize(rows: Sequence[BenchmarkResult]) -> BenchmarkSummary:
    """Average quality by case and sum the elapsed comparison time."""
    patches = [row.metrics for row in rows if row.metrics.mrr is not None]
    return BenchmarkSummary(
        cases=len(rows),
        patch_cases=len(patches),
        match_f1=fmean(row.metrics.match_f1 for row in rows),
        top_1=fmean(bool(metric.top_1) for metric in patches) if patches else None,
        top_5=fmean(bool(metric.top_5) for metric in patches) if patches else None,
        top_25=fmean(bool(metric.top_25) for metric in patches) if patches else None,
        mrr=fmean(metric.mrr for metric in patches if metric.mrr is not None)
        if patches
        else None,
        elapsed_seconds=sum(row.elapsed_seconds for row in rows),
    )


def run_baseline(
    tool: BaselineTool, pairs: Sequence[SyntheticPair], *, timeout_s: float
) -> list[BenchmarkResult]:
    """Measure each comparison in an isolated workspace."""
    run = (
        _ghidriff.run_ghidriff
        if tool is BaselineTool.GHIDRIFF
        else _bindiff.run_bindiff
    )
    results = []
    with TemporaryDirectory(prefix="patchlens-bench-") as scratch:
        for index, pair in enumerate(pairs):
            workspace = Path(scratch) / str(index)
            workspace.mkdir()
            start = perf_counter()
            try:
                matches = run(pair.old, pair.new, workspace, timeout_s=timeout_s)
            except BackendError as error:
                raise BackendError(
                    f"{pair.case_id} ({pair.target}, {pair.symbols}): {error}",
                    exit_code=error.exit_code,
                ) from error
            elapsed = perf_counter() - start
            measured = measure(
                [
                    match
                    for match in matches
                    if match.old_rva in pair.old_labels
                    or match.new_rva in pair.new_labels
                ],
                pair.expected,
                pair.fixed_new,
            )
            results.append(
                BenchmarkResult(
                    pair.case_id, pair.target, pair.symbols, measured, elapsed
                )
            )
    return results
