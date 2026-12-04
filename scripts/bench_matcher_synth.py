"""Measure local matcher predictions on the complete synthetic benchmark."""

import argparse
import csv
import math
from dataclasses import dataclass, field
from pathlib import Path

from patchlens.bench.metrics import Match, measure
from patchlens.bench.runner import BenchmarkResult, summarize
from patchlens.bench.synth import TARGETS, load_synthetic_pairs
from patchlens.plx.cache import file_sha256

TRUTH = Path(__file__).resolve().parents[1] / "testdata" / "synth" / "truth.json"
CASES_PER_TARGET = 19


@dataclass
class Predictions:
    old_digest: str
    new_digest: str
    elapsed_seconds: float
    matches: list[Match] = field(default_factory=list)


def _read_predictions(path: Path) -> dict[tuple[str, str], Predictions]:
    pairs: dict[tuple[str, str], Predictions] = {}
    current = None
    with path.open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(stream, delimiter="\t")
        if next(rows, None) != ["patchlens.matcher-bench/v1"]:
            raise ValueError("Invalid matcher prediction header")
        for row in rows:
            match row:
                case ["pair", case_id, target, old_digest, new_digest, elapsed]:
                    key = (case_id, target)
                    seconds = float(elapsed)
                    if key in pairs or not math.isfinite(seconds) or seconds < 0:
                        raise ValueError(
                            f"Invalid prediction pair on line {rows.line_num}"
                        )
                    current = Predictions(old_digest, new_digest, seconds)
                    pairs[key] = current
                case ["match", old, new, similarity] if current is not None:
                    current.matches.append(Match(int(old), int(new), float(similarity)))
                case _:
                    raise ValueError(
                        f"Unexpected prediction row on line {rows.line_num}"
                    )
    return pairs


def run(manifest: Path, truth: Path, predictions: Path) -> float:
    observed = _read_predictions(predictions)
    rows = []
    for target in sorted(TARGETS):
        pairs = load_synthetic_pairs(manifest, truth, target=target, symbols="stripped")
        if len(pairs) != CASES_PER_TARGET:
            raise ValueError(
                f"Expected {CASES_PER_TARGET} synthetic pairs for {target}"
            )
        target_rows = []
        for pair in pairs:
            result = observed.pop((pair.case_id, target), None)
            if result is None:
                raise ValueError(f"Missing predictions for {pair.case_id} ({target})")
            if (result.old_digest, result.new_digest) != (
                file_sha256(pair.old),
                file_sha256(pair.new),
            ):
                raise ValueError(
                    f"Predictions and synthetic artifacts differ for {pair.case_id} ({target})"
                )
            metrics = measure(
                [
                    match
                    for match in result.matches
                    if match.old_rva in pair.old_labels
                    or match.new_rva in pair.new_labels
                ],
                pair.expected,
                pair.fixed_new,
            )
            target_rows.append(
                BenchmarkResult(
                    pair.case_id, target, pair.symbols, metrics, result.elapsed_seconds
                )
            )
        target_summary = summarize(target_rows)
        print(
            f"{target}: {target_summary.cases} pairs, "
            f"macro F1 {target_summary.match_f1:.4f}, {target_summary.elapsed_seconds:.3f} s"
        )
        rows.extend(target_rows)
    if observed:
        raise ValueError(f"Unexpected prediction pairs: {sorted(observed)}")
    summary = summarize(rows)
    print(
        f"Synthetic benchmark: {summary.cases} pairs, macro F1 {summary.match_f1:.4f}, "
        f"{summary.elapsed_seconds:.3f} s"
    )
    return summary.match_f1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Measure matcher F1 on generated samples / 计算合成样本的匹配 F1"
    )
    parser.add_argument(
        "manifest", type=Path, help="Synthetic build manifest / 合成样本构建清单"
    )
    parser.add_argument(
        "predictions", type=Path, help="Rust test predictions TSV / Rust 测试输出 TSV"
    )
    parser.add_argument(
        "--truth", type=Path, default=TRUTH, help="Synthetic case truth / 合成样本真值"
    )
    options = parser.parse_args()
    try:
        score = run(options.manifest, options.truth, options.predictions)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if score < 0.95:
        raise SystemExit(f"Macro F1 below 0.95 / 宏平均 F1 低于 0.95 ({score:.4f})")


if __name__ == "__main__":
    main()
