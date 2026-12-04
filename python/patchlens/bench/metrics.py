"""Measure matching and ranking against synthetic benchmark ground truth."""

from collections.abc import Collection, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Match:
    old_rva: int
    new_rva: int
    similarity: float


@dataclass(frozen=True, slots=True)
class Metrics:
    match_f1: float
    top_1: bool | None
    top_5: bool | None
    top_25: bool | None
    mrr: float | None


def measure(
    matches: Sequence[Match], expected: set[tuple[int, int]], fixed_new: set[int]
) -> Metrics:
    """Score matches already within the caller's benchmark scope.

    Ranking uses increasing similarity and then the old and new RVAs. Each
    ranking metric depends on the first fixed function reached. Noise controls
    have no fixed functions, so their ranking metrics are absent.
    """
    pairs = [(match.old_rva, match.new_rva) for match in matches]
    _check_endpoints(pairs, "Predicted")
    _check_endpoints(expected, "Expected")
    if any(not 0.0 <= match.similarity <= 1.0 for match in matches):
        raise ValueError("Match similarities must be between 0 and 1")
    if any(rva < 0 for rva in fixed_new):
        raise ValueError("Fixed function RVAs must be nonnegative")

    total = len(pairs) + len(expected)
    match_f1 = 2 * len(expected.intersection(pairs)) / total if total else 0.0
    if not fixed_new:
        return Metrics(match_f1, None, None, None, None)

    ranked = sorted(
        matches, key=lambda match: (match.similarity, match.old_rva, match.new_rva)
    )
    first_hit = next(
        (rank for rank, match in enumerate(ranked, 1) if match.new_rva in fixed_new),
        None,
    )
    if first_hit is None:
        return Metrics(match_f1, False, False, False, 0.0)
    return Metrics(
        match_f1, first_hit == 1, first_hit <= 5, first_hit <= 25, 1 / first_hit
    )


def _check_endpoints(pairs: Collection[tuple[int, int]], source: str) -> None:
    old_rvas: set[int] = set()
    new_rvas: set[int] = set()
    for old_rva, new_rva in pairs:
        if old_rva < 0 or new_rva < 0:
            raise ValueError(f"{source} match RVAs must be nonnegative")
        if old_rva in old_rvas or new_rva in new_rvas:
            raise ValueError(f"{source} matches must be one-to-one")
        old_rvas.add(old_rva)
        new_rvas.add(new_rva)
