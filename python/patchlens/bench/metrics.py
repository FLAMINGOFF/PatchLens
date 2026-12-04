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
    matches: Sequence[Match],
    expected: set[tuple[int, int]],
    fixed_new: set[int],
    *,
    ranked_new: Sequence[int | None] | None = None,
) -> Metrics:
    """Score matches already within the caller's benchmark scope.

    The default ranking uses increasing similarity and then the old and new
    RVAs. An explicit ranking lists new RVAs in priority order and preserves
    positions without a new endpoint. Noise controls have no ranking metrics.
    """
    pairs = [(match.old_rva, match.new_rva) for match in matches]
    _check_endpoints(pairs, "Predicted")
    _check_endpoints(expected, "Expected")
    if any(not 0.0 <= match.similarity <= 1.0 for match in matches):
        raise ValueError("Match similarities must be between 0 and 1")
    if any(rva < 0 for rva in fixed_new):
        raise ValueError("Fixed function RVAs must be nonnegative")
    if ranked_new is not None and any(
        rva is not None and (type(rva) is not int or rva < 0) for rva in ranked_new
    ):
        raise ValueError("Ranked function RVAs must be nonnegative integers or absent")

    total = len(pairs) + len(expected)
    match_f1 = 2 * len(expected.intersection(pairs)) / total if total else 0.0
    if not fixed_new:
        return Metrics(match_f1, None, None, None, None)

    if ranked_new is None:
        ranked = sorted(
            matches, key=lambda match: (match.similarity, match.old_rva, match.new_rva)
        )
        ranked_new = [match.new_rva for match in ranked]
    first_hit = next(
        (rank for rank, rva in enumerate(ranked_new, 1) if rva in fixed_new), None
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
