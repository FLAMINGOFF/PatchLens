"""Fit match confidence and candidate scoring weights on labeled benchmark rows.

The rows come from `patchlens bench run --tool patchlens --features PATH`. Cases,
one CVE each in PatchBench, are split into training and test sets with a fixed
seed. Cross-validation on the training cases chooses how strongly each fit is
pulled toward the manual weights. The fitted weights are evaluated on the test
cases against the manual weights and written as a `patchlens.weights/v1` file.
"""

import argparse
import hashlib
import json
import math
import random
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from patchlens.errors import PatchLensError
from patchlens.weights import (
    CONFIDENCE_KEYS,
    SCHEMA,
    SCORING_KEYS,
    STAGES,
    Weights,
    load_weights,
    parse_weights,
)

SEED = 20251204
TEST_FRACTION = 0.3
FOLDS = 5
# L2 penalties toward the manual weights; cross-validation picks one per model.
STRENGTHS = (1.0, 0.1, 0.01)
DIGITS = 6
_ROW_FIELDS = {
    "candidate": {
        "kind",
        "case",
        "target",
        "symbols",
        "match_id",
        "old_rva",
        "new_rva",
        "label",
        "rules",
        "terms",
    },
    "match": {
        "kind",
        "case",
        "target",
        "symbols",
        "old_rva",
        "new_rva",
        "label",
        "stage",
        "similarity",
        "margin",
        "neighbor_agreement",
    },
}


@dataclass(frozen=True, slots=True)
class MatchRow:
    """One accepted match with the inputs of the confidence formula."""

    case: str
    stage: str
    values: tuple[float, float, float]
    label: bool


@dataclass(frozen=True, slots=True)
class CandidateRow:
    """One ranked change: the rule sum and the unweighted score terms."""

    rules: float
    # magnitude, reach and advisory add to the score; noise subtracts.
    signed: tuple[float, float, float, float]
    order: tuple[int, int, int, int, int]
    label: bool


@dataclass(frozen=True, slots=True)
class Ranking:
    """The candidates of one compared pair."""

    case: str
    candidates: tuple[CandidateRow, ...]


@dataclass(frozen=True, slots=True)
class Features:
    matches: tuple[MatchRow, ...]
    rankings: tuple[Ranking, ...]
    sources: tuple[dict[str, Any], ...]

    @property
    def cases(self) -> list[str]:
        return sorted(
            {row.case for row in self.matches}
            | {ranking.case for ranking in self.rankings}
        )

    def select(self, cases: Iterable[str]) -> "Features":
        chosen = set(cases)
        return Features(
            tuple(row for row in self.matches if row.case in chosen),
            tuple(ranking for ranking in self.rankings if ranking.case in chosen),
            self.sources,
        )


def read_features(paths: Sequence[Path]) -> Features:
    """Read and validate JSON Lines written by `bench run --features`."""
    matches: list[tuple[tuple[Any, ...], MatchRow]] = []
    candidates: dict[tuple[str, str, str], list[CandidateRow]] = {}
    seen: set[tuple[Any, ...]] = set()
    sources = []
    for path in paths:
        body = path.read_bytes()
        count = 0
        for number, line in enumerate(body.decode("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            count += 1
            try:
                row = json.loads(line)
                key, parsed = _parse_row(row)
            except (ValueError, TypeError, KeyError) as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            if key in seen:
                raise ValueError(f"{path}:{number}: duplicate row")
            seen.add(key)
            if isinstance(parsed, MatchRow):
                matches.append((key, parsed))
            else:
                candidates.setdefault(key[1:4], []).append(parsed)
        sources.append({"rows": count, "sha256": hashlib.sha256(body).hexdigest()})
    rankings = tuple(
        Ranking(pair[0], tuple(sorted(rows, key=lambda row: row.order)))
        for pair, rows in sorted(candidates.items())
    )
    ordered = tuple(row for _, row in sorted(matches, key=lambda item: item[0]))
    return Features(ordered, rankings, tuple(sources))


def _parse_row(row: object) -> tuple[tuple[Any, ...], MatchRow | CandidateRow]:
    if not isinstance(row, dict) or row.get("kind") not in _ROW_FIELDS:
        raise ValueError("expected a candidate or match row")
    kind = row["kind"]
    if set(row) != _ROW_FIELDS[kind]:
        raise ValueError(f"expected the fields {', '.join(sorted(_ROW_FIELDS[kind]))}")
    case, target, symbols = (_text(row[name]) for name in ("case", "target", "symbols"))
    old, new = _rva(row["old_rva"]), _rva(row["new_rva"])
    label = row["label"]
    if not isinstance(label, bool):
        raise ValueError("label must be true or false")
    if kind == "match":
        if row["stage"] not in STAGES or old is None or new is None:
            raise ValueError("matches need a known stage and two addresses")
        values = (
            _number(row["similarity"], 0.0, 1.0),
            _number(row["margin"], -1.0, 1.0),
            _number(row["neighbor_agreement"], 0.0, 1.0),
        )
        key = ("match", case, target, symbols, old, new)
        return key, MatchRow(case, row["stage"], values, label)
    terms = row["terms"]
    if not isinstance(terms, dict) or set(terms) != set(SCORING_KEYS):
        raise ValueError(f"terms must hold {', '.join(SCORING_KEYS)}")
    unit = {name: _number(terms[name], 0.0, 1.0) for name in SCORING_KEYS}
    match_id = row["match_id"]
    if isinstance(match_id, bool) or not isinstance(match_id, int):
        raise ValueError("match_id must be an integer")
    # The score command breaks ties by address, with missing sides first, then ID.
    order = (
        int(old is not None),
        old or 0,
        int(new is not None),
        new or 0,
        match_id,
    )
    candidate = CandidateRow(
        rules=_number(row["rules"], 0.0, math.inf),
        signed=(unit["magnitude"], unit["reach"], unit["advisory"], -unit["noise"]),
        order=order,
        label=label,
    )
    return ("candidate", case, target, symbols, match_id), candidate


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("case, target and symbols must be nonempty strings")
    return value


def _rva(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("addresses must be nonnegative integers or null")
    return value


def _number(value: object, low: float, high: float) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or not low <= value <= high
    ):
        raise ValueError(f"expected a number between {low} and {high}")
    return float(value)


def split_cases(
    cases: Sequence[str], seed: int, test_fraction: float
) -> tuple[list[str], list[str]]:
    """Shuffle cases with the seed and hold out a fraction of them for testing."""
    if len(cases) < 3:
        raise ValueError("Fitting needs at least 3 cases")
    shuffled = sorted(cases)
    random.Random(seed).shuffle(shuffled)
    count = min(len(shuffled) - 2, max(1, round(len(shuffled) * test_fraction)))
    return sorted(shuffled[count:]), sorted(shuffled[:count])


def assign_folds(cases: Sequence[str], seed: int, folds: int) -> list[list[str]]:
    """Deal shuffled training cases into folds for cross-validation."""
    shuffled = sorted(cases)
    random.Random(seed + 1).shuffle(shuffled)
    count = min(folds, len(shuffled))
    return [sorted(shuffled[index::count]) for index in range(count)]


# Confidence: logistic regression with one intercept per stage.


def _design(row: MatchRow) -> list[float]:
    return [float(row.stage == stage) for stage in STAGES] + list(row.values)


def _logit(theta: Sequence[float], row: MatchRow) -> float:
    return sum(weight * value for weight, value in zip(theta, _design(row)))


def _objective(
    theta: Sequence[float],
    rows: Sequence[MatchRow],
    prior: Sequence[float],
    strength: float,
) -> float:
    loss = sum(_log_loss(_logit(theta, row), row.label) for row in rows) / len(rows)
    penalty = sum((a - b) ** 2 for a, b in zip(theta, prior))
    return loss + strength * penalty / 2


def fit_confidence(
    rows: Sequence[MatchRow], prior: Sequence[float], strength: float
) -> list[float]:
    """Minimize the mean log loss plus an L2 pull toward the prior by Newton steps."""
    theta = list(prior)
    if not rows:
        return theta
    size = len(theta)
    current = _objective(theta, rows, prior, strength)
    for _ in range(100):
        gradient = [strength * (a - b) for a, b in zip(theta, prior)]
        hessian = [
            [strength if row == column else 0.0 for column in range(size)]
            for row in range(size)
        ]
        for match in rows:
            design = _design(match)
            probability = _sigmoid(_logit(theta, match))
            error = (probability - float(match.label)) / len(rows)
            curvature = probability * (1 - probability) / len(rows)
            for i in range(size):
                gradient[i] += error * design[i]
                for j in range(size):
                    hessian[i][j] += curvature * design[i] * design[j]
        step = _solve(hessian, gradient)
        scale = 1.0
        while True:
            candidate = [a - scale * b for a, b in zip(theta, step)]
            value = _objective(candidate, rows, prior, strength)
            if value <= current or scale < 1e-6:
                break
            scale /= 2
        if value > current:
            break
        change = max(abs(a - b) for a, b in zip(candidate, theta))
        theta, current = candidate, value
        if change < 1e-10:
            break
    return theta


def _solve(matrix: list[list[float]], vector: list[float]) -> list[float]:
    """Solve a small positive definite system by Gaussian elimination."""
    size = len(vector)
    rows = [[*matrix[index], vector[index]] for index in range(size)]
    for column in range(size):
        pivot = max(range(column, size), key=lambda index: abs(rows[index][column]))
        rows[column], rows[pivot] = rows[pivot], rows[column]
        for index in range(column + 1, size):
            factor = rows[index][column] / rows[column][column]
            for position in range(column, size + 1):
                rows[index][position] -= factor * rows[column][position]
    result = [0.0] * size
    for index in reversed(range(size)):
        known = sum(
            rows[index][position] * result[position]
            for position in range(index + 1, size)
        )
        result[index] = (rows[index][size] - known) / rows[index][index]
    return result


# Scoring: pairwise logistic loss between fixed and other candidates of a pair.


def fit_scoring(
    rankings: Sequence[Ranking], prior: Sequence[float], strength: float
) -> list[float]:
    """Fit the four term weights within [0, 1]; rule weights keep a coefficient of 1.

    Each pair's fixed and unfixed candidates form pairs weighted so that every
    pair counts once. Coordinate steps minimize a quadratic upper bound of the
    loss, so the objective never increases.
    """
    pairs: list[tuple[float, tuple[float, ...], float]] = []
    lists = 0
    for ranking in rankings:
        positives = [row for row in ranking.candidates if row.label]
        negatives = [row for row in ranking.candidates if not row.label]
        if not positives or not negatives:
            continue
        lists += 1
        share = 1.0 / (len(positives) * len(negatives))
        for positive in positives:
            for negative in negatives:
                difference = tuple(
                    a - b for a, b in zip(positive.signed, negative.signed)
                )
                pairs.append((positive.rules - negative.rules, difference, share))
    weights = list(prior)
    if not pairs:
        return weights
    margins = [
        base + sum(weight * value for weight, value in zip(weights, difference))
        for base, difference, _ in pairs
    ]
    bounds = [
        strength
        + sum(share * difference[index] ** 2 for _, difference, share in pairs)
        / (4 * lists)
        for index in range(len(weights))
    ]
    for _ in range(1000):
        largest = 0.0
        for index in range(len(weights)):
            if bounds[index] <= 0:
                continue
            gradient = strength * (weights[index] - prior[index])
            for position, (_, difference, share) in enumerate(pairs):
                gradient -= (
                    share * _sigmoid(-margins[position]) * difference[index] / lists
                )
            value = min(1.0, max(0.0, weights[index] - gradient / bounds[index]))
            delta = value - weights[index]
            if delta:
                weights[index] = value
                for position, (_, difference, _) in enumerate(pairs):
                    margins[position] += delta * difference[index]
            largest = max(largest, abs(delta))
        if largest < 1e-10:
            break
    return weights


# Evaluation.


def ranking_metrics(
    rankings: Sequence[Ranking], weights: Sequence[float]
) -> dict[str, float | int | None]:
    """Top-1, Top-5 and MRR over the pairs that have a labeled fix."""
    hits_1 = hits_5 = 0
    reciprocal = 0.0
    count = 0
    for ranking in rankings:
        if not any(row.label for row in ranking.candidates):
            continue
        ordered = sorted(
            ranking.candidates,
            key=lambda row: (-_score(row, weights), row.order),
        )
        rank = next(index for index, row in enumerate(ordered, 1) if row.label)
        count += 1
        hits_1 += rank == 1
        hits_5 += rank <= 5
        reciprocal += 1 / rank
    if not count:
        return {"pairs": 0, "top_1": None, "top_5": None, "mrr": None}
    return {
        "pairs": count,
        "top_1": _round(hits_1 / count),
        "top_5": _round(hits_5 / count),
        "mrr": _round(reciprocal / count),
    }


def confidence_metrics(
    rows: Sequence[MatchRow], theta: Sequence[float]
) -> dict[str, float | int | None]:
    """Mean log loss and Brier score of the match confidence."""
    if not rows:
        return {"matches": 0, "log_loss": None, "brier": None}
    loss = brier = 0.0
    for row in rows:
        logit = _logit(theta, row)
        loss += _log_loss(logit, row.label)
        brier += (_sigmoid(logit) - float(row.label)) ** 2
    return {
        "matches": len(rows),
        "log_loss": _round(loss / len(rows)),
        "brier": _round(brier / len(rows)),
    }


def _score(row: CandidateRow, weights: Sequence[float]) -> float:
    return row.rules + sum(weight * value for weight, value in zip(weights, row.signed))


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1 / (1 + math.exp(-value))
    exponential = math.exp(value)
    return exponential / (1 + exponential)


def _log_loss(logit: float, label: bool) -> float:
    """-log(sigmoid(logit)) for fixes and -log(1 - sigmoid(logit)) otherwise."""
    value = -logit if label else logit
    if value > 0:
        return value + math.log1p(math.exp(-value))
    return math.log1p(math.exp(value))


def _round(value: float) -> float:
    rounded = round(value, DIGITS)
    return 0.0 if rounded == 0 else rounded


def _mean(values: Iterable[float | int | None]) -> float | None:
    present = [float(value) for value in values if value is not None]
    return _round(sum(present) / len(present)) if present else None


# Cross-validation and the complete fit.


def _cross_validate(
    features: Features,
    folds: list[list[str]],
    fit: Callable[[Features, float], list[float]],
    measure: Callable[[Features, Sequence[float]], dict[str, float | int | None]],
    manual: Sequence[float],
    metrics: tuple[str, ...],
) -> dict[str, dict[str, float | None]]:
    held_out = [features.select(fold) for fold in folds]
    trained = [
        features.select(case for other in folds if other is not fold for case in other)
        for fold in folds
    ]
    results = {"manual": _summarize([measure(data, manual) for data in held_out])}
    for strength in STRENGTHS:
        scores = [
            measure(test, _rounded(fit(train, strength)))
            for train, test in zip(trained, held_out)
        ]
        results[str(strength)] = _summarize(scores)
    return {
        name: {key: value[key] for key in metrics} for name, value in results.items()
    }


def _summarize(
    scores: Sequence[dict[str, float | int | None]],
) -> dict[str, float | None]:
    return {key: _mean(score[key] for score in scores) for key in scores[0]}


def _choose(
    results: dict[str, dict[str, float | None]],
    better: Callable[[dict[str, float | None]], tuple[float, ...]],
) -> float:
    """Pick the strength with the best result; ties keep the stronger pull."""
    best = STRENGTHS[0]
    for strength in STRENGTHS[1:]:
        if better(results[str(strength)]) > better(results[str(best)]):
            best = strength
    return best


def _rounded(values: Iterable[float]) -> list[float]:
    return [_round(value) for value in values]


def fit_weights(
    features: Features,
    manual: Weights,
    *,
    seed: int = SEED,
    test_fraction: float = TEST_FRACTION,
    folds: int = FOLDS,
) -> dict[str, Any]:
    """Return a `patchlens.weights/v1` object fitted on the training cases."""
    if not 0 < test_fraction < 1:
        raise ValueError("The test fraction must be between 0 and 1")
    if folds < 2:
        raise ValueError("Cross-validation needs at least 2 folds")
    train_cases, test_cases = split_cases(features.cases, seed, test_fraction)
    train, test = features.select(train_cases), features.select(test_cases)
    groups = assign_folds(train_cases, seed, folds)
    prior_confidence = [manual.confidence[key] for key in CONFIDENCE_KEYS]
    prior_scoring = [manual.scoring[key] for key in SCORING_KEYS]

    def fit_c(data: Features, strength: float) -> list[float]:
        return fit_confidence(data.matches, prior_confidence, strength)

    def fit_s(data: Features, strength: float) -> list[float]:
        return fit_scoring(data.rankings, prior_scoring, strength)

    def measure_c(data: Features, theta: Sequence[float]) -> dict[str, Any]:
        return confidence_metrics(data.matches, theta)

    def measure_s(data: Features, weights: Sequence[float]) -> dict[str, Any]:
        return ranking_metrics(data.rankings, weights)

    confidence_cv = _cross_validate(
        train, groups, fit_c, measure_c, prior_confidence, ("log_loss", "brier")
    )
    scoring_cv = _cross_validate(
        train, groups, fit_s, measure_s, prior_scoring, ("top_5", "mrr", "top_1")
    )

    def lower_loss(result: dict[str, float | None]) -> tuple[float, ...]:
        loss = result["log_loss"]
        return (-math.inf if loss is None else -loss,)

    def better_ranking(result: dict[str, float | None]) -> tuple[float, ...]:
        return tuple(
            -math.inf if result[key] is None else float(result[key] or 0.0)
            for key in ("top_5", "mrr", "top_1")
        )

    confidence_strength = _choose(confidence_cv, lower_loss)
    scoring_strength = _choose(scoring_cv, better_ranking)
    theta = _rounded(fit_c(train, confidence_strength))
    weights = _rounded(fit_s(train, scoring_strength))
    manual_test = {
        **ranking_metrics(test.rankings, prior_scoring),
        **confidence_metrics(test.matches, prior_confidence),
    }
    fitted_test = {
        **ranking_metrics(test.rankings, weights),
        **confidence_metrics(test.matches, theta),
    }
    manual_top_5, fitted_top_5 = manual_test["top_5"], fitted_test["top_5"]
    accepted = (
        manual_top_5 is not None
        and fitted_top_5 is not None
        and fitted_top_5 > manual_top_5
    )
    return {
        "schema": SCHEMA,
        "source": "fit",
        "confidence": dict(zip(CONFIDENCE_KEYS, theta)),
        "scoring": dict(zip(SCORING_KEYS, weights)),
        "fit": {
            "script": "scripts/fit_weights.py",
            "seed": seed,
            "test_fraction": test_fraction,
            "folds": len(groups),
            "features": list(features.sources),
            "cases": {"train": train_cases, "test": test_cases},
            "strength": {
                "confidence": confidence_strength,
                "scoring": scoring_strength,
            },
            "cross_validation": {"confidence": confidence_cv, "scoring": scoring_cv},
            "test": {"manual": manual_test, "fitted": fitted_test},
            "accepted": accepted,
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("features", nargs="+", type=Path, help="JSON Lines rows")
    parser.add_argument("-o", "--out", required=True, type=Path, help="Weights file")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--test-fraction", type=float, default=TEST_FRACTION)
    parser.add_argument("--folds", type=int, default=FOLDS)
    parser.add_argument(
        "--manual", type=Path, help="Weights to compare with (default: shipped)"
    )
    arguments = parser.parse_args(argv)
    try:
        manual = load_weights(arguments.manual)
        result = fit_weights(
            read_features(arguments.features),
            manual,
            seed=arguments.seed,
            test_fraction=arguments.test_fraction,
            folds=arguments.folds,
        )
        parse_weights(result, "fitted weights")
        arguments.out.write_text(
            json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
    except (OSError, UnicodeDecodeError, ValueError, PatchLensError) as error:
        print(f"fit_weights: {error}", file=sys.stderr)
        return 2
    test = result["fit"]["test"]
    print(
        f"Test Top-5: manual {test['manual']['top_5']}, "
        f"fitted {test['fitted']['top_5']}; "
        f"accepted: {'yes' if result['fit']['accepted'] else 'no'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
