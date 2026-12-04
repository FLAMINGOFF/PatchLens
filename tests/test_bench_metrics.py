import pytest
from patchlens.bench.metrics import Match, Metrics, measure


def test_metrics_count_false_positives_and_false_negatives() -> None:
    expected = {(0x10, 0x100), (0x20, 0x200), (0x30, 0x300), (0x40, 0x400)}
    predicted = [
        Match(0x40, 0x400, 0.9),
        Match(0x30, 0x300, 0.3),
        Match(0x50, 0x500, 0.1),
    ]

    assert measure(predicted, expected, {0x300}) == Metrics(
        match_f1=4 / 7, top_1=False, top_5=True, top_25=True, mrr=0.5
    )


def test_similarity_ties_use_old_address_order() -> None:
    matches = [
        Match(0x30, 0x100, 0.2),
        Match(0x20, 0x200, 0.2),
        Match(0x10, 0x300, 0.1),
    ]
    expected = {(match.old_rva, match.new_rva) for match in matches}
    metrics = Metrics(1.0, False, True, True, 0.5)

    assert measure(matches, expected, {0x100, 0x200}) == metrics
    assert measure(matches[::-1], expected, {0x100, 0x200}) == metrics


@pytest.mark.parametrize(
    ("rank", "expected"),
    [
        (1, Metrics(1.0, True, True, True, 1.0)),
        (5, Metrics(1.0, False, True, True, 0.2)),
        (25, Metrics(1.0, False, False, True, 0.04)),
        (26, Metrics(1.0, False, False, False, 1 / 26)),
    ],
)
def test_ranking_cutoffs(rank: int, expected: Metrics) -> None:
    matches = [Match(i, 100 + i, i / 26) for i in range(1, 27)]
    assert (
        measure(matches, {(i, 100 + i) for i in range(1, 27)}, {100 + rank}) == expected
    )


def test_fixed_function_missing_from_predictions() -> None:
    assert measure([Match(1, 10, 0.4)], {(1, 10), (2, 20)}, {20}) == Metrics(
        2 / 3, False, False, False, 0.0
    )


def test_ranking_counts_the_new_function_even_with_an_incorrect_match() -> None:
    assert measure([Match(2, 10, 0.4)], {(1, 10)}, {10}) == Metrics(
        0.0, True, True, True, 1.0
    )


def test_noise_controls_keep_matching_metrics_only() -> None:
    assert measure([Match(1, 10, 1.0)], {(1, 10)}, set()) == Metrics(
        1.0, None, None, None, None
    )
    assert measure([], set(), set()) == Metrics(0.0, None, None, None, None)


@pytest.mark.parametrize(
    "duplicate", [Match(1, 20, 0.3), Match(2, 10, 0.3), Match(1, 10, 0.4)]
)
def test_predictions_must_be_one_to_one(duplicate: Match) -> None:
    with pytest.raises(ValueError, match="Predicted matches must be one-to-one"):
        measure([Match(1, 10, 0.4), duplicate], {(1, 10)}, {10})


def test_expected_matches_must_be_one_to_one() -> None:
    with pytest.raises(ValueError, match="Expected matches must be one-to-one"):
        measure([], {(1, 10), (2, 10)}, {10})


@pytest.mark.parametrize("similarity", [-0.1, 1.1, float("nan"), float("inf")])
def test_similarities_are_unit_interval_values(similarity: float) -> None:
    with pytest.raises(ValueError, match="Match similarities must be between 0 and 1"):
        measure([Match(1, 10, similarity)], {(1, 10)}, {10})
