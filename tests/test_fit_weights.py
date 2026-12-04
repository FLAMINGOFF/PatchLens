import json
import math
import random
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.weights import load_weights

from scripts.fit_weights import (
    CandidateRow,
    Ranking,
    assign_folds,
    fit_scoring,
    main,
    ranking_metrics,
    split_cases,
)

MANUAL = load_weights()
SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas/weights-v1.schema.json").read_text()
)


def _rows(cases: int = 12, seed: int = 11) -> list[dict[str, Any]]:
    """Pairs whose fix is mentioned by the advisory but hidden by broad rewrites."""
    generator = random.Random(seed)
    rows: list[dict[str, Any]] = []
    for index in range(cases):
        source = {
            "case": f"CVE-2099-{index:04d}",
            "target": "pe-x64",
            "symbols": "stripped",
        }
        easy = index % 4 == 0
        specs = [
            (True, 0.2, 0.15, 0.6 + 0.3 * generator.random(), 0.1),
            *[
                (False, 0.2, 0.9 + 0.1 * generator.random(), 0.05, 0.0)
                for _ in range(2 if easy else 6)
            ],
            *[(False, 0.0, 0.3 * generator.random(), 0.1, 0.5) for _ in range(3)],
        ]
        for match_id, (label, rules, magnitude, advisory, noise) in enumerate(specs):
            rows.append(
                {
                    "kind": "candidate",
                    **source,
                    "match_id": match_id + 1,
                    "old_rva": 0x1000 * (match_id + 1),
                    "new_rva": 0x1000 * (match_id + 1) + 0x10,
                    "label": label,
                    "rules": rules,
                    "terms": {
                        "magnitude": round(magnitude, 6),
                        "reach": round(0.5 * generator.random(), 6),
                        "advisory": round(advisory, 6),
                        "noise": noise,
                    },
                }
            )
        for match_id in range(30):
            stage = ("assignment", "propagation", "anchor_hash")[match_id % 3]
            similarity = generator.random()
            margin = generator.uniform(-0.2, 0.6)
            neighbors = generator.random()
            # Assignment and propagation are more reliable than the manual priors say.
            logit = 0.5 + 4.0 * similarity + 2.0 * margin + 0.5 * neighbors
            rows.append(
                {
                    "kind": "match",
                    **source,
                    "old_rva": 0x8000 + match_id,
                    "new_rva": 0x9000 + match_id,
                    "label": generator.random() < 1 / (1 + math.exp(-logit)),
                    "stage": stage,
                    "similarity": round(similarity, 6),
                    "margin": round(margin, 6),
                    "neighbor_agreement": round(neighbors, 6),
                }
            )
    return rows


def _write(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    return path


def test_fit_is_reproducible_and_beats_the_manual_ranking(tmp_path: Path) -> None:
    features = _write(tmp_path / "features.jsonl", _rows())
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    assert main([str(features), "-o", str(first)]) == 0
    assert main([str(features), "-o", str(second)]) == 0
    assert first.read_bytes() == second.read_bytes()

    Draft202012Validator(SCHEMA).validate(json.loads(first.read_text()))
    fitted = load_weights(first)
    assert fitted.source == "fit" and fitted.fit is not None
    fit = fitted.fit
    train, test = fit["cases"]["train"], fit["cases"]["test"]
    assert not set(train) & set(test)
    assert sorted(train + test) == [f"CVE-2099-{index:04d}" for index in range(12)]
    assert (len(test), fit["seed"], fit["folds"]) == (4, 20251204, 5)
    assert fit["features"] == [
        {"rows": 12 * 30 + 9 * 10 + 3 * 6, "sha256": fit["features"][0]["sha256"]}
    ]
    assert set(fit["cross_validation"]["scoring"]) == {"manual", "1.0", "0.1", "0.01"}

    manual, result = fit["test"]["manual"], fit["test"]["fitted"]
    assert fit["accepted"] is True
    assert result["top_5"] > manual["top_5"]
    assert result["log_loss"] < manual["log_loss"]
    assert fitted.scoring["advisory"] > MANUAL.scoring["advisory"]
    assert fitted.scoring["magnitude"] < MANUAL.scoring["magnitude"]
    assert all(0.0 <= value <= 1.0 for value in fitted.scoring.values())
    # The plugin and name anchors have no rows, so they keep the manual priors.
    for stage in ("plugin", "anchor_name", "anchor_ref"):
        assert fitted.confidence[stage] == MANUAL.confidence[stage]
    assert fitted.confidence["assignment"] > MANUAL.confidence["assignment"]

    other = tmp_path / "other.json"
    assert main([str(features), "-o", str(other), "--seed", "7"]) == 0
    assert json.loads(other.read_text())["fit"]["cases"]["test"] != test


def test_split_folds_and_rankings_are_deterministic() -> None:
    cases = [f"case-{index}" for index in range(10)]
    train, test = split_cases(cases, 3, 0.3)
    assert (train, test) == split_cases(list(reversed(cases)), 3, 0.3)
    assert len(test) == 3 and sorted(train + test) == cases
    folds = assign_folds(train, 3, 5)
    assert len(folds) == 5 and sorted(sum(folds, [])) == train
    assert len(assign_folds(train[:3], 3, 5)) == 3
    with pytest.raises(ValueError, match="at least 3 cases"):
        split_cases(cases[:2], 3, 0.3)

    tied = Ranking(
        "case",
        (
            CandidateRow(0.5, (0.0, 0.0, 0.0, 0.0), (1, 32, 1, 32, 2), False),
            CandidateRow(0.5, (0.0, 0.0, 0.0, 0.0), (1, 16, 1, 16, 9), True),
            CandidateRow(0.1, (1.0, 0.0, 0.0, 0.0), (0, 0, 1, 8, 1), False),
        ),
    )
    # Equal scores keep the score command's address order.
    assert ranking_metrics([tied], [0.0, 0.0, 0.0, 0.0])["top_1"] == 1.0
    assert ranking_metrics([tied], [1.0, 0.0, 0.0, 0.0])["mrr"] == 0.5
    # Without negative examples nothing moves away from the prior.
    alone = Ranking("case", tied.candidates[1:2])
    assert fit_scoring([alone], [0.35, 0.12, 0.3, 0.3], 0.1) == [0.35, 0.12, 0.3, 0.3]


def test_invalid_rows_and_too_few_cases_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _rows(cases=3)
    broken = dict(rows[0], label="yes")
    path = _write(tmp_path / "broken.jsonl", [broken, *rows[1:]])
    assert main([str(path), "-o", str(tmp_path / "out.json")]) == 2
    assert "broken.jsonl:1: label must be true or false" in capsys.readouterr().err

    path = _write(tmp_path / "duplicate.jsonl", [rows[0], rows[0]])
    assert main([str(path), "-o", str(tmp_path / "out.json")]) == 2
    assert "duplicate row" in capsys.readouterr().err

    path = _write(tmp_path / "small.jsonl", _rows(cases=2))
    assert main([str(path), "-o", str(tmp_path / "out.json")]) == 2
    assert "at least 3 cases" in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()

    path = _write(tmp_path / "unknown.jsonl", [dict(rows[0], extra=1)])
    assert main([str(path), "-o", str(tmp_path / "out.json")]) == 2
    assert "expected the fields" in capsys.readouterr().err
