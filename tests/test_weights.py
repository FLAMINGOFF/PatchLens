import json
import math
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.api import core_config
from patchlens.errors import PatchLensError
from patchlens.weights import (
    CONFIDENCE_KEYS,
    SCORING_KEYS,
    load_weights,
    parse_weights,
)

SCHEMA = json.loads(
    (Path(__file__).resolve().parents[1] / "schemas/weights-v1.schema.json").read_text()
)


def test_shipped_weights_are_the_manual_coefficients() -> None:
    weights = load_weights()
    Draft202012Validator(SCHEMA).validate(weights.to_json())
    assert (weights.source, weights.fit) == ("manual", None)
    assert tuple(weights.confidence) == CONFIDENCE_KEYS
    assert tuple(weights.scoring) == SCORING_KEYS
    assert weights.scoring == {
        "magnitude": 0.35,
        "reach": 0.12,
        "advisory": 0.30,
        "noise": 0.30,
    }
    assert weights.confidence["plugin"] == 4.0
    assert weights.confidence["assignment"] == -1.3
    assert parse_weights(weights.to_json()) == weights
    assert load_weights() is load_weights()


def test_invalid_weights_are_input_errors(tmp_path: Path) -> None:
    valid = load_weights().to_json()
    cases: list[tuple[Any, str]] = [
        ([], "expected a patchlens.weights/v1 object"),
        ({**valid, "schema": "other/v1"}, "expected a patchlens.weights/v1"),
        ({**valid, "extra": 1}, "unknown fields extra"),
        ({**valid, "source": "guess"}, "source must be manual or fit"),
        ({**valid, "fit": []}, "fit must be an object or null"),
        ({**valid, "scoring": {"magnitude": 0.3}}, "expected the keys"),
        ({**valid, "scoring": {**valid["scoring"], "noise": 1.5}}, "noise must be"),
        ({**valid, "scoring": {**valid["scoring"], "reach": True}}, "reach must be"),
        (
            {**valid, "confidence": {**valid["confidence"], "margin": math.inf}},
            "margin must be a number finite",
        ),
    ]
    for data, message in cases:
        with pytest.raises(PatchLensError, match=message) as failure:
            parse_weights(data)
        assert failure.value.exit_code == 2

    fitted = tmp_path / "weights.json"
    fitted.write_text(
        json.dumps({**valid, "source": "fit", "fit": {"seed": 1}}), encoding="utf-8"
    )
    assert load_weights(fitted).fit == {"seed": 1}
    fitted.write_text("{", encoding="utf-8")
    with pytest.raises(PatchLensError, match="not valid JSON") as invalid:
        load_weights(fitted)
    assert invalid.value.exit_code == 2
    with pytest.raises(PatchLensError, match="Cannot read weights") as missing:
        load_weights(tmp_path / "missing.json")
    assert missing.value.exit_code == 2


def test_core_config_adds_shipped_confidence_under_configured_values() -> None:
    shipped = load_weights().confidence
    assert core_config({}) == {"matcher": {"confidence": shipped}}
    configured = core_config(
        {"matcher": {"top_k": 4, "confidence": {"margin": 3.0}}, "differ": {}}
    )
    assert configured == {
        "matcher": {"top_k": 4, "confidence": {**shipped, "margin": 3.0}},
        "differ": {},
    }
    # Malformed sections pass through for the native validator to reject.
    assert core_config({"matcher": []}) == {"matcher": []}
    assert core_config({"matcher": {"confidence": 1}}) == {"matcher": {"confidence": 1}}
