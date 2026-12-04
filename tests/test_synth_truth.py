import json
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SYNTH = ROOT / "testdata/synth"


def test_synthetic_truth_matches_schema_and_sources() -> None:
    schema = json.loads(
        (ROOT / "schemas/synth-truth-v1.schema.json").read_text(encoding="utf-8")
    )
    truth = json.loads((SYNTH / "truth.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(truth)

    cases = truth["cases"]
    assert Counter(case["kind"] for case in cases) == {"patch": 13, "noise": 6}
    assert sorted(case["id"] for case in cases) == sorted(
        source.stem for source in (SYNTH / "cases").glob("*.c")
    )
    for case in cases:
        assert set(case["fixed_functions"]) <= set(case["changed_functions"])
