import json
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from patchlens.cli import app
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "python/patchlens/rules/data"
SCHEMA = ROOT / "schemas/rules-test-v1.schema.json"


def test_builtin_rule_and_case_definitions_follow_published_schemas() -> None:
    candidates = (
        ("rule-v0.schema.json", RULES.glob("*.yaml")),
        ("rule-case-v0.schema.json", (ROOT / "tests/rules").rglob("case.yaml")),
    )
    for schema_name, files in candidates:
        schema = json.loads(
            (ROOT / "schemas" / schema_name).read_text(encoding="utf-8")
        )
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for path in sorted(files):
            validator.validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def test_all_rule_cases_through_native_comparison() -> None:
    result = CliRunner().invoke(
        app, ["--lang", "en", "rules", "test", "--project-root", str(ROOT), "--json"]
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(payload)
    assert (payload["rules"], payload["passed"], payload["failed"]) == (13, 26, 0)
    assert len(payload["cases"]) == 26
    for rule in {item["rule_id"] for item in payload["cases"]}:
        cases = [item for item in payload["cases"] if item["rule_id"] == rule]
        assert {(item["expected"], item["actual"]) for item in cases} == {
            (False, False),
            (True, True),
        }


def test_rule_short_id_and_localized_result() -> None:
    result = CliRunner().invoke(
        app,
        ["--lang", "zh-CN", "rules", "test", "null-check", "--no-json"],
    )

    assert result.exit_code == 0, result.output
    assert "1 条规则，2 项通过，0 项失败" in result.stdout
    assert "generic.null-check" in result.stdout
    assert "generic.safer-api" not in result.stdout


def test_rule_typo_reports_source_line(tmp_path: Path) -> None:
    rule = tmp_path / "length.yaml"
    content = (RULES / "added-length-check.yaml").read_text(encoding="utf-8")
    content = content.replace("comparison: bounds", "comparisoon: bounds")
    rule.write_text(content, encoding="utf-8")
    line = next(
        index
        for index, text in enumerate(content.splitlines(), start=1)
        if "comparisoon" in text
    )

    result = CliRunner().invoke(app, ["rules", "test", "--rules-dir", str(tmp_path)])

    assert result.exit_code == 5, result.output
    assert f"{rule}:{line}:" in result.stderr
    assert "comparisoon" in result.stderr


def test_unexpected_rule_result_exits_with_validation_error(tmp_path: Path) -> None:
    rule = tmp_path / "expected-to-fail.yaml"
    content = (RULES / "added-length-check.yaml").read_text(encoding="utf-8")
    first, _, body = content.partition("when:\n")
    _, _, tests = body.partition("tests:\n")
    rule.write_text(
        first + "when:\n  feature_flag_added: true\n"
        "evidence: [feature_flag_added]\n"
        f"tests:\n{tests}",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        [
            "rules",
            "test",
            "--rules-dir",
            str(tmp_path),
            "--project-root",
            str(ROOT),
            "--json",
        ],
    )

    assert result.exit_code == 5, result.output
    payload = json.loads(result.stdout)
    assert (payload["passed"], payload["failed"]) == (1, 1)
    assert payload["cases"][0]["expected"] is True
    assert payload["cases"][0]["actual"] is False
