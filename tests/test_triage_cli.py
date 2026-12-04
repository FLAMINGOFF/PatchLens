import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.cli import app
from patchlens.plx import create_plx
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata" / "fixtures" / "rules"
SCHEMA = ROOT / "schemas" / "triage-v1.schema.json"


def test_design_triage_example_uses_the_published_schema() -> None:
    design = (ROOT / "docs/design/patchlens-design.md").read_text(encoding="utf-8")
    _, marker, sample = design.partition("下面是 triage --json 的例子：\n")
    assert marker
    example, _ = json.JSONDecoder().raw_decode(sample.lstrip())
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(example)
    for candidate in example["candidates"]:
        assert candidate["score"] == pytest.approx(
            math.fsum(candidate["breakdown"].values())
        )
        assert candidate["breakdown"]["advisory"] == 0


@pytest.fixture
def sample_session(tmp_path: Path) -> Path:
    old = tmp_path / "old.plx"
    new = tmp_path / "new.plx"
    for filename, output in (
        ("feature-flag-old.sql", old),
        ("feature-flag-new.sql", new),
    ):
        with create_plx(output) as connection:
            connection.executescript(
                "BEGIN;\n" + (FIXTURES / filename).read_text(encoding="utf-8")
            )
    database = tmp_path / "comparison.pldb"
    _core.match_and_diff(str(old), str(new), str(database), "{}")
    return database


def test_triage_json_top_only_limits_stdout(sample_session: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "--json",
            "triage",
            str(sample_session),
            "--top",
            "1",
            "--advisory",
            "local-review",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert set(report) == {"schema", "patchlens_version", "session", "candidates"}
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(report)
    (top,) = report["candidates"]
    assert "blocks" not in top
    assert Path(report["session"]) == sample_session.resolve()
    assert top["rank"] == 1 and top["new"]["name"] == "patchlens_case"
    assert top["rules"][0]["rule_id"] == "generic.feature-flag"
    assert top["rules"][0]["evidence"]
    assert top["breakdown"]["advisory"] == 0
    assert top["score"] == pytest.approx(math.fsum(top["breakdown"].values()))
    with closing(sqlite3.connect(sample_session)) as connection:
        assert connection.execute("SELECT count(*) FROM finding").fetchone()[0] > 1
        assert connection.execute(
            "SELECT rule_id FROM rule_hit JOIN finding ON finding_id = finding.id WHERE rank = 1"
        ).fetchall() == [("generic.feature-flag",)]


def test_triage_chinese_and_quiet_options(sample_session: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "-q",
            "--lang",
            "zh-CN",
            "triage",
            str(sample_session),
            "--top",
            "1",
            "--no-json",
        ],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines()[0] == "名次\t分数\t函数\t规则"
    assert "\tpatchlens_case\tgeneric.feature-flag" in result.stdout


def test_triage_unavailable_llm_is_usage_error(sample_session: Path) -> None:
    result = CliRunner().invoke(app, ["triage", str(sample_session), "--llm"])

    assert result.exit_code == 1, result.output
    assert "LLM" in result.stderr
    with closing(sqlite3.connect(sample_session)) as connection:
        assert connection.execute("SELECT count(*) FROM finding").fetchone() == (0,)
