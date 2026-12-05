import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.cli import app
from typer.testing import CliRunner

from testdata.synth.gallery import CASES, generate

ROOT = Path(__file__).resolve().parents[1]
SYNTH = ROOT / "testdata" / "synth"
GALLERY = json.loads((SYNTH / "gallery-cases.json").read_text(encoding="utf-8"))


def _validator(name: str) -> Draft202012Validator:
    schema = ROOT / "schemas" / f"{name}-v1.schema.json"
    return Draft202012Validator(json.loads(schema.read_text(encoding="utf-8")))


def test_gallery_manifest_covers_all_cases_in_both_languages() -> None:
    case_ids = [case["id"] for case in GALLERY]
    assert len(case_ids) == len(set(case_ids)) == 20
    assert set(case_ids) == CASES.keys()
    assert sum(case["expected"]["candidates"] == 0 for case in GALLERY) >= 2
    for case in GALLERY:
        assert set(case) == {"id", "title", "description", "expected"}
        assert re.fullmatch(r"[a-z]+(?:-[a-z]+)*", case["id"])
        for field in ("title", "description"):
            assert set(case[field]) == {"en", "zh-CN"}
            assert all(text.strip() for text in case[field].values())
            assert case[field]["en"] != case[field]["zh-CN"]
        assert all(
            type(value) is int and value >= 0 for value in case["expected"].values()
        )


@pytest.mark.parametrize("case", GALLERY, ids=[case["id"] for case in GALLERY])
def test_gallery_case_replays_through_diff_and_report(
    case: dict[str, Any], tmp_path: Path
) -> None:
    old, new = generate(case["id"], tmp_path)
    session = tmp_path / "comparison.pldb"
    report = tmp_path / "report.json"
    runner = CliRunner()
    result = runner.invoke(
        app, ["diff", str(old), str(new), "-o", str(session), "--json"]
    )
    assert result.exit_code == 0, result.output
    diff = json.loads(result.stdout)
    _validator("diff").validate(diff)
    result = runner.invoke(
        app, ["report", str(session), "-f", "json", "-o", str(report)]
    )
    assert result.exit_code == 0, result.output
    data = json.loads(report.read_text(encoding="utf-8"))
    _validator("triage").validate(data)
    assert {name: diff["summary"][name] for name in ("added", "removed")} == {
        name: data["summary"]["by_kind"][name] for name in ("added", "removed")
    }
    assert {
        "old_functions": diff["summary"]["old_functions"],
        "new_functions": diff["summary"]["new_functions"],
        "matched": data["summary"]["by_kind"]["matched"],
        "changed": data["summary"]["changed"],
        "added": data["summary"]["by_kind"]["added"],
        "removed": data["summary"]["by_kind"]["removed"],
        "candidates": len(data["candidates"]),
    } == case["expected"]
    assert all(candidate["rules"] == [] for candidate in data["candidates"])


def test_gallery_generator_cli_is_repeatable_and_preserves_existing_files(
    tmp_path: Path,
) -> None:
    command = [sys.executable, str(SYNTH / "gallery.py"), "branch-retarget", "--out"]
    first, second = tmp_path / "first", tmp_path / "second"
    for directory in (first, second):
        result = subprocess.run(
            [*command, str(directory)], capture_output=True, check=False
        )
        assert result.returncode == 0, result.stderr.decode()
    original = {path.name: path.read_bytes() for path in first.iterdir()}
    assert original.keys() == {"old.plx", "new.plx"}
    assert original == {path.name: path.read_bytes() for path in second.iterdir()}
    result = subprocess.run([*command, str(first)], capture_output=True, check=False)
    assert result.returncode == 2
    assert original == {path.name: path.read_bytes() for path in first.iterdir()}
