import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import check_patchbench

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata" / "fixtures" / "patchbench" / "synthetic.yaml"
TEMPLATE = ROOT / "bench" / "manifests" / "patchbench-v0.template.yaml"


def test_module_cli_counts_samples_without_inherited_pythonpath() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "scripts.check_patchbench", str(FIXTURE)],
        cwd=ROOT,
        env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
        check=True,
        capture_output=True,
        text=True,
    )

    assert "samples=2, CVEs=1, Windows CVEs=1, negative controls=1" in result.stdout
    assert result.stderr == ""


def test_empty_manifest_template_can_start_a_draft(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert check_patchbench.main([str(TEMPLATE)]) == 0
    assert (
        "samples=0, CVEs=0, Windows CVEs=0, negative controls=0"
        in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    ("case_document", "error_fragment"),
    [
        ("samples: [", "expected"),
        ("schema_version: 0\nsamples: []\nsamples: []\n", "duplicate key 'samples'"),
        ("!!python/object/apply:builtins.str []", "could not determine a constructor"),
    ],
)
def test_reports_yaml_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_document: str,
    error_fragment: str,
) -> None:
    path = tmp_path / "invalid.yaml"
    path.write_text(case_document, encoding="utf-8")

    assert check_patchbench.main([str(path)]) == 2
    captured = capsys.readouterr()
    assert str(path) in captured.err
    assert error_fragment in captured.err
    assert captured.out == ""


def test_reports_schema_errors_with_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    document = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    document["samples"][0]["old"]["sha256"] = "invalid digest"
    document["samples"][0]["truth"]["labeled_by"] = ["Same reviewer", "Same reviewer"]
    document["samples"][1]["truth"] = {"fixed_functions": ["unexpected"]}
    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")

    assert check_patchbench.main([str(path)]) == 5
    captured = capsys.readouterr()
    assert "$.samples[0].old.sha256" in captured.err
    assert "$.samples[0].truth.labeled_by" in captured.err
    assert "$.samples[1].truth.fixed_functions" in captured.err
    assert captured.out == ""


def test_rejects_duplicate_ids_before_checking_cache(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    document = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    document["samples"].append(document["samples"][0])
    path = tmp_path / "duplicate.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")

    def unexpected_cache_call(*args: object) -> list[str]:
        pytest.fail("duplicate IDs must be rejected before cache verification")

    monkeypatch.setattr(check_patchbench, "verify_cache", unexpected_cache_call)
    assert check_patchbench.main([str(path), "--cache-dir", str(tmp_path)]) == 5
    error = capsys.readouterr().err
    assert "$.samples[2].id: duplicate ID 'CVE-2099-0001'" in error
    assert "first used at $.samples[0].id" in error


def test_reports_missing_cached_sample(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert check_patchbench.main([str(FIXTURE), "--cache-dir", str(tmp_path)]) == 5
    captured = capsys.readouterr()
    assert "CVE-2099-0001" in captured.err
    assert "old" in captured.err
    assert "missing" in captured.err.lower()
    assert captured.out == ""
