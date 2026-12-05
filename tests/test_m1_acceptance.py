import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.check_m1_acceptance import main

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_m1_acceptance.py"


def _cases() -> list[dict[str, object]]:
    return [
        {
            "case_id": f"invented-{index}",
            "match_f1": (0.8, 1.0)[index] if index < 2 else 0.9,
            "top_5": index < 6,
            "cold_seconds": 900 if index == 9 else 123.5,
        }
        for index in range(10)
    ]


def _record(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_cli_accepts_threshold_boundaries_without_changing_record(
    tmp_path: Path,
) -> None:
    metrics = _record(tmp_path / "metrics.json", {"cases": _cases()})
    before = metrics.read_bytes()
    completed = subprocess.run(
        [sys.executable, str(_SCRIPT), str(metrics)],
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stderr == ""
    assert "0.9 (>= 0.90) PASS / 达标" in completed.stdout
    assert "6/10 (>= 6) PASS / 达标" in completed.stdout
    assert "900s (<= 900s) PASS / 达标" in completed.stdout
    assert "Thresholds met / 达到数值门槛" in completed.stdout
    assert metrics.read_bytes() == before


@pytest.mark.parametrize(
    ("index", "field", "value", "metric"),
    [
        (0, "match_f1", 0.79999999, "Mean match F1"),
        (5, "top_5", False, "Top-5 hits"),
        (9, "cold_seconds", 900.0001, "Maximum cold comparison"),
    ],
)
def test_each_missed_threshold_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    index: int,
    field: str,
    value: object,
    metric: str,
) -> None:
    cases = _cases()
    cases[index][field] = value
    metrics = _record(tmp_path / "metrics.json", {"cases": cases})
    assert main([str(metrics)]) == 1
    output = capsys.readouterr()
    assert output.err == ""
    assert any(
        line.startswith(metric) and "FAIL / 未达标" in line
        for line in output.out.splitlines()
    )
    assert "Thresholds missed / 未达到数值门槛" in output.out


@pytest.mark.parametrize(
    ("field", "value", "diagnostic"),
    [
        ("case_id", " invented-1 ", "duplicate case_id"),
        ("case_id", " ", "case_id"),
        ("match_f1", True, "match_f1"),
        ("match_f1", 1.001, "match_f1"),
        ("match_f1", float("nan"), "match_f1"),
        ("top_5", 1, "top_5"),
        ("cold_seconds", float("inf"), "cold_seconds"),
        ("cold_seconds", -0.001, "cold_seconds"),
    ],
)
def test_invalid_case_is_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: object,
    diagnostic: str,
) -> None:
    cases = _cases()
    cases[0][field] = value
    metrics = _record(tmp_path / "metrics.json", {"cases": cases})
    assert main([str(metrics)]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert diagnostic in output.err


def test_missing_malformed_or_wrong_size_record_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    metrics = tmp_path / "metrics.json"
    assert main([str(metrics)]) == 2
    metrics.write_text("{", encoding="utf-8")
    assert main([str(metrics)]) == 2
    _record(metrics, {"cases": _cases()[:-1]})
    assert main([str(metrics)]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err.count("Invalid metrics / 指标无效") == 3
    assert "exactly 10 cases" in output.err
