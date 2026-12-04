import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.bench import _bindiff, _ghidriff, synth
from patchlens.bench.metrics import Match
from patchlens.cli import app
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
TRUTH = ROOT / "testdata/synth/truth.json"
TARGET = "elf-x86_64-gcc"
CASES = ("added-length-check", "function-layout")


@pytest.fixture
def manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    records = []
    for case in CASES:
        for side in ("old", "new"):
            for symbols in ("debug", "stripped"):
                path = tmp_path / case / TARGET / side / symbols / "sample.so"
                path.parent.mkdir(parents=True)
                payload = f"generated fixture {case} {side} {symbols}".encode()
                path.write_bytes(payload)
                records.append(
                    {
                        "path": path.relative_to(tmp_path).as_posix(),
                        "case_id": case,
                        "target": TARGET,
                        "side": side,
                        "symbols": symbols,
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"schema_version": 1, "artifacts": records}), "utf-8")
    monkeypatch.setattr(synth, "binary_code_layout_matches", lambda *_: True)

    def labels(binary: Path, target: str) -> dict[str, int]:
        assert target == TARGET
        assert binary.parent.name == "debug"
        base = 16 if binary.parent.parent.name == "old" else 116
        return {
            name: base + index
            for index, name in enumerate(sorted(synth.CORPUS_FUNCTIONS))
        }

    monkeypatch.setattr(synth, "read_label_rvas", labels)
    return path


def _args(manifest: Path, tool: str) -> list[str]:
    return [
        "bench",
        "run",
        str(manifest),
        "--tool",
        tool,
        "--truth",
        str(TRUTH),
        "--case",
        CASES[1],
        "--case",
        CASES[0],
    ]


@pytest.mark.parametrize("tool", ["ghidriff", "bindiff"])
def test_cli_reports_deterministic_metrics(
    manifest: Path, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    workspaces: list[Path] = []

    def run(old: Path, new: Path, workspace: Path, *, timeout_s: float) -> list[Match]:
        assert timeout_s == 300.0
        assert old.parent.parent.name == "old"
        assert new.parent.parent.name == "new"
        assert old.parent.name == new.parent.name == "stripped"
        assert workspace.is_dir() and not list(workspace.iterdir())
        workspaces.append(workspace)
        return [Match(16, 116, 0.8), Match(17, 117, 0.1), Match(1000, 2000, 0.0)]

    if tool == "ghidriff":
        monkeypatch.setattr(_ghidriff, "run_ghidriff", run)
    else:
        monkeypatch.setattr(_bindiff, "run_bindiff", run)
    runner = CliRunner()
    args = _args(manifest, tool)
    printed = runner.invoke(app, args)
    assert printed.exit_code == 0, printed.output
    assert printed.stdout.splitlines()[1].split("\t")[:4] == [
        tool,
        CASES[0],
        TARGET,
        "stripped",
    ]

    reports = []
    schema = json.loads((ROOT / "schemas/bench-v1.schema.json").read_text("utf-8"))
    for arguments in ([*args, "--json"], [*args, "--json"], ["--json", *args]):
        result = runner.invoke(app, arguments)
        assert result.exit_code == 0, result.output
        report = json.loads(result.stdout)
        Draft202012Validator(schema).validate(report)
        assert report["schema"] == "patchlens.bench/v1"
        assert report["patchlens_version"] == _core.version()
        assert report["summary"].pop("elapsed_seconds") >= 0
        for row in report["rows"]:
            assert row.pop("elapsed_seconds") >= 0
        reports.append(report)

    assert reports[0] == reports[1] == reports[2]
    assert [row["case_id"] for row in reports[0]["rows"]] == list(CASES)
    assert reports[0]["rows"][0]["metrics"] == {
        "match_f1": 0.16,
        "top_1": False,
        "top_5": True,
        "top_25": True,
        "mrr": 0.5,
    }
    assert reports[0]["rows"][1]["metrics"] == {
        "match_f1": 0.16,
        "top_1": None,
        "top_5": None,
        "top_25": None,
        "mrr": None,
    }
    assert reports[0]["summary"] == {
        "cases": 2,
        "patch_cases": 1,
        "match_f1": 0.16,
        "top_1": 0.0,
        "top_5": 1.0,
        "top_25": 1.0,
        "mrr": 0.5,
    }
    assert len(set(workspaces)) == 8
    assert all(not workspace.exists() for workspace in workspaces)


def test_cli_rejects_changed_artifact_before_running_tool(manifest: Path) -> None:
    path = manifest.parent / CASES[0] / TARGET / "new" / "stripped" / "sample.so"
    path.write_bytes(b"changed fixture")
    result = CliRunner().invoke(app, _args(manifest, "ghidriff"))
    assert result.exit_code == 2
    assert "SHA-256 checks" in result.stderr


def test_cli_rejects_inconsistent_debug_layout(
    manifest: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(synth, "binary_code_layout_matches", lambda *_: False)
    result = CliRunner().invoke(app, _args(manifest, "bindiff"))
    assert result.exit_code == 2
    assert "Code layout differs" in result.stderr


def test_table_uses_ascii_when_redirected_stream_cannot_encode_chinese() -> None:
    code = dedent("""
        from patchlens.bench.metrics import Metrics
        from patchlens.bench.runner import BaselineTool, BenchmarkResult, summarize
        from patchlens.cli.bench import _print_table

        metrics = Metrics(1.0, None, None, None, None)
        rows = [BenchmarkResult("function-layout", "elf-x86_64-gcc", "stripped", metrics, 0.123)]
        _print_table(BaselineTool.GHIDRIFF, rows, summarize(rows))
        """)
    result = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        check=True,
        capture_output=True,
        encoding="ascii",
    )
    assert result.stdout.startswith("Tool\tCase\tTarget\tSymbols\t")
    assert "ghidriff\tMean (1)\t-\t-\t1.0000\t-\t-\t-\t-\t0.123\n" in result.stdout
