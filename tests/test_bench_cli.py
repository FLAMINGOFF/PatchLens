import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from textwrap import dedent
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.bench import _bindiff, _ghidriff, synth
from patchlens.bench.metrics import Match, Metrics
from patchlens.bench.runner import BenchmarkResult
from patchlens.cli import app
from patchlens.config import Settings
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


def test_patchlens_run_and_compare(
    manifest: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bench_cli = import_module("patchlens.cli.bench")
    cache = manifest.parent / "analysis-cache"

    def patchlens(
        pairs: Sequence[synth.SyntheticPair],
        *,
        timeout_s: float,
        settings: Settings,
        features: list[dict[str, Any]] | None = None,
    ) -> list[BenchmarkResult]:
        assert timeout_s == 75
        assert settings.cache_dir == cache
        if features is not None:
            features.extend(
                {"case": pair.case_id, "label": bool(pair.fixed_new)} for pair in pairs
            )
        return [
            BenchmarkResult(
                pair.case_id,
                pair.target,
                pair.symbols,
                Metrics(1.0, True, True, True, 1.0)
                if pair.fixed_new
                else Metrics(1.0, None, None, None, None),
                0.625,
            )
            for pair in pairs
        ]

    def baseline(
        old: Path, new: Path, workspace: Path, *, timeout_s: float
    ) -> list[Match]:
        return [Match(16, 116, 0.10)]

    monkeypatch.setattr(bench_cli, "run_patchlens", patchlens)
    monkeypatch.setattr(_ghidriff, "run_ghidriff", baseline)
    monkeypatch.setattr(_bindiff, "run_bindiff", baseline)
    runner = CliRunner()
    paths = {}
    for tool in ("patchlens", "ghidriff", "bindiff"):
        result = runner.invoke(
            app,
            [
                "--cache-dir",
                str(cache),
                *_args(manifest, tool),
                "--timeout",
                "75",
                "--json",
            ],
        )
        assert result.exit_code == 0, (result.output, result.exception)
        path = manifest.parent / f"{tool}.json"
        path.write_text(result.stdout, encoding="utf-8")
        paths[tool] = str(path)

    schema = json.loads((ROOT / "schemas/bench-v1.schema.json").read_text("utf-8"))
    report = json.loads(Path(paths["patchlens"]).read_text("utf-8"))
    Draft202012Validator(schema).validate(report)
    assert report["tool"] == "patchlens"
    assert report["summary"]["top_1"] == 1.0

    compare = ["bench", "compare", *paths.values(), "-o"]
    output = manifest.parent / "comparison.md"
    result = runner.invoke(app, [*compare, str(output)])
    assert result.exit_code == 0, (result.output, result.exception)
    assert result.stdout.strip() == str(output)
    first = output.read_text(encoding="utf-8")
    assert "1.0000" in first
    assert all(case in first for case in CASES)

    result = runner.invoke(
        app,
        [
            "--json",
            "bench",
            "compare",
            *reversed(tuple(paths.values())),
            "-o",
            str(output),
        ],
    )
    assert result.exit_code == 0, (result.output, result.exception)
    comparison = json.loads(result.stdout)
    compare_schema = ROOT / "schemas/bench-compare-v1.schema.json"
    Draft202012Validator(json.loads(compare_schema.read_text("utf-8"))).validate(
        comparison
    )
    assert comparison["comparison"] == str(output)
    assert output.read_text(encoding="utf-8") == first

    before = Path(paths["patchlens"]).read_bytes()
    result = runner.invoke(app, [*compare, paths["patchlens"]])
    assert result.exit_code == 2
    assert "also names an input report" in result.stderr
    assert Path(paths["patchlens"]).read_bytes() == before

    alias = manifest.parent / "hard-linked.md"
    os.link(paths["patchlens"], alias)
    result = runner.invoke(app, [*compare, str(alias)])
    assert result.exit_code == 2
    assert "also names an input report" in result.stderr
    assert alias.read_bytes() == Path(paths["patchlens"]).read_bytes() == before

    features = manifest.parent / "features.jsonl"
    options = ["--timeout", "75", "--features", str(features)]
    result = runner.invoke(app, [*_args(manifest, "bindiff"), *options])
    assert result.exit_code == 1
    assert "Features come from PatchLens runs only" in result.stderr
    assert not features.exists()
    result = runner.invoke(
        app, ["--cache-dir", str(cache), *_args(manifest, "patchlens"), *options]
    )
    assert result.exit_code == 0, (result.output, result.exception)
    assert features.read_text(encoding="utf-8").splitlines() == [
        '{"case": "added-length-check", "label": true}',
        '{"case": "function-layout", "label": false}',
    ]


@pytest.mark.ghidra
def test_patchlens_bench_uses_real_diff_and_triage(tmp_path: Path) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    assert (corpus / "manifest.json").is_file(), "Build the inputs with `just synth`"
    runner = CliRunner()
    args = [
        "--cache-dir",
        str(tmp_path / "cache"),
        *_args(corpus / "manifest.json", "patchlens"),
        "--symbols",
        "debug",
        "--json",
    ]
    reports = []
    for _ in range(2):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, (result.output, result.exception)
        payload = json.loads(result.stdout)
        payload["summary"].pop("elapsed_seconds")
        for row in payload["rows"]:
            assert row.pop("elapsed_seconds") > 0
        reports.append(payload)

    assert reports[0] == reports[1]
    assert reports[0]["summary"]["match_f1"] == 1.0
    assert reports[0]["summary"]["patch_cases"] == 1
    assert reports[0]["rows"][0]["metrics"]["top_1"] is True
    assert reports[0]["rows"][1]["metrics"]["mrr"] is None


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
