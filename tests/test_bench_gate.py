import json
import shlex
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from patchlens.bench.gate import gate, load_rows, render_markdown
from patchlens.bench.metrics import Metrics
from patchlens.bench.runner import BenchmarkResult, summarize
from patchlens.bench.synth import TARGETS
from patchlens.cli import app
from typer.testing import CliRunner

from scripts import bench_publish, bench_suite

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()

_HIT = Metrics(1.0, True, True, True, 1.0)
_NOISE = Metrics(1.0, None, None, None, None)


def _schema(name: str) -> Draft202012Validator:
    return Draft202012Validator(
        json.loads((ROOT / "schemas" / name).read_text(encoding="utf-8"))
    )


def _report(target: str, symbols: str, rows: dict[str, Metrics]) -> dict[str, Any]:
    results = [
        BenchmarkResult(case, target, symbols, metrics, 0.5)
        for case, metrics in rows.items()
    ]
    return {
        "schema": "patchlens.bench/v1",
        "patchlens_version": "0.1.0",
        "tool": "patchlens",
        "rows": [asdict(row) for row in results],
        "summary": asdict(summarize(results)),
    }


def _suite(**changes: Metrics) -> dict[str, Any]:
    gcc = {
        "added-length-check": _HIT,
        "null-check": _HIT,
        "path-validation": _HIT,
        "function-layout": _NOISE,
    }
    pe = {"integer-overflow-check": _HIT, "stack-cookie": _NOISE}
    for case, metrics in changes.items():
        (gcc if case.replace("_", "-") in gcc else pe)[case.replace("_", "-")] = metrics
    return {
        "schema": "patchlens.bench-suite/v1",
        "suite": "pr",
        "reports": [
            _report("elf-x86_64-gcc", "stripped", gcc),
            _report("pe-x64", "stripped", pe),
        ],
    }


def _write(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_identical_results_pass_without_changed_cases() -> None:
    result = gate(load_rows([_suite()]), load_rows([_suite()]))

    assert result.passed
    assert result.cases == ()
    assert [metric.delta for metric in result.metrics] == [0.0] * 5
    assert result.current.cases == 6
    assert result.current.patch_cases == 4
    markdown = render_markdown(result)
    assert markdown.startswith("# Benchmark gate / 基准门禁\n\nPassed / 通过.")
    assert "No case changed. / 没有样本发生变化。" in markdown


def test_a_missed_fix_fails_the_ranking_metrics() -> None:
    missed = Metrics(0.9, False, False, True, 1 / 6)
    result = gate(load_rows([_suite()]), load_rows([_suite(null_check=missed)]))

    assert not result.passed
    regressed = {metric.name for metric in result.metrics if metric.regressed}
    assert regressed == {"top_1", "top_5", "mrr"}
    changes = {metric.name: metric.delta for metric in result.metrics}
    assert changes["match_f1"] == pytest.approx(-0.1 / 6)
    assert changes["top_25"] == 0
    assert [(case.target, case.case_id) for case in result.cases] == [
        ("elf-x86_64-gcc", "null-check")
    ]
    markdown = render_markdown(result)
    assert "| Top-5 | 1.0000 | 0.7500 | -0.2500 | regressed / 下降 |" in markdown
    assert "| elf-x86_64-gcc | stripped | null-check | 1.0000 → 0.9000 |" in markdown


def test_a_drop_of_exactly_the_threshold_passes() -> None:
    lower = Metrics(0.88, None, None, None, None)
    result = gate(load_rows([_suite()]), load_rows([_suite(stack_cookie=lower)]))

    f1 = result.metrics[0]
    assert f1.delta == pytest.approx(-0.02)
    assert not f1.regressed
    assert result.passed
    stricter = gate(
        load_rows([_suite()]),
        load_rows([_suite(stack_cookie=lower)]),
        threshold=0.019,
    )
    assert not stricter.passed


def test_improvements_pass() -> None:
    worse = Metrics(0.5, False, False, False, 0.0)
    result = gate(load_rows([_suite(null_check=worse)]), load_rows([_suite()]))

    assert result.passed
    assert all(
        metric.delta is not None and metric.delta >= 0 for metric in result.metrics
    )


def test_reports_and_suites_combine_by_target_symbols_and_case() -> None:
    suite = _suite()
    separate = load_rows(suite["reports"])

    assert separate == load_rows([suite])
    assert list(separate)[0] == ("elf-x86_64-gcc", "stripped", "added-length-check")
    with pytest.raises(ValueError, match="Duplicate benchmark case"):
        load_rows([suite, suite["reports"][0]])


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"schema": "patchlens.bench-suite/v1", "suite": "pr"}, "suite fields"),
        (
            {"schema": "patchlens.bench-suite/v1", "suite": "pr", "reports": []},
            "at least one report",
        ),
        (
            {"schema": "patchlens.bench-suite/v1", "suite": " ", "reports": [{}]},
            "needs a name",
        ),
        (
            {"schema": "patchlens.bench-suite/v1", "suite": "pr", "reports": [1]},
            "JSON objects",
        ),
        ({"schema": "patchlens.bench/v1"}, "Invalid report fields"),
    ],
)
def test_invalid_documents_are_rejected(document: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_rows([document])


def test_baseline_tools_and_other_schemas_are_rejected() -> None:
    report = _suite()["reports"][0]
    with pytest.raises(ValueError, match="not ghidriff"):
        load_rows([report | {"tool": "ghidriff"}])
    with pytest.raises(ValueError, match="patchlens.bench/v1"):
        load_rows([report | {"schema": "patchlens.bench/v2"}])


def test_results_must_cover_the_same_cases_and_truth() -> None:
    suite = _suite()
    fewer = load_rows(suite["reports"][:1])
    with pytest.raises(ValueError, match="missing pe-x64/stripped/integer-overflow"):
        gate(load_rows([suite]), fewer)
    noise = load_rows([_suite(null_check=_NOISE)])
    with pytest.raises(ValueError, match="Patch truth differs .*null-check"):
        gate(load_rows([suite]), noise)
    with pytest.raises(ValueError, match="threshold"):
        gate(fewer, fewer, threshold=1.0)


def test_cli_passes_and_writes_json_and_markdown(tmp_path: Path) -> None:
    baseline = _write(tmp_path / "base.json", _suite())
    current = _write(tmp_path / "head.json", _suite())
    markdown = tmp_path / "out" / "gate.md"

    result = runner.invoke(
        app,
        [
            "--json",
            "bench",
            "gate",
            str(current),
            "--baseline",
            str(baseline),
            "--markdown",
            str(markdown),
        ],
    )

    assert result.exit_code == 0, result.output
    document = json.loads(result.stdout)
    _schema("bench-gate-v1.schema.json").validate(document)
    assert document["passed"] is True
    assert document["changed_cases"] == []
    assert document["markdown"] == str(markdown.resolve())
    assert markdown.read_text(encoding="utf-8").startswith("# Benchmark gate")


def test_cli_exits_5_on_a_regression(tmp_path: Path) -> None:
    missed = Metrics(1.0, False, False, False, 0.0)
    baseline = _write(tmp_path / "base.json", _suite())
    current = _write(tmp_path / "head.json", _suite(null_check=missed))

    table = runner.invoke(
        app, ["bench", "gate", str(current), "--baseline", str(baseline)]
    )
    assert table.exit_code == 5
    assert "top_5\t1.0000\t0.7500\t-0.2500\tregressed/下降" in table.stdout
    assert "Benchmark gate failed / 基准门禁未通过: top_1, top_5, top_25, mrr" in (
        table.stderr
    )

    output = runner.invoke(
        app, ["bench", "gate", str(current), "--baseline", str(baseline), "--json"]
    )
    assert output.exit_code == 5
    document = json.loads(output.stdout)
    _schema("bench-gate-v1.schema.json").validate(document)
    assert document["passed"] is False
    assert document["markdown"] is None
    assert [case["case_id"] for case in document["changed_cases"]] == ["null-check"]


def test_cli_rejects_invalid_inputs(tmp_path: Path) -> None:
    suite = _suite()
    baseline = _write(tmp_path / "base.json", suite)
    fewer = _write(tmp_path / "fewer.json", suite["reports"][0])
    broken = tmp_path / "broken.json"
    broken.write_text("[", encoding="utf-8")
    listed = _write(tmp_path / "list.json", [])

    for current in (fewer, broken, listed, tmp_path / "missing.json"):
        result = runner.invoke(
            app, ["bench", "gate", str(current), "--baseline", str(baseline)]
        )
        assert result.exit_code == 2, result.output
        assert "Invalid benchmark results / 基准结果无效" in result.stderr

    same = runner.invoke(
        app,
        [
            "bench",
            "gate",
            str(baseline),
            "--baseline",
            str(baseline),
            "--markdown",
            str(baseline),
        ],
    )
    assert same.exit_code == 2
    assert json.loads(baseline.read_text(encoding="utf-8")) == suite

    threshold = runner.invoke(
        app,
        ["bench", "gate", str(baseline), "--baseline", str(baseline)]
        + ["--threshold", "1"],
    )
    assert threshold.exit_code == 1
    missing = runner.invoke(app, ["bench", "gate", str(baseline)])
    assert missing.exit_code == 1


def test_suite_files_select_existing_synthetic_pairs() -> None:
    truth = json.loads((ROOT / "testdata/synth/truth.json").read_text("utf-8"))
    kinds = {case["id"]: case["kind"] for case in truth["cases"]}
    assert set(bench_suite.TARGETS) == TARGETS

    pr = bench_suite.load_suite(ROOT / "bench/suites/pr.toml")
    pairs = [
        (group.target, group.symbols, case)
        for group in pr.groups
        for case in group.cases or ()
    ]
    assert pr.name == "pr"
    assert len(pairs) == len(set(pairs)) == 10
    assert all(group.cases for group in pr.groups)
    assert sorted(kinds[case] for *_, case in pairs) == ["noise"] * 3 + ["patch"] * 7
    assert len({target for target, *_ in pairs}) == 3

    nightly = bench_suite.load_suite(ROOT / "bench/suites/nightly.toml")
    assert nightly.name == "nightly"
    assert {(group.target, group.symbols) for group in nightly.groups} == {
        (target, symbols) for target in TARGETS for symbols in bench_suite.SYMBOLS
    }
    assert all(group.cases is None for group in nightly.groups)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('name = "pr"\n', "expected the keys"),
        ('name = "PR"\ngroups = []\n', "suite name"),
        ('name = "pr"\ngroups = []\n', "at least one group"),
        ('name = "pr"\n[[groups]]\ntarget = "pe-x64"\n', "needs a target and symbols"),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x86"\nsymbols = "debug"\n',
            "unknown target",
        ),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x64"\nsymbols = "full"\n',
            "unknown symbol profile",
        ),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n'
            'cases = ["a", "a"]\n',
            "lists a case twice",
        ),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n'
            "cases = []\n",
            "non-empty list",
        ),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n'
            '[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n',
            "repeats pe-x64 debug",
        ),
        (
            'name = "pr"\n[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n'
            "timeout = 1\n",
            "unknown keys",
        ),
    ],
)
def test_suite_files_are_checked(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "suite.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        bench_suite.load_suite(path)


_FAKE_PATCHLENS = """
import json, sys
from pathlib import Path
arguments = sys.argv[1:]
Path(sys.argv[0]).with_suffix(".log").open("a").write(json.dumps(arguments) + "\\n")
value = lambda name: arguments[arguments.index(name) + 1]
cases = [arguments[i + 1] for i, item in enumerate(arguments) if item == "--case"]
if value("--target") == "pe-x64" and "FAIL" in Path(value("--truth")).name:
    sys.exit(3)
rows = [
    {"case_id": case, "target": value("--target"), "symbols": value("--symbols"),
     "metrics": {"match_f1": 1.0, "top_1": True, "top_5": True, "top_25": True,
                 "mrr": 1.0}, "elapsed_seconds": 0.25}
    for case in cases or ["added-length-check"]
]
print(json.dumps({"schema": "patchlens.bench/v1", "patchlens_version": "0.1.0",
                  "tool": "patchlens", "rows": rows,
                  "summary": {"cases": len(rows), "patch_cases": len(rows),
                              "match_f1": 1.0, "top_1": 1.0, "top_5": 1.0,
                              "top_25": 1.0, "mrr": 1.0,
                              "elapsed_seconds": 0.25 * len(rows)}}))
"""


def test_suite_script_runs_each_group_and_writes_a_suite(tmp_path: Path) -> None:
    fake = tmp_path / "fake_patchlens.py"
    fake.write_text(_FAKE_PATCHLENS, encoding="utf-8")
    suite = tmp_path / "suite.toml"
    suite.write_text(
        'name = "pr"\n'
        '[[groups]]\ntarget = "elf-x86_64-gcc"\nsymbols = "stripped"\n'
        'cases = ["null-check", "function-layout"]\n'
        '[[groups]]\ntarget = "pe-x64"\nsymbols = "debug"\n',
        encoding="utf-8",
    )
    out = tmp_path / "results" / "pr.json"
    # POSIX quoting keeps Windows backslashes inside single quotes.
    patchlens = shlex.join([sys.executable, str(fake)])

    status = bench_suite.main(
        [
            str(suite),
            "manifest.json",
            "--truth",
            "truth.json",
            "--patchlens",
            patchlens,
            "--cache-dir",
            "cache",
            "--timeout",
            "60",
            "-o",
            str(out),
        ]
    )

    assert status == 0
    document = json.loads(out.read_text(encoding="utf-8"))
    _schema("bench-suite-v1.schema.json").validate(document)
    for report in document["reports"]:
        _schema("bench-v1.schema.json").validate(report)
    assert set(load_rows([document])) == {
        ("elf-x86_64-gcc", "stripped", "function-layout"),
        ("elf-x86_64-gcc", "stripped", "null-check"),
        ("pe-x64", "debug", "added-length-check"),
    }
    calls = [
        json.loads(line)
        for line in fake.with_suffix(".log").read_text("utf-8").splitlines()
    ]
    assert calls[0] == [
        "--cache-dir",
        "cache",
        "bench",
        "run",
        "manifest.json",
        "--tool",
        "patchlens",
        "--truth",
        "truth.json",
        "--target",
        "elf-x86_64-gcc",
        "--symbols",
        "stripped",
        "--timeout",
        "60.0",
        "--json",
        "--case",
        "null-check",
        "--case",
        "function-layout",
    ]
    assert "--case" not in calls[1]

    failed = bench_suite.main(
        [str(suite), "manifest.json", "--truth", "FAIL.json"]
        + ["--patchlens", patchlens, "-o", str(tmp_path / "failed.json")]
    )
    assert failed == 3
    assert not (tmp_path / "failed.json").exists()


def test_publish_records_runs_and_moves_the_baseline_on_request(
    tmp_path: Path,
) -> None:
    site = tmp_path / "site"
    site.mkdir()
    first = _write(tmp_path / "first.json", _suite())
    missed = Metrics(0.9, False, False, True, 1 / 6)
    second = _write(tmp_path / "second.json", _suite(null_check=missed))
    commit_a, commit_b = "a" * 40, "b" * 40

    bench_publish.publish(
        first, site, commit=commit_a, date="2026-12-04", baseline=True
    )
    result = runner.invoke(
        app,
        [
            "--json",
            "bench",
            "gate",
            str(second),
            "--baseline",
            str(site / "baseline.json"),
        ],
    )
    assert result.exit_code == 5
    gate_document = json.loads(result.stdout)
    entry = bench_publish.publish(
        second,
        site,
        commit=commit_b,
        date="2026-12-05",
        run_url="https://github.com/FLAMINGOFF/PatchLens/actions/runs/1",
        gate=gate_document,
    )

    assert entry["gate"] == {
        "passed": False,
        "regressed": ["top_1", "top_5", "mrr"],
        "changed_cases": 1,
    }
    assert entry["baseline"] is False
    assert json.loads((site / "baseline.json").read_text("utf-8")) == _suite()
    assert (site / "latest.json").read_bytes() == second.read_bytes()
    assert (site / "nightly/2026-12-05-bbbbbbbbbbbb.json").read_bytes() == (
        second.read_bytes()
    )
    assert (site / ".nojekyll").read_text() == ""
    history = json.loads((site / "history.json").read_text("utf-8"))
    assert history["schema"] == "patchlens.bench-history/v1"
    assert [run["commit"] for run in history["runs"]] == [commit_b, commit_a]
    assert [group["target"] for group in entry["groups"]] == [
        "elf-x86_64-gcc",
        "pe-x64",
    ]
    page = (site / "index.html").read_text("utf-8")
    assert "Regressed / 下降: top_1, top_5, mrr" in page
    assert "Not compared / 未比较 · baseline / 基线" in page
    assert page.index("2026-12-05</a>") < page.index("2026-12-04</a>")

    # Publishing the same run again replaces its entry and gives the same files.
    before = {
        path.name: path.read_bytes() for path in site.rglob("*") if path.is_file()
    }
    bench_publish.publish(
        second,
        site,
        commit=commit_b,
        date="2026-12-05",
        run_url="https://github.com/FLAMINGOFF/PatchLens/actions/runs/1",
        gate=gate_document,
    )
    after = {path.name: path.read_bytes() for path in site.rglob("*") if path.is_file()}
    assert before == after


def test_publish_escapes_page_text_and_checks_arguments(tmp_path: Path) -> None:
    page = bench_publish.render_html(
        [
            {
                "date": "2026-12-04",
                "commit": "c" * 40,
                "run_url": None,
                "results": "nightly/<x>.json",
                "summary": asdict(summarize(list(load_rows([_suite()]).values()))),
                "groups": [],
                "gate": {"passed": False, "regressed": ["<b>"], "changed_cases": 0},
                "baseline": False,
            }
        ]
    )
    assert "<b>" not in page
    assert "&lt;b&gt;" in page and "nightly/&lt;x&gt;.json" in page
    assert "No runs yet" in bench_publish.render_html([])

    results = _write(tmp_path / "results.json", _suite())
    for options, message in (
        ({"commit": "abc", "date": "2026-12-04"}, "SHA-1"),
        ({"commit": "a" * 40, "date": "04/12/2026"}, "YYYY-MM-DD"),
        (
            {"commit": "a" * 40, "date": "2026-12-04", "run_url": "http://x"},
            "https",
        ),
        (
            {"commit": "a" * 40, "date": "2026-12-04", "gate": {"schema": "x"}},
            "bench-gate/v1",
        ),
    ):
        with pytest.raises(ValueError, match=message):
            bench_publish.publish(results, tmp_path, **options)
    assert (
        bench_publish.main(
            [str(results), "--site", str(tmp_path)]
            + [
                "--commit",
                "abc",
                "--date",
                "2026-12-04",
            ]
        )
        == 2
    )


def test_workflows_gate_pull_requests_and_publish_nightly() -> None:
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
    job = ci["jobs"]["benchmark-gate"]
    assert job["name"] == "Benchmark gate"
    steps = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert steps.count("head/bench/suites/pr.toml") == 2
    assert '--cache-dir "$GATE_DIR/cache-base"' in steps
    assert '--cache-dir "$GATE_DIR/cache-head"' in steps
    assert "bench gate" in steps

    nightly = yaml.safe_load(
        (ROOT / ".github/workflows/nightly.yml").read_text("utf-8")
    )
    triggers = nightly[True]
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    job = nightly["jobs"]["nightly"]
    assert job["runs-on"] == ["self-hosted", "linux", "x64", "patchlens-bench"]
    assert job["if"] == "vars.PATCHLENS_NIGHTLY_BENCH == 'true'"
    assert nightly["permissions"] == {"contents": "read"}
    assert job["permissions"] == {"contents": "write"}
    steps = "\n".join(str(step.get("run", "")) for step in job["steps"])
    assert "bench/suites/nightly.toml" in steps
    assert "scripts/bench_publish.py" in steps
    assert "HEAD:bench-results" in steps
    assert "GIT_COMMITTER_EMAIL=117170753+FLAMINGOFF@users.noreply.github.com" in steps
