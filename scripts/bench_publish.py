"""Publish a nightly benchmark run to the static results site.

The site directory is a checkout of the ``bench-results`` branch. The script
adds the run's suite results under ``nightly/``, records it in
``history.json``, points ``latest.json`` and, when asked, ``baseline.json`` at
it, and rewrites ``index.html``. The same inputs always produce the same files.
"""

import argparse
import html
import json
import re
import shutil
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from patchlens.bench.gate import load_rows
from patchlens.bench.runner import BenchmarkSummary, summarize

HISTORY_SCHEMA = "patchlens.bench-history/v1"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_METRICS = (
    ("match_f1", "Match F1"),
    ("top_1", "Top-1"),
    ("top_5", "Top-5"),
    ("top_25", "Top-25"),
    ("mrr", "MRR"),
)


def _summary(summary: BenchmarkSummary) -> dict[str, Any]:
    return asdict(summary)


def _groups(results: Mapping[str, object]) -> list[dict[str, Any]]:
    rows = load_rows([results])
    grouped: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for (target, symbols, _), row in rows.items():
        grouped[target, symbols].append(row)
    return [
        {"target": target, "symbols": symbols, **_summary(summarize(group))}
        for (target, symbols), group in sorted(grouped.items())
    ]


def _load_history(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != HISTORY_SCHEMA:
        raise ValueError(f"{path} is not a {HISTORY_SCHEMA} document")
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise ValueError(f"{path} has no runs")
    return runs


def publish(
    results_path: Path,
    site: Path,
    *,
    commit: str,
    date: str,
    run_url: str | None = None,
    gate: Mapping[str, Any] | None = None,
    baseline: bool = False,
) -> dict[str, Any]:
    """Add one run to the site and return its history entry."""
    if not _COMMIT.fullmatch(commit):
        raise ValueError("The commit must be a full lowercase SHA-1")
    if not _DATE.fullmatch(date):
        raise ValueError("The date must be YYYY-MM-DD")
    if run_url is not None and not run_url.startswith("https://"):
        raise ValueError("The run URL must use https")
    results = json.loads(results_path.read_text(encoding="utf-8"))
    if not isinstance(results, dict):
        raise ValueError("The results must be a JSON object")
    rows = load_rows([results])
    if gate is not None and gate.get("schema") != "patchlens.bench-gate/v1":
        raise ValueError("The gate result must be a patchlens.bench-gate/v1 document")

    name = f"{date}-{commit[:12]}.json"
    nightly = site / "nightly"
    nightly.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(results_path, nightly / name)
    entry = {
        "date": date,
        "commit": commit,
        "run_url": run_url,
        "results": f"nightly/{name}",
        "summary": _summary(summarize(list(rows.values()))),
        "groups": _groups(results),
        "gate": None
        if gate is None
        else {
            "passed": bool(gate.get("passed")),
            "regressed": [
                metric["name"]
                for metric in gate.get("metrics", [])
                if isinstance(metric, Mapping) and metric.get("regressed")
            ],
            "changed_cases": len(gate.get("changed_cases", [])),
        },
        "baseline": baseline,
    }
    history_path = site / "history.json"
    runs = [
        run
        for run in _load_history(history_path)
        if (run.get("date"), run.get("commit")) != (date, commit)
    ]
    runs.append(entry)
    runs.sort(key=lambda run: (run["date"], run["commit"]), reverse=True)
    _write(history_path, {"schema": HISTORY_SCHEMA, "runs": runs})
    shutil.copyfile(results_path, site / "latest.json")
    if baseline:
        shutil.copyfile(results_path, site / "baseline.json")
    (site / "index.html").write_text(render_html(runs), encoding="utf-8", newline="\n")
    (site / ".nojekyll").write_text("", encoding="utf-8")
    return entry


def _write(path: Path, document: Mapping[str, Any]) -> None:
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _number(value: object) -> str:
    return "-" if not isinstance(value, int | float) else f"{value:.4f}"


def _gate_text(run: Mapping[str, Any]) -> str:
    gate = run.get("gate")
    if gate is None:
        return "Not compared / 未比较"
    if gate.get("passed"):
        return "Passed / 通过"
    regressed = ", ".join(html.escape(str(name)) for name in gate.get("regressed", []))
    return f"Regressed / 下降: {regressed}"


def _gate_class(run: Mapping[str, Any]) -> str:
    gate = run.get("gate")
    return "" if gate is None else "good" if gate.get("passed") else "bad"


def _metric_cells(summary: Mapping[str, Any]) -> str:
    return "".join(f"<td>{_number(summary.get(key))}</td>" for key, _ in _METRICS)


def render_html(runs: Sequence[Mapping[str, Any]]) -> str:
    """Render the results page, newest run first."""
    headers = "".join(f"<th>{label}</th>" for _, label in _METRICS)
    parts = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>PatchLens nightly benchmark</title>",
        "<style>",
        ":root{color-scheme:light dark;--fg:#1f2328;--bg:#fff;--muted:#59636e;"
        "--line:#d1d9e0;--bad:#cf222e;--good:#1a7f37}",
        "@media (prefers-color-scheme:dark){:root{--fg:#f0f6fc;--bg:#0d1117;"
        "--muted:#9198a1;--line:#3d444d;--bad:#f85149;--good:#3fb950}}",
        "body{margin:0 auto;max-width:72rem;padding:1.5rem 1rem;font:15px/1.5 "
        "system-ui,sans-serif;color:var(--fg);background:var(--bg)}",
        "p,small{color:var(--muted)}a{color:inherit}",
        ".scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;"
        "margin:.5rem 0 1.5rem}",
        "th,td{border-bottom:1px solid var(--line);padding:.35rem .6rem;"
        "text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}",
        "th:first-child,td:first-child,.text{text-align:left}",
        ".bad{color:var(--bad)}.good{color:var(--good)}",
        "</style>",
        "</head>",
        "<body>",
        "<h1>PatchLens nightly benchmark / 夜间基准</h1>",
        "<p>Every synthetic pair from <code>bench/suites/nightly.toml</code>, "
        "analyzed with a fresh cache. Match F1 is averaged across all cases and "
        "ranking metrics across patch cases. A run fails when a metric drops by "
        "more than 0.02 against the baseline run.<br>"
        "<code>bench/suites/nightly.toml</code> 中的全部合成样本，每次使用新的缓存分析。"
        "Match F1 对全部样本取均值，排名指标对补丁样本取均值。"
        "任一指标较基线运行下降超过 0.02 时运行失败。</p>",
    ]
    if not runs:
        parts.append("<p>No runs yet. / 暂无运行记录。</p>")
    else:
        latest = runs[0]
        commit = html.escape(str(latest["commit"]))
        status = _gate_text(latest)
        css = _gate_class(latest)
        parts += [
            f"<h2>Latest run / 最新运行: {html.escape(str(latest['date']))}</h2>",
            f'<p>Commit / 提交 <code>{commit[:12]}</code> · <span class="{css}">'
            f"{status}</span> · "
            f'<a href="{html.escape(str(latest["results"]))}">JSON</a>'
            + (
                f' · <a href="{html.escape(str(latest["run_url"]))}">Workflow run / 运行记录</a>'
                if latest.get("run_url")
                else ""
            )
            + "</p>",
            '<div class="scroll"><table>',
            f'<tr><th>Target / 目标</th><th class="text">Symbols / 符号</th><th>Cases / 样本</th>'
            f"{headers}<th>Seconds / 秒</th></tr>",
        ]
        for group in latest["groups"]:
            parts.append(
                f"<tr><td>{html.escape(str(group['target']))}</td>"
                f'<td class="text">{html.escape(str(group["symbols"]))}</td>'
                f"<td>{int(group['cases'])}</td>{_metric_cells(group)}"
                f"<td>{float(group['elapsed_seconds']):.1f}</td></tr>"
            )
        summary = latest["summary"]
        parts += [
            f"<tr><th>All / 全部</th><td></td><td>{int(summary['cases'])}</td>"
            f"{_metric_cells(summary)}<td>{float(summary['elapsed_seconds']):.1f}</td></tr>",
            "</table></div>",
            "<h2>History / 历史</h2>",
            '<div class="scroll"><table>',
            f'<tr><th>Date / 日期</th><th class="text">Commit / 提交</th><th>Cases / 样本</th>'
            f'{headers}<th class="text">Gate / 门禁</th></tr>',
        ]
        for run in runs:
            css = _gate_class(run)
            parts.append(
                f'<tr><td><a href="{html.escape(str(run["results"]))}">'
                f"{html.escape(str(run['date']))}</a></td>"
                f'<td class="text"><code>{html.escape(str(run["commit"]))[:12]}</code></td>'
                f"<td>{int(run['summary']['cases'])}</td>{_metric_cells(run['summary'])}"
                f'<td class="text {css}">{_gate_text(run)}'
                f"{' · baseline / 基线' if run.get('baseline') else ''}</td></tr>"
            )
        parts.append("</table></div>")
    parts += [
        '<p><small><a href="history.json">history.json</a> · '
        '<a href="latest.json">latest.json</a> · '
        '<a href="baseline.json">baseline.json</a></small></p>',
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", type=Path, help="Suite results from bench_suite.py")
    parser.add_argument(
        "--site", type=Path, required=True, help="Results site directory"
    )
    parser.add_argument("--commit", required=True, help="Benchmarked commit SHA")
    parser.add_argument("--date", required=True, help="Run date, YYYY-MM-DD (UTC)")
    parser.add_argument("--run-url", help="Workflow run URL")
    parser.add_argument("--gate", type=Path, help="bench gate --json output")
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="Make this run the baseline for the next gate",
    )
    args = parser.parse_args(argv)
    try:
        gate = (
            json.loads(args.gate.read_text(encoding="utf-8"))
            if args.gate is not None
            else None
        )
        if gate is not None and not isinstance(gate, dict):
            raise ValueError("The gate result must be a JSON object")
        entry = publish(
            args.results,
            args.site,
            commit=args.commit,
            date=args.date,
            run_url=args.run_url,
            gate=gate,
            baseline=args.baseline,
        )
    except (OSError, ValueError) as error:
        print(f"Cannot publish results / 无法发布结果: {error}", file=sys.stderr)
        return 2
    print(json.dumps(entry, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
