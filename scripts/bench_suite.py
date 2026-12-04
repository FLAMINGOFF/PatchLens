"""Run a benchmark suite with one PatchLens build and write its results.

A suite file lists groups of synthetic pairs by build target and symbol profile.
The script runs ``patchlens bench run --tool patchlens --json`` once per group
and writes a ``patchlens.bench-suite/v1`` document that ``patchlens bench gate``
reads. It uses only the standard library, so the pull request's copy can drive
the base commit's ``patchlens`` command.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "patchlens.bench-suite/v1"
TARGETS = ("elf-x86_64-gcc", "elf-x86_64-clang", "elf-aarch64", "pe-x64")
SYMBOLS = ("stripped", "debug")
_NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


@dataclass(frozen=True)
class Group:
    target: str
    symbols: str
    cases: tuple[str, ...] | None


@dataclass(frozen=True)
class Suite:
    name: str
    groups: tuple[Group, ...]


def load_suite(path: Path) -> Suite:
    """Read and check a suite file."""
    with path.open("rb") as source:
        data = tomllib.load(source)
    if set(data) != {"name", "groups"}:
        raise ValueError(f"{path}: expected the keys name and groups")
    name, raw_groups = data["name"], data["groups"]
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError(f"{path}: the suite name must be lowercase words and dashes")
    if not isinstance(raw_groups, list) or not raw_groups:
        raise ValueError(f"{path}: a suite needs at least one group")
    groups: list[Group] = []
    for index, raw in enumerate(raw_groups, 1):
        where = f"{path}: group {index}"
        if not isinstance(raw, Mapping) or not {"target", "symbols"} <= set(raw):
            raise ValueError(f"{where} needs a target and symbols")
        if not set(raw) <= {"target", "symbols", "cases"}:
            raise ValueError(f"{where} has unknown keys")
        target, symbols = raw["target"], raw["symbols"]
        if target not in TARGETS:
            raise ValueError(f"{where}: unknown target {target!r}")
        if symbols not in SYMBOLS:
            raise ValueError(f"{where}: unknown symbol profile {symbols!r}")
        cases = raw.get("cases")
        if cases is not None:
            if (
                not isinstance(cases, list)
                or not cases
                or not all(
                    isinstance(case, str) and _NAME.fullmatch(case) for case in cases
                )
            ):
                raise ValueError(f"{where}: cases must be a non-empty list of case IDs")
            if len(set(cases)) != len(cases):
                raise ValueError(f"{where} lists a case twice")
        if any((group.target, group.symbols) == (target, symbols) for group in groups):
            raise ValueError(f"{where} repeats {target} {symbols}")
        groups.append(Group(target, symbols, tuple(cases) if cases else None))
    return Suite(name, tuple(groups))


def command(
    patchlens: Sequence[str],
    group: Group,
    manifest: Path,
    truth: Path,
    *,
    cache_dir: Path | None,
    timeout: float,
) -> list[str]:
    """Build the bench run command for one group."""
    arguments = [*patchlens]
    if cache_dir is not None:
        arguments += ["--cache-dir", str(cache_dir)]
    arguments += [
        "bench",
        "run",
        str(manifest),
        "--tool",
        "patchlens",
        "--truth",
        str(truth),
        "--target",
        group.target,
        "--symbols",
        group.symbols,
        "--timeout",
        repr(timeout),
        "--json",
    ]
    for case in group.cases or ():
        arguments += ["--case", case]
    return arguments


def run_suite(
    suite: Suite,
    patchlens: Sequence[str],
    manifest: Path,
    truth: Path,
    *,
    cache_dir: Path | None = None,
    timeout: float = 300.0,
) -> dict[str, object]:
    """Run every group and return the suite document."""
    reports = []
    for group in suite.groups:
        arguments = command(
            patchlens, group, manifest, truth, cache_dir=cache_dir, timeout=timeout
        )
        print(
            f"Running {group.target} {group.symbols} / 运行 {group.target} {group.symbols}",
            file=sys.stderr,
            flush=True,
        )
        result = subprocess.run(
            arguments, stdout=subprocess.PIPE, encoding="utf-8", check=False
        )
        if result.returncode != 0:
            raise SuiteError(
                f"{shlex.join(arguments)} exited with code {result.returncode}",
                result.returncode,
            )
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise SuiteError(
                f"{shlex.join(arguments)} wrote invalid JSON", 5
            ) from error
        if (
            not isinstance(report, dict)
            or report.get("schema") != "patchlens.bench/v1"
            or report.get("tool") != "patchlens"
        ):
            raise SuiteError(f"{shlex.join(arguments)} wrote an unexpected report", 5)
        rows = report.get("rows")
        selected = (
            {row.get("case_id") for row in rows} if isinstance(rows, list) else set()
        )
        if group.cases is not None and selected != set(group.cases):
            raise SuiteError(
                f"{group.target} {group.symbols} returned other cases than the suite lists",
                5,
            )
        reports.append(report)
    return {"schema": SCHEMA, "suite": suite.name, "reports": reports}


class SuiteError(RuntimeError):
    def __init__(self, message: str, exit_code: int) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "suite", type=Path, help="Suite file, such as bench/suites/pr.toml"
    )
    parser.add_argument("manifest", type=Path, help="Synthetic build manifest.json")
    parser.add_argument(
        "--truth",
        type=Path,
        default=Path("testdata/synth/truth.json"),
        help="Synthetic truth labels",
    )
    parser.add_argument(
        "--patchlens",
        default="patchlens",
        help="Command that runs PatchLens, split like a shell would",
    )
    parser.add_argument("--cache-dir", type=Path, help="PatchLens cache directory")
    parser.add_argument("--timeout", type=float, default=300.0, help="Seconds per pair")
    parser.add_argument("-o", "--out", type=Path, required=True, help="Results file")
    args = parser.parse_args(argv)

    try:
        suite = load_suite(args.suite)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"Invalid suite / 基准组无效: {error}", file=sys.stderr)
        return 2
    try:
        document = run_suite(
            suite,
            shlex.split(args.patchlens),
            args.manifest,
            args.truth,
            cache_dir=args.cache_dir,
            timeout=args.timeout,
        )
    except OSError as error:
        print(f"Cannot run PatchLens / 无法运行 PatchLens: {error}", file=sys.stderr)
        return 3
    except SuiteError as error:
        print(f"Suite run failed / 基准组运行失败: {error}", file=sys.stderr)
        return error.exit_code
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
