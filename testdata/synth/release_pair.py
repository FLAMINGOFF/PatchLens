"""Create and compare a tiny synthetic release fixture. 生成并比较合成发布夹具。"""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from io import TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]


def generate(out: Path) -> tuple[Path, Path]:
    """Create two PLX archives that differ by one return literal."""
    schema = (ROOT / "schemas/plx-v1.sql").read_text(encoding="utf-8")
    fixture = (ROOT / "testdata/fixtures/plx/minimal.sql").read_text(encoding="utf-8")
    out.mkdir(parents=True, exist_ok=True)
    old, new = out / "old.plx", out / "new.plx"
    with TemporaryDirectory(dir=out) as directory:
        staging = Path(directory)
        staged_old, staged_new = staging / old.name, staging / new.name
        with closing(sqlite3.connect(staged_old)) as source:
            source.executescript(f"PRAGMA foreign_keys = ON;\n{schema}\n{fixture}")
            with closing(sqlite3.connect(staged_new)) as target, target:
                source.backup(target)
                changed = target.execute(
                    "UPDATE insn SET bytes = X'b802000000', operands = 'eax, 2', norm = 'mov eax 2' "
                    "WHERE block_id = 2 AND idx = 0 AND rva = 4 AND mnemonic = 'mov' "
                    "AND bytes = X'b801000000' AND operands = 'eax, 1' AND norm = 'mov eax 1'"
                )
                if changed.rowcount != 1:
                    raise ValueError(
                        "Expected one instruction returning the original literal"
                    )
                # SHA-256 of the 22 virtual bytes with the literal at offset 5 set to 2.
                target.execute(
                    "UPDATE program SET sha256 = ?",
                    (
                        "5624db8401d2194ccff2f8752f671b100f934f71edc699c0b771942d78de3465",
                    ),
                )
        published: list[Path] = []
        try:
            for path in (old, new):
                with path.open("xb") as stream:
                    published.append(path)
                    stream.write((staging / path.name).read_bytes())
        except BaseException:
            for path in published:
                path.unlink()
            raise
    return old, new


def smoke() -> None:
    """Exercise the installed console entry point from an isolated directory."""
    with TemporaryDirectory(prefix="patchlens-release-") as directory:
        work = Path(directory).resolve()
        old, new = generate(work)
        session, report = work / "comparison.pldb", work / "report.json"
        config = work / "patchlens.toml"
        config.touch()
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("PATCHLENS_")
        }
        command = [
            sys.executable,
            "-I",
            "-c",
            "from patchlens.cli import app; app()",
            "--quiet",
            "--config",
            str(config),
            "--cache-dir",
            str(work / "cache"),
        ]
        for args in (
            ["diff", str(old), str(new), "-o", str(session)],
            ["report", str(session), "-f", "json", "-o", str(report)],
        ):
            subprocess.run(
                [*command, *args],
                cwd=work,
                env=environment,
                stdout=subprocess.DEVNULL,
                check=True,
            )
        data = json.loads(report.read_text(encoding="utf-8"))
        summary = data["summary"]
        candidates = data["candidates"]
        if (
            data["schema"] != "patchlens.triage/v1"
            or summary["function_matches"] != 3
            or summary["by_kind"]["matched"] != 3
            or summary["changed"] != 1
            or len(candidates) != 1
            or candidates[0]["old"]["name"] != "return_one"
            or candidates[0]["new"]["name"] != "return_one"
            or candidates[0]["rules"] != []
        ):
            raise ValueError(f"Unexpected release comparison: {summary}, {candidates}")
    print(
        "Release smoke passed: 3 matched, 1 changed, 0 rule hits. / 发布冒烟测试通过：3 个匹配、1 个变化、0 条规则命中。"
    )


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="Output directory. 输出目录。")
    mode.add_argument(
        "--smoke",
        action="store_true",
        help="Test the installed package. 测试已安装的包。",
    )
    args = parser.parse_args()
    try:
        if args.smoke:
            smoke()
        else:
            generate(args.out)
    except (
        OSError,
        ValueError,
        KeyError,
        sqlite3.Error,
        subprocess.CalledProcessError,
    ) as error:
        parser.exit(1, f"Release fixture failed / 发布夹具运行失败: {error}\n")


if __name__ == "__main__":
    main()
