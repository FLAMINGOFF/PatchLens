import os
import subprocess
import sys
from pathlib import Path

from scripts.check_name import render_checklist


def test_checklist_lists_official_sources_with_empty_findings() -> None:
    rows = [line for line in render_checklist().splitlines() if line.endswith("| | |")]

    assert len(rows) == 7
    assert [row.split("(", 1)[1].split(")", 1)[0] for row in rows] == [
        "https://pypi.org/project/patchlens/",
        "https://www.npmjs.com/package/patchlens",
        "https://crates.io/crates/patchlens",
        "https://branddb.wipo.int/",
        "https://tmsearch.uspto.gov/",
        "https://www.tmdn.org/tmview/#/tmview",
        "https://sbj.cnipa.gov.cn/sbj/sbcx/",
    ]


def test_cli_prints_the_same_utf8_checklist_on_each_run() -> None:
    script = Path(__file__).resolve().parents[1] / "scripts" / "check_name.py"
    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    output = [
        subprocess.run(
            [sys.executable, script],
            check=True,
            capture_output=True,
            env=env,
        )
        for _ in range(2)
    ]

    assert output[0].stdout == output[1].stdout == render_checklist().encode("utf-8")
    assert output[0].stderr == output[1].stderr == b""
