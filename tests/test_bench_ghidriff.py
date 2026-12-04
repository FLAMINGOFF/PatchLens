import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from patchlens.backends.base import BackendError
from patchlens.bench import _ghidriff
from patchlens.bench.metrics import Match

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "testdata"
    / "fixtures"
    / "bench"
    / "ghidriff-report.json"
)

FAKE_GHIDRIFF = """
import json
import os
import sys
import time
from pathlib import Path

fixture, *arguments = sys.argv[1:]
mode = os.environ["PATCHLENS_FAKE_GHIDRIFF"]
if mode == "timeout":
    time.sleep(5)
if mode == "failure":
    print("fake analysis failure", file=sys.stderr)
    sys.exit(9)

old, new = arguments[-2:]
assert old != new
assert Path(old).read_bytes() == b"generated old sample"
assert Path(new).read_bytes() == b"generated new sample"
assert arguments[arguments.index("--engine") + 1] == "VersionTrackingDiff"
assert arguments[arguments.index("--min-func-len") + 1] == "0"
assert {"--no-bsim", "--no-symbols", "--no-threaded"}.issubset(arguments)

output = Path(arguments[arguments.index("--output-path") + 1])
(output / "json").mkdir(parents=True)
report = json.loads(Path(fixture).read_text(encoding="utf-8"))
if mode == "malformed":
    del report["functions"]["modified"][0]["ratio"]
(output / "json" / "pair.ghidriff.json").write_text(json.dumps(report), encoding="utf-8")
(output / "json" / "pair.ghidriff.matches.json").write_text("{}", encoding="utf-8")
(output / "ghidriff.log").write_text(
    f"ghidriff INFO     Loaded {old} - .ProgramDB\\n"
    "ghidriff INFO     Image base address: 0x00400000\\n"
    f"ghidriff INFO     Loaded {new} - .ProgramDB\\n"
    "ghidriff INFO     Image base address: 0x00500000\\n",
    encoding="utf-8",
)
"""


@pytest.fixture
def samples(tmp_path: Path) -> tuple[Path, Path, Path]:
    old = tmp_path / "before" / "sample.so"
    new = tmp_path / "after" / "sample.so"
    work = tmp_path / "work"
    for directory in (old.parent, new.parent, work):
        directory.mkdir()
    old.write_bytes(b"generated old sample")
    new.write_bytes(b"generated new sample")
    return old, new, work


@pytest.fixture
def fake_ghidriff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATCHLENS_GHIDRIFF", sys.executable)
    monkeypatch.setenv("PATCHLENS_FAKE_GHIDRIFF", "success")
    run_process = subprocess.run

    def launch_fake(
        command: list[str], **options: Any
    ) -> subprocess.CompletedProcess[str]:
        assert Path(command[0]) == Path(sys.executable).resolve()
        assert (
            options["env"]["PATCHLENS_FAKE_GHIDRIFF"]
            == os.environ["PATCHLENS_FAKE_GHIDRIFF"]
        )
        return run_process(
            [command[0], "-c", FAKE_GHIDRIFF, str(FIXTURE), *command[1:]], **options
        )

    monkeypatch.setattr(subprocess, "run", launch_fake)


def test_ghidriff_uses_loaded_bases_and_projects_to_one_to_one_matches(
    samples: tuple[Path, Path, Path], fake_ghidriff: None
) -> None:
    old, new, work = samples
    assert _ghidriff.run_ghidriff(old, new, work, timeout_s=10) == [
        Match(0x1000, 0x1100, 0.35),
        Match(0x1010, 0x1120, 1.0),
        Match(0x1020, 0x1130, 0.8),
        Match(0x1030, 0x1150, 0.75),
        Match(0x1040, 0x1140, 1.0),
    ]
    assert not list(work.iterdir())


@pytest.mark.parametrize(
    ("mode", "timeout_s", "detail", "exit_code"),
    [
        ("failure", 10, "fake analysis failure", 3),
        ("timeout", 0.1, "timed out", 3),
        ("malformed", 10, "Invalid GhIDriff report", 5),
    ],
)
def test_reports_tool_and_report_failures(
    samples: tuple[Path, Path, Path],
    fake_ghidriff: None,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    timeout_s: float,
    detail: str,
    exit_code: int,
) -> None:
    monkeypatch.setenv("PATCHLENS_FAKE_GHIDRIFF", mode)
    old, new, work = samples
    with pytest.raises(BackendError, match=detail) as error:
        _ghidriff.run_ghidriff(old, new, work, timeout_s=timeout_s)
    assert error.value.exit_code == exit_code
    assert not list(work.iterdir())


def test_reports_missing_ghidriff_executable(
    samples: tuple[Path, Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new, work = samples
    monkeypatch.setenv("PATCHLENS_GHIDRIFF", str(work / "missing-tool"))
    with pytest.raises(BackendError, match="PATCHLENS_GHIDRIFF") as error:
        _ghidriff.run_ghidriff(old, new, work, timeout_s=1)
    assert error.value.exit_code == 3
