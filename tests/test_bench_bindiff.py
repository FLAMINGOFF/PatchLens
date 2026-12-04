import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from time import monotonic

import pytest
from patchlens.backends.base import BackendError
from patchlens.bench import _bindiff
from patchlens.bench.metrics import Match

FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/bench/bindiff-v8.sql"


def _fixture_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(FIXTURE.read_text(encoding="utf-8"))


def test_bindiff_uses_distinct_exports_and_normalizes_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = tmp_path / "old" / "sample.so"
    new = tmp_path / "new" / "sample.so"
    for sample in (old, new):
        sample.parent.mkdir()
        sample.touch()
    executable = tmp_path / "BinDiff with spaces"
    monkeypatch.setenv("PATCHLENS_BINDIFF", str(executable))

    def lookup(name: str) -> str:
        assert name == str(executable)
        return str(executable)

    calls = []

    def run(
        command: list[str],
        *,
        cwd: Path,
        timeout: float,
        **options: object,
    ) -> subprocess.CompletedProcess[str]:
        assert 0 < timeout <= 10
        assert options["check"] is True
        calls.append(command)
        if len(calls) == 1:
            assert command[:3] == [
                sys.executable,
                "-m",
                "patchlens.bench._bindiff_worker",
            ]
            assert command[3:] == [str(old.resolve()), str(new.resolve()), str(cwd)]
            (cwd / "image-bases.json").write_text(
                json.dumps({"old": 0x100000, "new": 0x400000}), encoding="utf-8"
            )
        else:
            assert command == [
                str(executable.resolve()),
                f"--primary={cwd / 'old.BinExport'}",
                f"--secondary={cwd / 'new.BinExport'}",
                f"--output_dir={cwd / 'results'}",
                f"--config={cwd / 'bindiff.json'}",
                "--output_format=bin",
            ]
            assert json.loads((cwd / "bindiff.json").read_bytes()) == {}
            _fixture_database(cwd / "results" / "old_vs_new.BinDiff")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(shutil, "which", lookup)
    monkeypatch.setattr(subprocess, "run", run)
    work = tmp_path / "work"
    assert _bindiff.run_bindiff(old, new, work, timeout_s=10) == [
        Match(0x10, 0x20, 0.5),
        Match(0x30, 0x50, 0.95),
    ]
    assert len(calls) == 2
    assert not list(work.iterdir())


def test_bindiff_masks_signed_sqlite_addresses(tmp_path: Path) -> None:
    path = tmp_path / "signed.BinDiff"
    _fixture_database(path)
    old_base = 1 << 63
    with closing(sqlite3.connect(path)) as connection:
        connection.execute("DELETE FROM function")
        connection.execute(
            "INSERT INTO function (address1, address2, similarity) VALUES (?, ?, ?)",
            (0x10 - old_base, 0x400020, 1.0),
        )
        connection.commit()
    assert _bindiff._read_matches(path, old_base, 0x400000) == [Match(0x10, 0x20, 1.0)]


def test_bindiff_bad_database_reports_validation_failure(tmp_path: Path) -> None:
    path = tmp_path / "malformed.BinDiff"
    path.write_text("not a SQLite database", encoding="ascii")
    with pytest.raises(BackendError, match="Could not read BinDiff results") as caught:
        _bindiff._read_matches(path, 0, 0)
    assert caught.value.exit_code == 5


def test_bindiff_timeout_reports_backend_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def time_out(command: list[str], *, timeout: float, **_options: object) -> None:
        raise subprocess.TimeoutExpired(command, timeout)

    monkeypatch.setattr(subprocess, "run", time_out)
    with pytest.raises(BackendError, match="BinDiff exceeded") as caught:
        _bindiff._run_tool(["bindiff"], "BinDiff", tmp_path, monotonic() + 10, 10)
    assert caught.value.exit_code == 3


def test_bindiff_step_timeout_never_exceeds_the_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    timeouts = []

    def run(command: list[str], *, timeout: float, **_options: object) -> None:
        timeouts.append(timeout)

    monkeypatch.setattr(subprocess, "run", run)
    # A coarse clock can leave deadline - now a rounding error above the budget.
    _bindiff._run_tool(["bindiff"], "BinDiff", tmp_path, monotonic() + 10.5, 10)
    assert timeouts == [10]


def test_bindiff_requires_an_executable_before_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    work = tmp_path / "work"
    with pytest.raises(BackendError, match="PATCHLENS_BINDIFF") as caught:
        _bindiff.run_bindiff(
            tmp_path / "old.so", tmp_path / "new.so", work, timeout_s=10
        )
    assert caught.value.exit_code == 3
    assert not work.exists()
