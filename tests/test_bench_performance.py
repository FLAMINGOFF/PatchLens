import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.cli import app
from typer.testing import CliRunner

from testdata.synth.performance import generate

_ROOT = Path(__file__).resolve().parents[1]
_RUNNER = CliRunner()


def _command(old: Path, new: Path, *args: str) -> list[str]:
    return [
        "--json",
        "bench",
        "run",
        str(old),
        "--tool",
        "patchlens",
        "--performance",
        str(new),
        *args,
    ]


def test_performance_fixture_is_reproducible_and_structurally_varied(
    tmp_path: Path,
) -> None:
    old, new = generate(tmp_path / "first", functions=64)
    copies = generate(tmp_path / "second", functions=64)
    for path, copy in zip((old, new), copies, strict=True):
        assert path.read_bytes() == copy.read_bytes()
        assert _core.validate_plx(str(path)) == []
        with closing(sqlite3.connect(path)) as database:
            assert database.execute("SELECT count(*) FROM function").fetchone() == (64,)
            assert database.execute(
                "SELECT min(n_blocks), max(n_blocks) FROM function"
            ).fetchone() == (3, 5)
            crossing = database.execute(
                """SELECT count(*) FROM call WHERE
                   (caller_id - 1) / 8 != (callee_id - 1) / 8"""
            ).fetchone()
            assert crossing[0] > 0
    with closing(sqlite3.connect(old)) as left, closing(sqlite3.connect(new)) as right:
        before = left.execute(
            "SELECT count(*) FROM edge WHERE kind = 'true'"
        ).fetchone()
        after = right.execute(
            "SELECT count(*) FROM edge WHERE kind = 'true'"
        ).fetchone()
        assert after[0] - before[0] == 8
    with pytest.raises(FileExistsError):
        generate(old.parent, functions=64)
    assert (old.read_bytes(), new.read_bytes()) == tuple(
        path.read_bytes() for path in copies
    )


def test_cached_performance_run_measures_pipeline_and_repeats_logical_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = generate(tmp_path / "input", functions=64)
    before = (old.read_bytes(), new.read_bytes())
    config = tmp_path / "patchlens.toml"
    config.write_text("", encoding="utf-8")
    monkeypatch.setenv("PATCHLENS_CONFIG", str(config))
    results = [_RUNNER.invoke(app, _command(old, new)) for _ in range(2)]
    assert all(result.exit_code == 0 for result in results), [
        result.output for result in results
    ]
    first, second = (json.loads(result.stdout) for result in results)
    schema = json.loads(
        (_ROOT / "schemas/bench-performance-v1.schema.json").read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema)
    for run in (first, second):
        validator.validate(run)
        assert run["old_functions"] == run["new_functions"] == 64
        assert run["candidates"] == 16
        timings = run["elapsed_seconds"]
        assert (
            timings["wall"]
            >= timings["comparison"] + timings["triage"] + timings["report"]
        )
        assert timings["validation_and_features"] > 0
        assert timings["write"] > 0
        if sys.platform in ("darwin", "linux"):
            assert run["peak_rss_bytes"] > 0
        else:
            assert run["peak_rss_bytes"] is None
    assert first["session_sha256"] == second["session_sha256"]
    assert first["report_sha256"] == second["report_sha256"]
    assert (old.read_bytes(), new.read_bytes()) == before


def test_generator_respects_existing_writer_and_rolls_back_failed_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = tmp_path / ".patchlens-performance.lock"
    lock.write_text("Another writer", encoding="utf-8")
    with pytest.raises(FileExistsError):
        generate(tmp_path, functions=8)
    assert list(tmp_path.iterdir()) == [lock]
    assert lock.read_text(encoding="utf-8") == "Another writer"
    lock.unlink()
    rename = Path.rename

    def fail_new(path: Path, target: str | Path) -> Path:
        if Path(target) == tmp_path / "new.plx":
            raise OSError("Simulated publication error")
        return rename(path, target)

    monkeypatch.setattr(Path, "rename", fail_new)
    with pytest.raises(OSError, match="Simulated publication error"):
        generate(tmp_path, functions=8)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("kind", "content", "expected"),
    [("missing.plx", None, 2), ("raw.elf", b"\x7fELF", 2), ("bad.plx", b"broken", 5)],
)
def test_performance_never_runs_uncached_or_invalid_inputs(
    tmp_path: Path, kind: str, content: bytes | None, expected: int
) -> None:
    old, _ = generate(tmp_path / "input", functions=8)
    new = tmp_path / kind
    if content is not None:
        new.write_bytes(content)
    result = _RUNNER.invoke(app, _command(old, new))
    assert result.exit_code == expected, result.output
    assert result.stdout == ""


def test_performance_rejects_reranking_and_honors_its_deadline(tmp_path: Path) -> None:
    old, new = generate(tmp_path / "input", functions=8)
    model = _RUNNER.invoke(app, _command(old, new, "--llm"))
    assert model.exit_code == 1
    assert model.stdout == ""
    timeout = _RUNNER.invoke(app, _command(old, new, "--timeout", "0.001"))
    assert timeout.exit_code == 3, timeout.output
    assert "timed out" in timeout.stderr
