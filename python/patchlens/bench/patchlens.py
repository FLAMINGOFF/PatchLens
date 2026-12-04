"""Benchmark the native PatchLens workflow on generated synthetic pairs."""

import json
import math
import os
import signal
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from patchlens.api import diff_files
from patchlens.backends.base import BackendError
from patchlens.bench.metrics import Match, measure
from patchlens.bench.runner import BenchmarkResult
from patchlens.bench.synth import SyntheticPair
from patchlens.config import Settings, resolve_settings
from patchlens.errors import PatchLensError
from patchlens.session import _read_database


@dataclass(frozen=True, slots=True)
class _Observation:
    matches: list[Match]
    ranking: list[tuple[int | None, int | None]]


def run_patchlens(
    pairs: Sequence[SyntheticPair],
    *,
    timeout_s: float,
    settings: Settings | None = None,
) -> list[BenchmarkResult]:
    """Run comparison and triage with a per-pair wall deadline and a shared export cache."""
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("Benchmark timeout must be finite and positive")
    if settings is None:
        settings = resolve_settings()
    analysis_timeout = min(settings.analysis_timeout_s, math.ceil(timeout_s))
    results: list[BenchmarkResult] = []
    with TemporaryDirectory(prefix="patchlens-bench-") as scratch:
        for index, pair in enumerate(pairs):
            output = Path(scratch) / str(index) / "comparison.pldb"
            case_settings = replace(
                settings,
                analysis_timeout_s=analysis_timeout,
                symbols="none" if pair.symbols == "stripped" else settings.symbols,
            )
            start = perf_counter()
            try:
                observation = _run(pair.old, pair.new, output, case_settings, timeout_s)
            except BackendError as error:
                raise BackendError(
                    f"{pair.case_id} ({pair.target}, {pair.symbols}): {error}",
                    exit_code=error.exit_code,
                ) from error
            elapsed = perf_counter() - start
            metrics = measure(
                [
                    match
                    for match in observation.matches
                    if _in_scope(pair, match.old_rva, match.new_rva)
                ],
                pair.expected,
                pair.fixed_new,
                ranked_new=[
                    new for old, new in observation.ranking if _in_scope(pair, old, new)
                ],
            )
            results.append(
                BenchmarkResult(
                    pair.case_id, pair.target, pair.symbols, metrics, elapsed
                )
            )
    return results


def _in_scope(pair: SyntheticPair, old: int | None, new: int | None) -> bool:
    return (old is not None and old in pair.old_labels) or (
        new is not None and new in pair.new_labels
    )


def _run(
    old: Path, new: Path, output: Path, settings: Settings, timeout_s: float
) -> _Observation:
    deadline = perf_counter() + timeout_s
    command = [
        sys.executable,
        "-m",
        "patchlens.bench.patchlens",
        str(old),
        str(new),
        str(output),
    ]
    config = json.dumps(asdict(settings), default=os.fspath, allow_nan=False)
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=sys.platform != "win32",
    ) as worker:
        try:
            stdout, stderr = worker.communicate(
                config, timeout=max(0.0, deadline - perf_counter())
            )
        except subprocess.TimeoutExpired as error:
            _terminate(worker)
            raise BackendError(
                f"PatchLens comparison timed out after {timeout_s:g} seconds"
            ) from error
        except KeyboardInterrupt:
            _terminate(worker)
            raise
    if worker.returncode:
        details = (
            stderr.strip()[-4000:] or f"worker exited with status {worker.returncode}"
        )
        code = worker.returncode if worker.returncode in (1, 2, 3, 4, 5, 10) else 10
        raise BackendError(details, exit_code=code)
    return _decode(stdout)


def _terminate(worker: subprocess.Popen[str]) -> None:
    if sys.platform != "win32":
        # Ghidra children inherit the benchmark worker's private process group.
        try:
            os.killpg(worker.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            subprocess.run(
                ["taskkill", "/pid", str(worker.pid), "/t", "/f"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        if worker.poll() is None:
            worker.kill()
    worker.communicate()


def _decode(stdout: str) -> _Observation:
    response = json.loads(stdout)
    if not isinstance(response, dict) or not all(
        isinstance(response.get(field), list) for field in ("matches", "ranking")
    ):
        raise ValueError("Invalid PatchLens benchmark response")
    matches: list[Match] = []
    for row in response["matches"]:
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("Invalid PatchLens benchmark match")
        old, new, similarity = row
        if (
            _rva(old) is None
            or _rva(new) is None
            or type(similarity) not in (int, float)
            or not 0.0 <= similarity <= 1.0
        ):
            raise ValueError("Invalid PatchLens benchmark match")
        matches.append(Match(old, new, similarity))
    ranking: list[tuple[int | None, int | None]] = []
    for row in response["ranking"]:
        if not isinstance(row, list) or len(row) != 2:
            raise ValueError("Invalid PatchLens benchmark ranking row")
        old, new = (_rva(value) for value in row)
        if old is None and new is None:
            raise ValueError("PatchLens benchmark candidate has no endpoints")
        ranking.append((old, new))
    return _Observation(matches, ranking)


def _rva(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError("Invalid PatchLens benchmark RVA")
    return value


def _worker() -> int:
    try:
        old, new, output = (Path(argument) for argument in sys.argv[1:])
        config = json.load(sys.stdin)
        for key in ("cache_dir", "ghidra_install_dir"):
            if config[key] is not None:
                config[key] = Path(config[key])
        if config["symbols"] not in ("auto", "none"):
            config["symbols"] = Path(config["symbols"])
        session, _ = diff_files(old, new, Settings(**config), out=output)
        candidates = session.triage()
        with _read_database(session.path) as db:
            matches = db.execute(
                """SELECT old_rva, new_rva, similarity FROM function_match
                   WHERE kind = 'matched' ORDER BY pair_id, id"""
            ).fetchall()
    except PatchLensError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(error, file=sys.stderr)
        return 10
    print(
        json.dumps(
            {
                "matches": matches,
                "ranking": [
                    (candidate.old.rva, candidate.new.rva) for candidate in candidates
                ],
            },
            allow_nan=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker())
