"""Measure a cached local PLX comparison in an isolated worker."""

import hashlib
import json
import math
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Any

from patchlens import _core
from patchlens.api import _identify, diff_files
from patchlens.backends.base import BackendError
from patchlens.bench.patchlens import _terminate
from patchlens.config import Settings
from patchlens.errors import PatchLensError
from patchlens.plx.cache import file_sha256
from patchlens.reports import report


def _cached_plx(path: Path) -> Path:
    source = _identify(path)
    if not source.is_plx:
        raise PatchLensError(
            f"Performance benchmarking requires a cached PLX input: {source.path}",
            exit_code=2,
        )
    return source.path


def _peak_rss_bytes() -> int | None:
    if sys.platform not in ("linux", "darwin"):
        return None
    import resource

    high_water = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return high_water * (1024 if sys.platform == "linux" else 1)


def _blob_fingerprint(blob: bytes) -> dict[str, str]:
    return {"blob_sha256": hashlib.sha256(blob).hexdigest()}


def _session_fingerprint(path: Path) -> str:
    """Hash logical SQLite rows, including view blobs but excluding creation time."""
    digest = hashlib.sha256()
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as database:
        database.execute("PRAGMA trusted_schema = OFF")
        tables = database.execute(
            """SELECT name FROM sqlite_schema
               WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"""
        ).fetchall()
        for (name,) in tables:
            digest.update(json.dumps(name).encode() + b"\n")
            table = '"' + name.replace('"', '""') + '"'
            where = " WHERE key != 'created_at'" if name == "meta" else ""
            for row in database.execute(f"SELECT * FROM {table}{where} ORDER BY rowid"):
                digest.update(
                    json.dumps(
                        row,
                        separators=(",", ":"),
                        allow_nan=False,
                        default=_blob_fingerprint,
                    ).encode()
                    + b"\n"
                )
    return digest.hexdigest()


def run_performance(
    old: Path, new: Path, settings: Settings, *, timeout_s: float
) -> dict[str, Any]:
    """Profile diff, triage, and report from worker launch through exit.

    Output fingerprints are computed after the measured worker has finished.
    """
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("Benchmark timeout must be finite and positive")
    with TemporaryDirectory(prefix="patchlens-performance-") as directory:
        scratch = Path(directory).resolve()
        session = scratch / "comparison.pldb"
        output = scratch / "report.json"
        command = [
            sys.executable,
            "-m",
            "patchlens.bench.performance",
            str(old),
            str(new),
            str(session),
            str(output),
        ]
        config = json.dumps(asdict(settings), default=os.fspath, allow_nan=False)
        start = perf_counter()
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
                    config, timeout=max(0.0, timeout_s - (perf_counter() - start))
                )
            except subprocess.TimeoutExpired as error:
                _terminate(worker)
                raise BackendError(
                    f"PatchLens performance run timed out after {timeout_s:g} seconds"
                ) from error
            except KeyboardInterrupt:
                _terminate(worker)
                raise
        elapsed = perf_counter() - start
        if worker.returncode:
            detail = stderr.strip()[-4000:] or f"Worker exited with {worker.returncode}"
            code = worker.returncode if worker.returncode in (1, 2, 3, 4, 5, 10) else 10
            raise PatchLensError(detail, exit_code=code)
        result: dict[str, Any] = json.loads(stdout)
        result["elapsed_seconds"]["wall"] = elapsed
        result["session_sha256"] = _session_fingerprint(session)
        result["report_sha256"] = file_sha256(output)
    return {
        "schema": "patchlens.bench-performance/v1",
        "patchlens_version": _core.version(),
        **result,
    }


def _worker() -> int:
    try:
        old, new, session_path, report_path = map(Path, sys.argv[1:])
        options = json.load(sys.stdin)
        for key in ("cache_dir", "ghidra_install_dir"):
            if options[key] is not None:
                options[key] = Path(options[key])
        if options["symbols"] not in ("auto", "none"):
            options["symbols"] = Path(options["symbols"])
        settings = Settings(**options)
        start = perf_counter()
        old, new = _cached_plx(old), _cached_plx(new)
        session, summary = diff_files(old, new, settings, out=session_path)
        comparison = perf_counter() - start
        start = perf_counter()
        candidates = len(session.triage())
        triage = perf_counter() - start
        start = perf_counter()
        report(session, fmt="json", out=report_path, lang=settings.lang)
        report_seconds = perf_counter() - start
        native = summary["elapsed_seconds"]
        if not isinstance(native, dict):
            raise ValueError("Native comparison did not include stage timings")
        result = {
            "old_functions": summary["old_functions"],
            "new_functions": summary["new_functions"],
            "candidates": candidates,
            "peak_rss_bytes": _peak_rss_bytes(),
            "elapsed_seconds": {
                "comparison": comparison,
                "validation_and_features": native["features"],
                "matching": native["matching"],
                "diff": native["diff"],
                "write": native["write"],
                "triage": triage,
                "report": report_seconds,
            },
        }
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except PatchLensError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(error, file=sys.stderr)
        return 10
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker())
