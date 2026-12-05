"""Run the native BinDiff baseline and read its SQLite match results."""

import json
import math
import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from patchlens.backends.base import BackendError
from patchlens.bench.metrics import Match

_UINT64_MASK = (1 << 64) - 1


def _run_tool(
    command: list[str], name: str, cwd: Path, deadline: float, timeout_s: float
) -> None:
    # On a coarse clock, deadline - monotonic() can round slightly above the budget.
    remaining = min(deadline - monotonic(), timeout_s)
    if remaining <= 0:
        raise BackendError(f"Timed out before starting {name}")
    try:
        subprocess.run(
            command,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            timeout=remaining,
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError(f"{name} exceeded the benchmark timeout") from exc
    except subprocess.CalledProcessError as exc:
        output = (exc.stderr or exc.stdout or "").strip()[-4000:]
        context = f"\n{output}" if output else ""
        raise BackendError(
            f"{name} exited with code {exc.returncode}{context}"
        ) from exc
    except OSError as exc:
        raise BackendError(f"Could not launch {name}: {exc}") from exc


def _read_bases(path: Path) -> tuple[int, int]:
    try:
        bases = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackendError("Could not read Ghidra image bases", exit_code=5) from exc
    if not isinstance(bases, dict):
        raise BackendError("Invalid Ghidra image bases", exit_code=5)
    old, new = bases.get("old"), bases.get("new")
    if not (
        type(old) is int
        and type(new) is int
        and 0 <= old <= _UINT64_MASK
        and 0 <= new <= _UINT64_MASK
    ):
        raise BackendError("Invalid Ghidra image bases", exit_code=5)
    return old, new


def _read_matches(path: Path, old_base: int, new_base: int) -> list[Match]:
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as database:
            rows = database.execute(
                "SELECT address1, address2, similarity FROM function"
            ).fetchall()
    except sqlite3.Error as exc:
        raise BackendError(
            f"Could not read BinDiff results: {exc}", exit_code=5
        ) from exc

    matches = []
    for old, new, similarity in rows:
        if type(old) is not int or type(new) is not int:
            raise BackendError("Invalid address in BinDiff results", exit_code=5)
        # SQLite stores BinDiff's unsigned addresses as signed 64-bit integers.
        old_rva = (old & _UINT64_MASK) - old_base
        new_rva = (new & _UINT64_MASK) - new_base
        if old_rva < 0 or new_rva < 0:
            raise BackendError("BinDiff address is below its image base", exit_code=5)
        if not isinstance(similarity, (int, float)) or not 0 <= similarity <= 1:
            raise BackendError("Invalid similarity in BinDiff results", exit_code=5)
        matches.append(Match(old_rva, new_rva, float(similarity)))
    return sorted(matches, key=lambda match: (match.old_rva, match.new_rva))


def run_bindiff(
    old: Path, new: Path, work_dir: Path, *, timeout_s: float
) -> list[Match]:
    """Export the pair from Ghidra, then diff it in a separate BinDiff process."""
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("The benchmark timeout must be positive and finite")
    bindiff = shutil.which(os.environ.get("PATCHLENS_BINDIFF") or "bindiff")
    if bindiff is None:
        raise BackendError(
            "BinDiff was not found; set PATCHLENS_BINDIFF to its executable"
        )

    deadline = monotonic() + timeout_s
    work_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="bindiff-", dir=work_dir.resolve()) as directory:
        scratch = Path(directory)
        _run_tool(
            [
                sys.executable,
                "-m",
                "patchlens.bench._bindiff_worker",
                str(old.resolve(strict=True)),
                str(new.resolve(strict=True)),
                str(scratch),
            ],
            "Ghidra BinExport",
            scratch,
            deadline,
            timeout_s,
        )
        old_base, new_base = _read_bases(scratch / "image-bases.json")
        results = scratch / "results"
        results.mkdir()
        config = scratch / "bindiff.json"
        config.write_text("{}\n", encoding="ascii")
        _run_tool(
            [
                str(Path(bindiff).resolve()),
                f"--primary={scratch / 'old.BinExport'}",
                f"--secondary={scratch / 'new.BinExport'}",
                f"--output_dir={results}",
                f"--config={config}",
                "--output_format=bin",
            ],
            "BinDiff",
            scratch,
            deadline,
            timeout_s,
        )
        files = list(results.glob("*.BinDiff"))
        if len(files) != 1:
            raise BackendError("BinDiff did not produce exactly one result database")
        return _read_matches(files[0], old_base, new_base)
