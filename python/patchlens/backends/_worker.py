"""Helpers shared by the disassembler backends that run in worker processes.

The IDA Pro and Binary Ninja backends load a commercial disassembler into a
separate ``python -m`` process, so that a crash or a hang cannot take
PatchLens down. The parent side runs the worker and reads its version; the
worker side decides which debug information names functions.
"""

import json
import subprocess
from pathlib import Path

from patchlens.backends.base import BackendError
from patchlens.backends.binexport._layout import read_layout


def _details(stdout: str, stderr: str) -> str:
    return (stderr.strip() or stdout.strip())[-4000:]


def run(command: list[str], *, timeout_s: int, label: str) -> str:
    """Run a worker and return its standard output.

    A worker exits with 2 for invalid input and 5 for a PLX that fails
    validation; those codes carry over, and any other failure becomes 3.
    """
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise BackendError(f"{label} timed out after {timeout_s} seconds") from error
    except OSError as error:
        raise BackendError(f"Cannot start {label}: {error}") from error
    if completed.returncode:
        raise BackendError(
            f"{label} exited with status {completed.returncode}\n"
            f"{_details(completed.stdout, completed.stderr)}".rstrip(),
            exit_code=completed.returncode if completed.returncode in (2, 5) else 3,
        )
    return completed.stdout


def reported_version(stdout: str, label: str) -> str:
    """Read ``{"version": ...}`` from the last line a worker printed."""
    try:
        version = json.loads(stdout.strip().splitlines()[-1])["version"]
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise BackendError(f"{label} did not report its version") from error
    if not isinstance(version, str) or not version:
        raise BackendError(f"{label} did not report its version")
    return version


def debug_names(
    pdb: Path | None, dwarf: bool, image: bytes, use_symbols: bool
) -> str | None:
    """The debug information that names functions, as the PLX records it."""
    if not use_symbols:
        return None
    if pdb is not None:
        return "pdb"
    layout = read_layout(image)
    if (
        layout is not None
        and layout.format == "elf"
        and (dwarf or layout.has_debug_info)
    ):
        return "dwarf"
    return None
