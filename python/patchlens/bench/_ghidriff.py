"""Run the standalone GhIDriff baseline on generated benchmark samples."""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.backends.base import BackendError
from patchlens.bench.metrics import Match

_LOADED_PROGRAM = re.compile(r"\bLoaded (.+) - \.ProgramDB$")
_IMAGE_BASE = re.compile(r"\bImage base address: (0x[0-9a-fA-F]+)$")
_ADDRESS = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")


def run_ghidriff(
    old: Path, new: Path, work_dir: Path, *, timeout_s: float
) -> list[Match]:
    executable = shutil.which(os.environ.get("PATCHLENS_GHIDRIFF", "ghidriff"))
    if executable is None:
        raise BackendError("GhIDriff executable unavailable; set PATCHLENS_GHIDRIFF")
    executable = str(Path(executable).resolve())

    with TemporaryDirectory(prefix="ghidriff-", dir=work_dir) as temporary:
        scratch = Path(temporary).resolve()
        # Corpus pairs share a filename. Distinct names identify each program in
        # GhIDriff's report and prevent its loader from reusing the same label.
        old_name = f"old{old.suffix}"
        new_name = f"new{new.suffix}"
        shutil.copyfile(old, scratch / old_name)
        shutil.copyfile(new, scratch / new_name)
        reports = scratch / "reports"
        command = [
            executable,
            "--engine",
            "VersionTrackingDiff",
            "--no-bsim",
            "--no-symbols",
            "--no-threaded",
            "--min-func-len",
            "0",
            "--log-level",
            "INFO",
            "--file-log-level",
            "INFO",
            "--log-path",
            "ghidriff.log",
            "--output-path",
            str(reports),
            "--project-location",
            str(scratch / "projects"),
            old_name,
            new_name,
        ]
        try:
            result = subprocess.run(
                command,
                cwd=scratch,
                env={
                    **os.environ,
                    "XDG_CONFIG_HOME": str(scratch / "config"),
                    "XDG_CACHE_HOME": str(scratch / "cache"),
                },
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BackendError(
                f"GhIDriff timed out after {timeout_s:g} seconds"
            ) from error
        except OSError as error:
            raise BackendError(f"Cannot start GhIDriff: {error}") from error
        if result.returncode:
            detail = (result.stderr.strip() or result.stdout.strip())[-1500:]
            raise BackendError(
                f"GhIDriff exited with status {result.returncode}\n{detail}".rstrip()
            )

        found = sorted((reports / "json").glob("*.ghidriff.json"))
        if len(found) != 1:
            raise BackendError(
                "GhIDriff did not produce one complete JSON report", exit_code=5
            )
        try:
            old_base, new_base = _image_bases(
                reports / "ghidriff.log", old_name, new_name
            )
            return _matches(found[0], old_base, new_base)
        except (
            OSError,
            UnicodeError,
            KeyError,
            IndexError,
            TypeError,
            ValueError,
        ) as error:
            raise BackendError(
                f"Invalid GhIDriff report: {error}", exit_code=5
            ) from error


def _image_bases(log: Path, old: str, new: str) -> tuple[int, int]:
    # GhIDriff logs the program's loaded base separately from its original
    # image base and first mapped address. Only the loaded base yields RVAs.
    bases: dict[str, int] = {}
    program: str | None = None
    for line in log.read_text(encoding="utf-8").splitlines():
        loaded = _LOADED_PROGRAM.search(line.rstrip())
        if loaded is not None:
            program = loaded[1]
            continue
        found = _IMAGE_BASE.search(line.rstrip())
        if found is not None and program is not None:
            bases[program] = int(found[1], 16)
            program = None
    if old not in bases or new not in bases:
        raise ValueError("missing loaded image bases")
    return bases[old], bases[new]


def _rva(address: object, base: int) -> int | None:
    if isinstance(address, str) and address.startswith("EXTERNAL:"):
        return None
    if not isinstance(address, str) or _ADDRESS.fullmatch(address) is None:
        raise ValueError(f"invalid function address {address!r}")
    rva = int(address, 16) - base
    if rva < 0:
        raise ValueError(f"function address {address!r} precedes its image base")
    return rva


def _matches(report: Path, old_base: int, new_base: int) -> list[Match]:
    document = json.loads(report.read_text(encoding="utf-8"))
    address_matches = document["matches"]["address_matches"]
    changes = document["functions"]["modified"]
    if not isinstance(address_matches, dict) or not isinstance(changes, list):
        raise ValueError("missing address matches or modified function records")

    similarities: dict[tuple[int, int], float] = {}
    for old_addr, candidates in address_matches.items():
        old_rva = _rva(old_addr, old_base)
        if not isinstance(candidates, list):
            raise ValueError("each address match must contain a candidate list")
        for candidate in candidates:
            if not isinstance(candidate, list) or not candidate:
                raise ValueError("malformed address match candidate")
            new_rva = _rva(candidate[0], new_base)
            if old_rva is not None and new_rva is not None:
                similarities[old_rva, new_rva] = 1.0

    modified: set[tuple[int, int]] = set()
    for change in changes:
        old_rva = _rva(change["old"]["address"], old_base)
        new_rva = _rva(change["new"]["address"], new_base)
        if old_rva is None or new_rva is None:
            continue
        pair = (old_rva, new_rva)
        similarity = change["ratio"]
        if pair not in similarities or pair in modified:
            raise ValueError("modified function must correspond to one reported match")
        if (
            isinstance(similarity, bool)
            or not isinstance(similarity, int | float)
            or not 0.0 <= similarity <= 1.0
        ):
            raise ValueError("invalid function similarity")
        similarities[pair] = float(similarity)
        modified.add(pair)

    # Metrics use one-to-one pairs. Resolve competing candidates by greatest
    # similarity first, then by ascending old and new RVAs for stable ties.
    pairs: list[Match] = []
    matched_old: set[int] = set()
    matched_new: set[int] = set()
    ordered = sorted(similarities, key=lambda pair: (-similarities[pair], *pair))
    for old_rva, new_rva in ordered:
        if old_rva in matched_old or new_rva in matched_new:
            continue
        pairs.append(Match(old_rva, new_rva, similarities[old_rva, new_rva]))
        matched_old.add(old_rva)
        matched_new.add(new_rva)
    return sorted(pairs, key=lambda match: (match.old_rva, match.new_rva))
