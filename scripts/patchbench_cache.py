"""Verify prepared local objects referenced by a validated PatchBench manifest."""

import hashlib
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import TypedDict, cast


class _Side(TypedDict):
    sha256: str


class _Sample(TypedDict):
    id: str
    old: _Side
    new: _Side


def _check_object(path: Path, expected: str) -> str | None:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return f"cache object is not a regular file: {path}"
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
    except FileNotFoundError:
        return f"missing cache object: {path}"
    except OSError as error:
        return f"cannot read cache object {path}: {error}"

    if actual != expected:
        return f"SHA-256 mismatch for {path} (expected {expected}, found {actual})"
    return None


def verify_cache(document: Mapping[str, object], directory: Path) -> list[str]:
    """List cache errors for the old and new hashes in a schema-validated manifest."""
    samples = cast(list[_Sample], document["samples"])
    checked: dict[str, str | None] = {}
    errors: list[str] = []
    for sample in samples:
        for side, entry in (("old", sample["old"]), ("new", sample["new"])):
            digest = entry["sha256"].lower()
            if digest not in checked:
                path = directory / "sha256" / digest[:2] / digest
                checked[digest] = _check_object(path, digest)
            if (error := checked[digest]) is not None:
                errors.append(f"{sample['id']} {side}: {error}")
    return errors
