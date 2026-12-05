"""Write a fetch result next to its output directory, then move it into place."""

import json
import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from patchlens.errors import PatchLensError

SCHEMA = "patchlens.fetch/v1"


@dataclass(frozen=True, slots=True)
class FetchResult:
    """The written manifest and its decoded contents."""

    manifest: Path
    data: dict[str, Any]


@contextmanager
def staging(out_dir: Path) -> Iterator[Path]:
    """Yield a temporary directory beside the output directory."""
    with tempfile.TemporaryDirectory(
        prefix=".patchlens-fetch-", dir=_parent(out_dir)
    ) as staging:
        yield Path(staging)


def write_manifest(stage: Path, data: dict[str, Any]) -> None:
    (stage / "fetch.json").write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def publish(stage: Path, out_dir: Path) -> None:
    """Move finished files into the output directory, replacing an earlier fetch."""
    previous = (out_dir / "fetch.json").is_file()
    targets = {name: out_dir / name for name in ("old", "new")}
    # Check both directories before replacing either, so that a refusal
    # leaves the output directory as it was.
    for target in targets.values():
        if (target.exists() or target.is_symlink()) and (
            not previous or target.is_symlink() or not target.is_dir()
        ):
            raise PatchLensError(
                f"{target} already exists and was not written by patchlens fetch",
                exit_code=1,
            )
    try:
        out_dir.mkdir(exist_ok=True)
        for name, target in targets.items():
            if target.exists():
                shutil.rmtree(target)
            os.replace(stage / name, target)
        os.replace(stage / "fetch.json", out_dir / "fetch.json")
    except OSError as error:
        raise PatchLensError(f"Cannot write {out_dir}: {error}", exit_code=2) from error


def _parent(out_dir: Path) -> Path:
    parent = out_dir.absolute().parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise PatchLensError(f"Cannot create {parent}: {error}", exit_code=2) from error
    return parent
