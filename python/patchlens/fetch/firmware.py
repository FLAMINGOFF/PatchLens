"""Unpack two firmware images with unblob and list the ELF files that changed."""

import hashlib
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.fetch._http import CachedClient, Transport
from patchlens.fetch._output import (
    SCHEMA,
    FetchResult,
    publish,
    staging,
    write_manifest,
)

UNBLOB_ENV = "PATCHLENS_UNBLOB"
DEFAULT_TIMEOUT_S = 60 * 60
_SHA256 = re.compile(r"[0-9a-f]{64}")
# unblob names carved chunks and their extraction directories after their
# byte range, as in 1024-5120.squashfs_v4_le_extract.
_CHUNK = re.compile(r"(?P<start>[0-9]+)-(?P<end>[0-9]+)\.(?P<rest>.+)")
_ELF_MAGIC = b"\x7fELF"
_BLOCK = 1 << 20


@dataclass(frozen=True, slots=True)
class _Image:
    path: Path
    name: str
    sha256: str
    size: int
    url: str | None


@dataclass(frozen=True, slots=True)
class _File:
    sha256: str
    elf: bool


@dataclass(frozen=True, slots=True)
class _Tree:
    files: dict[str, _File]
    skipped: int
    complete: bool


def fetch_firmware(
    old: str | os.PathLike[str],
    new: str | os.PathLike[str],
    out_dir: Path,
    *,
    cache_dir: Path,
    old_sha256: str | None = None,
    new_sha256: str | None = None,
    unblob: Sequence[str] | None = None,
    transport: Transport | None = None,
    refresh: bool = False,
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> FetchResult:
    """Unpack two firmware images and write the files whose content changed.

    `old` and `new` are local files or https URLs. URLs are downloaded through
    the fetch cache. Every regular file that unblob extracts is written under
    `old/` and `new/`, with unblob's chunk offsets removed from directory
    names so that both versions use the same paths. fetch.json lists the ELF
    files that changed, were added or were removed.

    `unblob` is the command to run. It defaults to the PATCHLENS_UNBLOB
    environment variable, then to `unblob` on PATH.
    """
    digests = {"old": _digest(old_sha256), "new": _digest(new_sha256)}
    sources = {"old": _source(old), "new": _source(new)}
    command = _command(unblob)
    version = _version(command, timeout_s)
    client = CachedClient(cache_dir, transport, refresh=refresh)

    out_dir = out_dir.expanduser()
    with staging(out_dir) as stage:
        images: dict[str, _Image] = {}
        trees: dict[str, _Tree] = {}
        for side in ("old", "new"):
            images[side] = _image(
                client, stage / "images" / side, sources[side], digests[side]
            )
        for side in ("old", "new"):
            root, complete = _unpack(command, images[side], stage, side, timeout_s)
            trees[side] = _collect(root, stage / side, complete)
        data: dict[str, Any] = {
            "schema": SCHEMA,
            "patchlens_version": _core.version(),
            "source": "firmware",
            "unblob": version,
            "old": _side_record(images["old"], trees["old"]),
            "new": _side_record(images["new"], trees["new"]),
            **_compare(trees["old"].files, trees["new"].files),
        }
        write_manifest(stage, data)
        publish(stage, out_dir)
    return FetchResult(out_dir.resolve() / "fetch.json", data)


def _digest(value: str | None) -> str | None:
    if value is None:
        return None
    digest = value.strip().lower()
    if not _SHA256.fullmatch(digest):
        raise PatchLensError(
            f"Expected a SHA-256 digest of 64 hex digits, got {value!r}", exit_code=1
        )
    return digest


def _source(value: str | os.PathLike[str]) -> str | Path:
    if isinstance(value, str) and "://" in value:
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.netloc:
            raise PatchLensError(
                f"Firmware URLs must use https, got {value!r}", exit_code=1
            )
        return value
    return Path(value).expanduser()


def _command(unblob: Sequence[str] | None) -> list[str]:
    if unblob is not None:
        command = list(unblob)
    elif os.environ.get(UNBLOB_ENV, "").strip():
        command = shlex.split(os.environ[UNBLOB_ENV])
    else:
        found = shutil.which("unblob")
        if found is None:
            raise PatchLensError(
                "unblob was not found. Install unblob and its extractors "
                "(https://github.com/onekey-sec/unblob), or set "
                f"{UNBLOB_ENV} to its command",
                exit_code=3,
            )
        command = [found]
    if not command:
        raise PatchLensError("The unblob command is empty", exit_code=1)
    return command


def _run(
    command: list[str], timeout_s: int, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_s,
            cwd=cwd,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise PatchLensError(
            f"unblob did not finish within {timeout_s} seconds", exit_code=3
        ) from error
    except OSError as error:
        raise PatchLensError(f"Cannot run unblob: {error}", exit_code=3) from error


def _version(command: list[str], timeout_s: int) -> str:
    result = _run([*command, "--version"], min(timeout_s, 120))
    version = result.stdout.strip().splitlines()[-1:] if result.stdout else []
    if result.returncode != 0 or not version:
        raise PatchLensError(
            f"Cannot run unblob --version: {_tail(result)}", exit_code=3
        )
    return version[0].strip()


def _image(
    client: CachedClient, directory: Path, source: str | Path, sha256: str | None
) -> _Image:
    if isinstance(source, str):
        body = client.get(source, sha256=sha256)
        name = posixpath.basename(unquote(urlsplit(source).path))
        if not name or name in (".", "..") or "\\" in name:
            name = "firmware.bin"
        directory.mkdir(parents=True)
        path = directory / name
        path.write_bytes(body)
        return _Image(path, name, hashlib.sha256(body).hexdigest(), len(body), source)
    if not source.is_file():
        raise PatchLensError(f"Firmware image {source} is not a file", exit_code=2)
    digest = hashlib.sha256()
    try:
        with source.open("rb") as stream:
            for block in iter(lambda: stream.read(_BLOCK), b""):
                digest.update(block)
        size = source.stat().st_size
    except OSError as error:
        raise PatchLensError(f"Cannot read {source}: {error}", exit_code=2) from error
    if sha256 is not None and digest.hexdigest() != sha256:
        raise PatchLensError(f"{source} does not match {sha256}", exit_code=2)
    return _Image(source.resolve(), source.name, digest.hexdigest(), size, None)


def _unpack(
    command: list[str], image: _Image, stage: Path, side: str, timeout_s: int
) -> tuple[Path, bool]:
    """Run unblob and return its extraction root and whether it had no errors."""
    extract = stage / f"unblob-{side}"
    result = _run(
        [
            *command,
            "--extract-dir",
            str(extract),
            "--log",
            str(stage / f"unblob-{side}.log"),
            str(image.path),
        ],
        timeout_s,
        cwd=stage,
    )
    root = extract / f"{image.path.name}_extract"
    # unblob exits with 1 when some chunks failed but others were extracted.
    if result.returncode not in (0, 1) or (
        result.returncode == 1 and not root.is_dir()
    ):
        raise PatchLensError(
            f"unblob failed on {image.name} with exit code {result.returncode}: "
            f"{_tail(result)}",
            exit_code=3,
        )
    if not root.is_dir():
        raise PatchLensError(
            f"unblob found nothing to unpack in {image.name}", exit_code=2
        )
    return root, result.returncode == 0


def _tail(result: subprocess.CompletedProcess[str]) -> str:
    text = (result.stderr or result.stdout or "").strip()
    return text[-2000:] if text else "no output"


def _collect(root: Path, target: Path, complete: bool) -> _Tree:
    """Copy the regular files of an unblob tree to normalized paths and hash them.

    Links, devices and unreadable files are skipped, so nothing outside the
    tree is ever read or written.
    """
    files: dict[str, _File] = {}
    skipped = 0
    pending: list[tuple[Path, str]] = [(root, "")]
    target.mkdir(parents=True)
    while pending:
        directory, relative = pending.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            skipped += 1
            continue
        for entry, name in _names(entries):
            if "\\" in name:
                # A backslash would become a separator on Windows.
                skipped += 1
                continue
            path = f"{relative}/{name}" if relative else name
            try:
                mode = entry.stat(follow_symlinks=False).st_mode
            except OSError:
                skipped += 1
                continue
            if stat.S_ISDIR(mode):
                pending.append((Path(entry.path), path))
            elif stat.S_ISREG(mode):
                copied = _copy(Path(entry.path), target / path)
                if copied is None:
                    skipped += 1
                else:
                    files[path] = copied
            else:
                skipped += 1
    return _Tree(files, skipped, complete)


def _names(entries: list[os.DirEntry[str]]) -> list[tuple[os.DirEntry[str], str]]:
    """Give each entry a stable name, without unblob's chunk offsets.

    Plain names are kept. Chunk names lose their byte range; when one
    directory has several chunks of the same kind, the later ones by offset
    get ~2, ~3 and so on.
    """
    named: list[tuple[os.DirEntry[str], str]] = []
    chunks: list[tuple[int, str, str, os.DirEntry[str]]] = []
    for entry in entries:
        match = _CHUNK.fullmatch(entry.name)
        if match is None:
            named.append((entry, entry.name))
        else:
            chunks.append((int(match["start"]), entry.name, match["rest"], entry))
    used = {name for _, name in named}
    for _, _, base, entry in sorted(chunks, key=lambda chunk: chunk[:2]):
        name, number = base, 1
        while name in used:
            number += 1
            name = f"{base}~{number}"
        used.add(name)
        named.append((entry, name))
    return named


def _copy(source: Path, target: Path) -> _File | None:
    digest = hashlib.sha256()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as reader, target.open("xb") as writer:
            head = b""
            for block in iter(lambda: reader.read(_BLOCK), b""):
                if not head:
                    head = block[:4]
                digest.update(block)
                writer.write(block)
    except PermissionError:
        target.unlink(missing_ok=True)
        return None
    except OSError as error:
        raise PatchLensError(f"Cannot copy {source}: {error}", exit_code=2) from error
    return _File(digest.hexdigest(), head == _ELF_MAGIC)


def _side_record(image: _Image, tree: _Tree) -> dict[str, Any]:
    return {
        "image": {
            "name": image.name,
            "sha256": image.sha256,
            "size": image.size,
            "url": image.url,
        },
        "complete": tree.complete,
        "files": len(tree.files),
        "skipped": tree.skipped,
    }


def _compare(old: dict[str, _File], new: dict[str, _File]) -> dict[str, Any]:
    summary = {"unchanged": 0, "changed": 0, "added": 0, "removed": 0}
    changed = []
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path), new.get(path)
        if before is not None and after is not None:
            status = "unchanged" if before.sha256 == after.sha256 else "changed"
        else:
            status = "added" if before is None else "removed"
        summary[status] += 1
        if status == "unchanged" or not any(
            item is not None and item.elf for item in (before, after)
        ):
            continue
        changed.append(
            {
                "path": path,
                "status": status,
                "old": None
                if before is None
                else {"path": f"old/{path}", "sha256": before.sha256},
                "new": None
                if after is None
                else {"path": f"new/{path}", "sha256": after.sha256},
            }
        )
    return {"summary": summary, "files": changed}
