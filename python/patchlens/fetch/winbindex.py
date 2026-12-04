"""Select file versions from the Winbindex per-file index."""

import gzip
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from patchlens.fetch._http import CachedClient, FetchError, NotFound

# Winbindex is published from its gh-pages branch. Try the site, then the branch.
SOURCES = (
    "https://winbindex.m417z.com/data/by_filename_compressed",
    "https://raw.githubusercontent.com/m417z/winbindex/gh-pages/data/by_filename_compressed",
)
MACHINE_TYPES = {"x64": 0x8664, "arm64": 0xAA64, "x86": 0x14C}
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


@dataclass(frozen=True, slots=True)
class FileVersion:
    """One published build of a file and the update that first carried it."""

    sha256: str
    version: str | None
    timestamp: int
    virtual_size: int
    size: int | None
    kb: str
    release_date: str


def load_index(client: CachedClient, file_name: str) -> dict[str, Any]:
    """Return the decoded Winbindex entries for one file name."""
    if not _FILE_NAME.fullmatch(file_name) or ".." in file_name:
        raise ValueError(
            f"Expected a plain file name such as clfs.sys, got {file_name!r}"
        )
    name = quote(file_name.lower())
    urls = [f"{source}/{name}.json.gz" for source in SOURCES]
    # A copy cached from any source answers before the network is tried.
    body = next(filter(None, map(client.cached, urls)), None)
    failures: list[FetchError] = []
    for url in urls if body is None else []:
        try:
            body = client.get(url)
            break
        except FetchError as error:
            failures.append(error)
    if body is None:
        if all(isinstance(error, NotFound) for error in failures):
            raise NotFound(f"Winbindex has no entry for {file_name}")
        raise FetchError("; ".join(str(error) for error in failures))
    try:
        data = json.loads(gzip.decompress(body).decode("utf-8"))
    except (OSError, EOFError, UnicodeDecodeError, ValueError, RecursionError) as error:
        raise FetchError(
            f"Winbindex data for {file_name} is invalid: {error}"
        ) from error
    if not isinstance(data, dict):
        raise FetchError(f"Winbindex data for {file_name} is not a JSON object")
    return data


def versions(index: dict[str, Any], os_key: str, arch: str) -> list[FileVersion]:
    """List the builds published for one Windows release and architecture."""
    machine = MACHINE_TYPES[arch]
    result: dict[tuple[str, str], FileVersion] = {}
    for sha256, entry in index.items():
        if not isinstance(entry, dict) or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            continue
        info = entry.get("fileInfo")
        if (
            not isinstance(info, dict)
            or info.get("machineType") != machine
            or type(info.get("timestamp")) is not int
            or type(info.get("virtualSize")) is not int
        ):
            continue
        for windows, updates in _dict(entry.get("windowsVersions")).items():
            for kb, details in _dict(updates).items():
                details = _dict(details)
                update = _dict(
                    details.get("updateInfo") or details.get("windowsVersionInfo")
                )
                # Updates shared by several releases are filed under the first one.
                shared = update.get("otherWindowsVersions")
                releases = {windows, *(shared if isinstance(shared, list) else [])}
                date = update.get("releaseDate")
                if os_key not in releases or not isinstance(date, str):
                    continue
                version = info.get("version")
                result[sha256, kb] = FileVersion(
                    sha256=sha256,
                    version=version.split(" ", 1)[0]
                    if isinstance(version, str)
                    else None,
                    timestamp=info["timestamp"],
                    virtual_size=info["virtualSize"],
                    size=info.get("size") if type(info.get("size")) is int else None,
                    kb=kb,
                    release_date=date,
                )
    return sorted(
        result.values(), key=lambda item: (item.release_date, item.kb, item.sha256)
    )


def select_pair(
    available: list[FileVersion], kbs: tuple[str, ...]
) -> tuple[FileVersion, FileVersion]:
    """Pick the fixed build and the latest different build released before it."""
    fixed = [item for item in available if item.kb in kbs]
    if not fixed:
        raise NotFound(f"The file is not part of {', '.join(kbs)} in Winbindex")
    new = min(fixed, key=lambda item: (item.release_date, item.kb, item.sha256))
    earlier = [
        item
        for item in available
        if item.release_date < new.release_date and item.sha256 != new.sha256
    ]
    if not earlier:
        raise NotFound(f"Winbindex lists no build before {new.kb}")
    old = max(earlier, key=lambda item: (item.release_date, item.kb, item.sha256))
    return old, new


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}
