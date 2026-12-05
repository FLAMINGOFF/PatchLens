"""Find Debian binary packages by name and version on snapshot.debian.org."""

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from patchlens.fetch._http import CachedClient, FetchError, NotFound

SNAPSHOT = "https://snapshot.debian.org"
_JSON = {"Accept": "application/json"}
_SHA1 = re.compile(r"[0-9a-f]{40}")
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.~_%:-]*\.d?deb")


@dataclass(frozen=True, slots=True)
class PackageFile:
    """A downloadable package file and the digests that identify it."""

    name: str
    url: str
    size: int | None
    sha1: str | None = None
    sha256: str | None = None


def lookup(client: CachedClient, name: str, version: str, arch: str) -> PackageFile:
    """Return the .deb of one binary package version for an architecture.

    Architecture-independent packages are used when the package has no build
    for the requested architecture. The file is downloaded by its SHA-1, so the
    same name and version always give the same bytes.
    """
    url = (
        f"{SNAPSHOT}/mr/binary/{quote(name, safe='')}/{quote(version, safe='')}"
        "/binfiles?fileinfo=1"
    )
    try:
        body = client.get(url, _JSON)
    except NotFound as error:
        raise NotFound(
            f"snapshot.debian.org has no binary package {name} {version}"
        ) from error
    results, fileinfo = _listing(body, url)
    builds = [item for item in results if item["architecture"] == arch] or [
        item for item in results if item["architecture"] == "all"
    ]
    if not builds:
        available = ", ".join(sorted({item["architecture"] for item in results}))
        raise NotFound(
            f"{name} {version} has no {arch} build on snapshot.debian.org. "
            f"Architectures: {available or 'none'}"
        )
    choices = []
    for item in builds:
        for info in fileinfo.get(item["hash"], []):
            choices.append((str(info.get("first_seen", "")), item["hash"], info))
    if not choices:
        raise FetchError(f"{url} lists no file name for {name} {version}")
    _, digest, info = min(choices, key=lambda choice: choice[:2])
    return PackageFile(
        name=info["name"],
        url=f"{SNAPSHOT}/file/{digest}",
        size=info.get("size") if isinstance(info.get("size"), int) else None,
        sha1=digest,
    )


def _listing(
    body: bytes, url: str
) -> tuple[list[dict[str, str]], dict[str, list[dict[str, Any]]]]:
    try:
        data = json.loads(body)
    except (UnicodeDecodeError, ValueError) as error:
        raise FetchError(f"{url} did not return JSON: {error}") from error
    results = data.get("result") if isinstance(data, dict) else None
    fileinfo = data.get("fileinfo") if isinstance(data, dict) else None
    if not isinstance(results, list) or not isinstance(fileinfo, dict):
        raise FetchError(f"{url} did not return a binfiles listing")
    builds = []
    for item in results:
        if not (
            isinstance(item, dict)
            and isinstance(item.get("architecture"), str)
            and isinstance(item.get("hash"), str)
            and _SHA1.fullmatch(item["hash"])
        ):
            raise FetchError(f"{url} returned an invalid file entry")
        builds.append({"architecture": item["architecture"], "hash": item["hash"]})
    files: dict[str, list[dict[str, Any]]] = {}
    for digest, infos in fileinfo.items():
        if not isinstance(infos, list):
            raise FetchError(f"{url} returned invalid file information")
        files[digest] = [
            info
            for info in infos
            if isinstance(info, dict)
            and isinstance(info.get("name"), str)
            and _FILE_NAME.fullmatch(info["name"])
        ]
    return builds, files
