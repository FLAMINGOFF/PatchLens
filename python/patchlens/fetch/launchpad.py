"""Find Ubuntu binary packages by name and version through the Launchpad API."""

import json
import posixpath
import re
from typing import Any
from urllib.parse import unquote, urlencode, urlsplit

from patchlens.fetch._http import CachedClient, FetchError, NotFound
from patchlens.fetch.snapshot import PackageFile

# binaryFileUrls(include_meta=True) is only exported by the devel API version.
API = "https://api.launchpad.net/devel"
ARCHIVE = f"{API}/ubuntu/+archive/primary"
_JSON = {"Accept": "application/json"}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SHA1 = re.compile(r"[0-9a-f]{40}")


def lookup(client: CachedClient, name: str, version: str, arch: str) -> PackageFile:
    """Return the .deb or .ddeb of one Ubuntu binary package version.

    Launchpad lists one publication for each series, pocket and architecture.
    The newest publication for the architecture that still has files wins.
    Architecture-independent packages match any architecture.
    """
    query = urlencode(
        {
            "ws.op": "getPublishedBinaries",
            "binary_name": name,
            "version": version,
            "exact_match": "true",
            "order_by_date": "true",
            "ws.size": "300",
        }
    )
    url = f"{ARCHIVE}?{query}"
    entries = _object(client.get(url, _JSON), url).get("entries")
    if not isinstance(entries, list):
        raise FetchError(f"{url} did not return a publication list")
    ranked = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or (
            entry.get("binary_package_name"),
            entry.get("binary_package_version"),
        ) != (name, version):
            continue
        series = entry.get("distro_arch_series_link")
        tag = series.rstrip("/").rsplit("/", 1)[-1] if isinstance(series, str) else ""
        if tag == arch:
            ranked.append((0, index, entry))
        elif entry.get("architecture_specific") is False:
            ranked.append((1, index, entry))
    if not ranked:
        raise NotFound(
            f"Launchpad lists no {arch} build of {name} {version} in the Ubuntu archive"
        )
    for _, _, entry in sorted(ranked, key=lambda item: item[:2]):
        found = _package_file(client, entry, name)
        if found is not None:
            return found
    raise NotFound(f"Launchpad no longer has the files of {name} {version}")


def _package_file(
    client: CachedClient, entry: dict[str, Any], name: str
) -> PackageFile | None:
    link = entry.get("self_link")
    if not isinstance(link, str) or not link.startswith(f"{API}/"):
        raise FetchError(f"Launchpad returned an unexpected publication link {link!r}")
    url = f"{link}?{urlencode({'ws.op': 'binaryFileUrls', 'include_meta': 'true'})}"
    try:
        files = _parse(client.get(url, _JSON), url)
    except NotFound:
        return None
    if not isinstance(files, list):
        raise FetchError(f"{url} did not return a file list")
    suffix = ".ddeb" if name.endswith("-dbgsym") else ".deb"
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            raise FetchError(f"{url} returned an invalid file entry")
        parts = urlsplit(item["url"])
        file_name = posixpath.basename(unquote(parts.path))
        if parts.scheme != "https" or not file_name.endswith(suffix):
            continue
        sha256 = item.get("sha256")
        sha1 = item.get("sha1")
        if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
            raise FetchError(f"{url} gives no SHA-256 for {file_name}")
        size = item.get("size")
        return PackageFile(
            name=file_name,
            url=item["url"],
            size=size if isinstance(size, int) else None,
            sha1=sha1 if isinstance(sha1, str) and _SHA1.fullmatch(sha1) else None,
            sha256=sha256,
        )
    return None


def _parse(body: bytes, url: str) -> object:
    try:
        return json.loads(body)
    except (UnicodeDecodeError, ValueError) as error:
        raise FetchError(f"{url} did not return JSON: {error}") from error


def _object(body: bytes, url: str) -> dict[str, Any]:
    data = _parse(body, url)
    if not isinstance(data, dict):
        raise FetchError(f"{url} did not return a JSON object")
    return data
