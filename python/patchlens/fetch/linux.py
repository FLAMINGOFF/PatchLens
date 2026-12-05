"""Acquire a Linux package's ELF files before and after an update, with DWARF."""

import hashlib
import posixpath
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.fetch import deb, launchpad, nvd, snapshot
from patchlens.fetch._http import (
    CachedClient,
    CacheMiss,
    FetchError,
    NotFound,
    OfflineTransport,
    Transport,
)
from patchlens.fetch._output import (
    SCHEMA,
    FetchResult,
    publish,
    staging,
    write_manifest,
)

DISTROS = ("debian", "ubuntu")
DEBUGINFOD = {
    "debian": "https://debuginfod.debian.net",
    "ubuntu": "https://debuginfod.ubuntu.com",
}
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]+")
_VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]*")
_ARCH = re.compile(r"[a-z0-9][a-z0-9-]*")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_DEBUG_PATH = re.compile(r"usr/lib/debug/\.build-id/([0-9a-f]{2})/([0-9a-f]+)\.debug")
# Shared-library versions after ".so", as in libcurl.so.4.8.0.
_SO_VERSION = re.compile(r"(\.so)(?:\.[0-9]+)+$")

Lookup = Callable[[CachedClient, str, str, str], snapshot.PackageFile]
_ARCHIVES: dict[str, Lookup] = {
    "debian": snapshot.lookup,
    "ubuntu": launchpad.lookup,
}


@dataclass(frozen=True, slots=True)
class _Debug:
    body: bytes
    source: str
    url: str


@dataclass(slots=True)
class _Side:
    version: str
    package: snapshot.PackageFile
    package_sha256: str
    elves: dict[str, deb.ElfFile]
    debug: dict[str, _Debug] = field(default_factory=dict)
    debug_package: dict[str, Any] | None = None


def fetch_linux(
    package: str,
    old_version: str,
    new_version: str,
    out_dir: Path,
    *,
    cache_dir: Path,
    distro: str = "debian",
    arch: str = "amd64",
    files: Sequence[str] = (),
    cve: str | None = None,
    debuginfod: Sequence[str] | None = None,
    transport: Transport | None = None,
    refresh: bool = False,
) -> FetchResult:
    """Download two versions of a binary package, extract their ELF files and
    find detached DWARF for them, then write fetch.json.

    Debian packages come from snapshot.debian.org and Ubuntu packages from
    Launchpad. Debug files come from debuginfod, then from the matching
    -dbgsym package. `debuginfod` replaces the distribution's server list, and
    an empty list skips debuginfod.
    """
    if cve is not None:
        cve = cve.strip().upper()
    servers = _check(package, old_version, new_version, distro, arch, cve, debuginfod)
    client = CachedClient(cache_dir, transport, refresh=refresh)
    readers = (
        [client] if refresh else [CachedClient(cache_dir, OfflineTransport()), client]
    )
    lookup = _ARCHIVES[distro]
    wanted = tuple(item.strip().lstrip("/") for item in files if item.strip())

    sides: dict[str, _Side] = {}
    for side, version in (("old", old_version), ("new", new_version)):
        found = lookup(client, package, version, arch)
        body = client.get(found.url, sha256=found.sha256, sha1=found.sha1)
        try:
            elves = {item.path: item for item in deb.elf_files(body, _not_debug)}
        except deb.DebError as error:
            raise FetchError(f"{found.url} is not a Debian package: {error}") from error
        sides[side] = _Side(version, found, hashlib.sha256(body).hexdigest(), elves)
    pairs = _select(sides, package, wanted)
    for current in sides.values():
        needed = {
            item.build_id
            for item in current.elves.values()
            if item.build_id is not None and not item.dwarf
        }
        current.debug, current.debug_package = _find_debug(
            readers, lookup, servers, package, current.version, arch, needed
        )
    advisory = _advisory(client, cve) if cve is not None else None

    out_dir = out_dir.expanduser()
    with staging(out_dir) as stage:
        records = {side: _write_side(stage, side, sides[side]) for side in sides}
        data: dict[str, Any] = {
            "schema": SCHEMA,
            "patchlens_version": _core.version(),
            "source": "linux",
            "distro": distro,
            "package": package,
            "arch": arch,
            "cve": cve,
            "advisory": advisory,
            "old": _package_record(sides["old"]),
            "new": _package_record(sides["new"]),
            "files": [
                {
                    "path": new or old,
                    "old": records["old"][old] if old is not None else None,
                    "new": records["new"][new] if new is not None else None,
                }
                for old, new in pairs
            ],
        }
        write_manifest(stage, data)
        publish(stage, out_dir)
    return FetchResult(out_dir.resolve() / "fetch.json", data)


def _check(
    package: str,
    old_version: str,
    new_version: str,
    distro: str,
    arch: str,
    cve: str | None,
    debuginfod: Sequence[str] | None,
) -> tuple[str, ...]:
    def invalid(message: str) -> PatchLensError:
        return PatchLensError(message, exit_code=1)

    if distro not in DISTROS:
        raise invalid(
            f"Distribution must be one of {', '.join(DISTROS)}, got {distro!r}"
        )
    if not _PACKAGE.fullmatch(package):
        raise invalid(
            f"Expected a binary package name such as libcurl4, got {package!r}"
        )
    for version in (old_version, new_version):
        if not _VERSION.fullmatch(version):
            raise invalid(
                f"Expected a package version such as 7.88.1-10, got {version!r}"
            )
    if old_version == new_version:
        raise invalid("The old and new versions must differ")
    if not _ARCH.fullmatch(arch):
        raise invalid(f"Expected an architecture such as amd64 or arm64, got {arch!r}")
    if cve is not None and not _CVE.fullmatch(cve):
        raise invalid(f"Expected a CVE ID such as CVE-2023-38545, got {cve!r}")
    servers = (DEBUGINFOD[distro],) if debuginfod is None else tuple(debuginfod)
    for server in servers:
        parts = urlsplit(server)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise invalid(f"Expected a debuginfod server URL, got {server!r}")
    return tuple(server.rstrip("/") for server in servers)


def _not_debug(path: str) -> bool:
    # Debug files sit under .build-id directories in the output, so package
    # files there would collide with them.
    return not path.startswith("usr/lib/debug/") and ".build-id" not in path.split("/")


def _select(
    sides: dict[str, _Side], package: str, wanted: tuple[str, ...]
) -> list[tuple[str | None, str | None]]:
    """Pair the files of both versions and keep the pairs that were asked for.

    A name selects a file by package path or by file name. The whole pair is
    kept, so a library whose version suffix changed keeps its counterpart.
    """
    pairs = _pair(sorted(sides["old"].elves), sorted(sides["new"].elves))
    if not pairs:
        raise PatchLensError(
            f"{package} contains no ELF files in either version", exit_code=1
        )
    if not wanted:
        return pairs

    def selected(path: str | None) -> bool:
        return path is not None and (
            path in wanted or posixpath.basename(path) in wanted
        )

    every = sorted({path for pair in pairs for path in pair if path is not None})
    missing = [
        name
        for name in wanted
        if not any(path == name or posixpath.basename(path) == name for path in every)
    ]
    if missing:
        shown = ", ".join(every[:20]) + (", ..." if len(every) > 20 else "")
        raise PatchLensError(
            f"{package} has no ELF file {missing[0]!r}. ELF files: {shown}",
            exit_code=1,
        )
    pairs = [pair for pair in pairs if selected(pair[0]) or selected(pair[1])]
    for index, side in enumerate(("old", "new")):
        kept = {pair[index] for pair in pairs}
        sides[side].elves = {
            path: item for path, item in sides[side].elves.items() if path in kept
        }
    return pairs


def _find_debug(
    readers: list[CachedClient],
    lookup: Lookup,
    servers: tuple[str, ...],
    package: str,
    version: str,
    arch: str,
    needed: set[str],
) -> tuple[dict[str, _Debug], dict[str, Any] | None]:
    """Find debug files by build ID, using only cached responses first.

    A repeated fetch therefore needs no network access, whichever source
    answered the first time. Debug files that no source has are left out.
    """
    found: dict[str, _Debug] = {}
    record: dict[str, Any] | None = None
    failures: list[FetchError] = []
    for reader in readers:
        for build_id in sorted(needed - found.keys()):
            for server in servers:
                url = f"{server}/buildid/{build_id}/debuginfo"
                try:
                    body = reader.get(url)
                except CacheMiss:
                    continue
                except NotFound:
                    continue
                except FetchError as error:
                    failures.append(error)
                    continue
                if deb.describe_elf(body)[0] != build_id:
                    failures.append(
                        FetchError(f"{url} is not the debug file for {build_id}")
                    )
                    continue
                found[build_id] = _Debug(body, "debuginfod", url)
                break
        if not needed - found.keys():
            break
        try:
            dbgsym = lookup(reader, f"{package}-dbgsym", version, arch)
            body = reader.get(dbgsym.url, sha256=dbgsym.sha256, sha1=dbgsym.sha1)
            files = list(deb.elf_files(body, _debug_path))
        except CacheMiss:
            continue
        except NotFound:
            break
        except FetchError as error:
            failures.append(error)
            continue
        except deb.DebError as error:
            raise FetchError(
                f"{dbgsym.url} is not a Debian package: {error}"
            ) from error
        record = {
            "name": dbgsym.name,
            "sha256": hashlib.sha256(body).hexdigest(),
            "url": dbgsym.url,
        }
        for item in files:
            if item.build_id in needed and item.build_id not in found:
                found[item.build_id] = _Debug(item.body, "package", dbgsym.url)
        break
    if needed - found.keys() and failures:
        raise failures[0]
    return found, record


def _debug_path(path: str) -> bool:
    return _DEBUG_PATH.fullmatch(path) is not None


def _advisory(client: CachedClient, cve: str) -> dict[str, Any]:
    record = nvd.lookup(client, cve)
    return {
        "source": "nvd",
        "description": record.description,
        "impact": record.impact,
        "cwe": list(record.cwe),
        "component": record.component,
    }


def _write_side(stage: Path, side: str, current: _Side) -> dict[str, dict[str, Any]]:
    records: dict[str, dict[str, Any]] = {}
    for path, item in sorted(current.elves.items()):
        target = stage / side / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(item.body)
        debug = current.debug.get(item.build_id) if item.build_id else None
        debug_record = None
        if debug is not None and item.build_id is not None:
            # `diff --symbols auto` looks for .build-id beside the binary.
            relative = posixpath.join(
                posixpath.dirname(path),
                ".build-id",
                item.build_id[:2],
                f"{item.build_id[2:]}.debug",
            )
            (stage / side / relative).parent.mkdir(parents=True, exist_ok=True)
            (stage / side / relative).write_bytes(debug.body)
            debug_record = {
                "path": f"{side}/{relative}",
                "sha256": hashlib.sha256(debug.body).hexdigest(),
                "source": debug.source,
                "url": debug.url,
            }
        records[path] = {
            "path": f"{side}/{path}",
            "sha256": hashlib.sha256(item.body).hexdigest(),
            "build_id": item.build_id,
            "dwarf": "embedded"
            if item.dwarf
            else "separate"
            if debug_record is not None
            else "none",
            "debug": debug_record,
        }
    return records


def _package_record(current: _Side) -> dict[str, Any]:
    return {
        "version": current.version,
        "package": {
            "name": current.package.name,
            "sha256": current.package_sha256,
            "url": current.package.url,
        },
        "debug_package": current.debug_package,
    }


def _pair(old: list[str], new: list[str]) -> list[tuple[str | None, str | None]]:
    """Pair files by path, then by library name when only the version changed."""
    pairs: list[tuple[str | None, str | None]] = [
        (path, path) for path in sorted(set(old) & set(new))
    ]
    rest_old = [path for path in old if path not in new]
    rest_new = [path for path in new if path not in old]

    def key(path: str) -> tuple[str, str]:
        return posixpath.dirname(path), _SO_VERSION.sub(r"\1", posixpath.basename(path))

    def unique(paths: list[str]) -> dict[tuple[str, str], str]:
        keys = [key(path) for path in paths]
        return {
            item: path
            for item, path in zip(keys, paths, strict=True)
            if keys.count(item) == 1 and item[1].endswith(".so")
        }

    old_keys, new_keys = unique(rest_old), unique(rest_new)
    for item in sorted(old_keys.keys() & new_keys.keys()):
        pairs.append((old_keys[item], new_keys[item]))
        rest_old.remove(old_keys[item])
        rest_new.remove(new_keys[item])
    pairs.extend((path, None) for path in rest_old)
    pairs.extend((None, path) for path in rest_new)
    return sorted(pairs, key=lambda pair: pair[1] or pair[0] or "")
