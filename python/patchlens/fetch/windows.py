"""Acquire a Windows file before and after a security update, with its PDBs."""

import hashlib
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.fetch import msrc, pe, winbindex
from patchlens.fetch._http import CachedClient, FetchError, NotFound, Transport

SCHEMA = "patchlens.fetch/v1"
SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
ARCHES = tuple(winbindex.MACHINE_TYPES)
_SYMBOL_HEADERS = {"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"}
_OS_KEY = re.compile(r"(?:11-)?(?:[0-9]{2}H[12]|[0-9]{4})")


@dataclass(frozen=True, slots=True)
class FetchResult:
    """The written manifest and its decoded contents."""

    manifest: Path
    data: dict[str, Any]


def fetch_windows(
    cve: str,
    file_name: str,
    arch: str,
    out_dir: Path,
    *,
    cache_dir: Path,
    os_key: str | None = None,
    transport: Transport | None = None,
    refresh: bool = False,
) -> FetchResult:
    """Download both builds of a Windows file and their PDBs, then write fetch.json."""
    if arch not in ARCHES:
        raise PatchLensError(
            f"Architecture must be one of {', '.join(ARCHES)}, got {arch!r}",
            exit_code=1,
        )
    if os_key is not None and not _OS_KEY.fullmatch(os_key):
        raise PatchLensError(
            f"Windows release must look like 11-24H2 or 22H2, got {os_key!r}",
            exit_code=1,
        )
    client = CachedClient(cache_dir, transport, refresh=refresh)
    try:
        record = msrc.lookup(client, cve)
        index = winbindex.load_index(client, file_name)
    except ValueError as error:
        raise PatchLensError(str(error), exit_code=1) from error

    product = _choose_product(record, arch, os_key)
    available = winbindex.versions(index, product.os, arch)
    old, new = winbindex.select_pair(available, product.kbs)

    out_dir = out_dir.expanduser()
    sides = {}
    with tempfile.TemporaryDirectory(
        prefix=".patchlens-fetch-", dir=_parent(out_dir)
    ) as staging:
        stage = Path(staging)
        for name, version in (("old", old), ("new", new)):
            sides[name] = _download_side(client, stage / name, name, file_name, version)
        data: dict[str, Any] = {
            "schema": SCHEMA,
            "patchlens_version": _core.version(),
            "source": "windows",
            "cve": record.cve,
            "advisory": {
                "source": "msrc",
                "document": record.document,
                "title": record.title,
                "impact": record.impact,
                "impact_label": record.impact_label,
                "cwe": list(record.cwe),
                "component": record.component,
            },
            "file": file_name,
            "arch": arch,
            "os": product.os,
            "product": product.name,
            "kb": new.kb,
            "old": sides["old"],
            "new": sides["new"],
        }
        (stage / "fetch.json").write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        _publish(stage, out_dir)
    return FetchResult(out_dir.resolve() / "fetch.json", data)


def _choose_product(
    record: msrc.MsrcRecord, arch: str, os_key: str | None
) -> msrc.AffectedProduct:
    candidates = [item for item in record.products if item.arch == arch]
    if os_key is not None:
        chosen = [item for item in candidates if item.os == os_key]
        if not chosen:
            raise NotFound(
                f"{record.cve} has no update for Windows {os_key} on {arch}. "
                f"Affected releases: {', '.join(sorted({item.os for item in candidates})) or 'none'}"
            )
        return chosen[0]
    if not candidates:
        raise NotFound(f"{record.cve} lists no Windows client update for {arch}")
    # Default to the newest affected Windows 11 release, then Windows 10.
    return max(candidates, key=lambda item: _release_order(item.os))


def _release_order(os_key: str) -> tuple[int, int, int]:
    windows_11 = os_key.startswith("11-")
    version = os_key.removeprefix("11-")
    if "H" in version:
        year, half = version.split("H")
        return (int(windows_11), int(year), int(half))
    # Windows 10 releases before 20H2 use YYMM names.
    return (int(windows_11), int(version[:2]), int(version[2:]) // 6)


def _download_side(
    client: CachedClient,
    directory: Path,
    side: str,
    file_name: str,
    version: winbindex.FileVersion,
) -> dict[str, Any]:
    key = f"{version.timestamp:08X}{version.virtual_size:x}"
    url = f"{SYMBOL_SERVER}/{file_name}/{key}/{file_name}"
    body = client.get(url, _SYMBOL_HEADERS, sha256=version.sha256)
    try:
        image = pe.parse(body)
    except pe.PeError as error:
        raise FetchError(f"{url} is not a PE image: {error}") from error
    if (image.timestamp, image.size_of_image) != (
        version.timestamp,
        version.virtual_size,
    ):
        raise FetchError(f"{url} does not match its Winbindex timestamp and size")
    directory.mkdir(parents=True)
    (directory / file_name).write_bytes(body)
    result: dict[str, Any] = {
        "path": f"{side}/{file_name}",
        "sha256": version.sha256,
        "version": version.version,
        "kb": version.kb,
        "release_date": version.release_date,
        "url": url,
        "pdb": None,
    }
    if image.pdb is not None:
        pdb_url = f"{SYMBOL_SERVER}/{image.pdb.name}/{image.pdb.key}/{image.pdb.name}"
        pdb = client.get(pdb_url, _SYMBOL_HEADERS)
        if not pdb.startswith(b"Microsoft C/C++ MSF 7.00\r\n"):
            raise FetchError(f"{pdb_url} is not an MSF 7.0 PDB")
        # Name the PDB after the file so `diff --symbols auto` finds it beside it.
        local = f"{Path(file_name).stem}.pdb"
        if local.lower() == file_name.lower():
            raise FetchError(f"{file_name} cannot be stored beside its own PDB")
        (directory / local).write_bytes(pdb)
        result["pdb"] = {
            "path": f"{side}/{local}",
            "sha256": hashlib.sha256(pdb).hexdigest(),
            "name": image.pdb.name,
            "guid": str(image.pdb.guid).upper(),
            "age": image.pdb.age,
            "url": pdb_url,
        }
    return result


def _parent(out_dir: Path) -> Path:
    parent = out_dir.absolute().parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise PatchLensError(f"Cannot create {parent}: {error}", exit_code=2) from error
    return parent


def _publish(stage: Path, out_dir: Path) -> None:
    """Move finished files into the output directory, replacing an earlier fetch."""
    previous = (out_dir / "fetch.json").is_file()
    try:
        out_dir.mkdir(exist_ok=True)
        for name in ("old", "new"):
            target = out_dir / name
            if target.exists() or target.is_symlink():
                if not previous or target.is_symlink() or not target.is_dir():
                    raise PatchLensError(
                        f"{target} already exists and was not written by patchlens fetch",
                        exit_code=1,
                    )
                shutil.rmtree(target)
            os.replace(stage / name, target)
        os.replace(stage / "fetch.json", out_dir / "fetch.json")
    except OSError as error:
        raise PatchLensError(f"Cannot write {out_dir}: {error}", exit_code=2) from error
