import gzip
import hashlib
import json
import struct
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.cli import app
from patchlens.errors import PatchLensError
from patchlens.fetch import (
    SYMBOL_SERVER,
    FetchError,
    fetch_windows,
    msrc,
    pe,
    winbindex,
)
from patchlens.fetch._http import NotFound
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
HTTP = ROOT / "testdata/fixtures/http"
SCHEMA = json.loads((ROOT / "schemas/fetch-v1.schema.json").read_text(encoding="utf-8"))
CVE = "CVE-2025-29824"
UPDATES = f"{msrc.API}/updates('{CVE}')"
CVRF = f"{msrc.API}/cvrf/2025-Apr"
INDEX = f"{winbindex.SOURCES[0]}/clfs.sys.json.gz"
MIRROR = f"{winbindex.SOURCES[1]}/clfs.sys.json.gz"


class Replay:
    """Serve recorded bodies by URL and count the requests that reach it."""

    def __init__(self, responses: Mapping[str, bytes | Exception]) -> None:
        self.responses = dict(responses)
        self.calls: list[str] = []

    def get(self, url: str, headers: Mapping[str, str]) -> bytes:
        self.calls.append(url)
        response = self.responses.get(url)
        if response is None:
            raise NotFound(f"Not found: {url}")
        if isinstance(response, Exception):
            raise response
        return response


def _pe(
    timestamp: int, size_of_image: int, pdb: str, guid: uuid.UUID, age: int
) -> bytes:
    """Build a small PE32+ image with one section holding a CodeView record."""
    header = bytearray(0x400)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x84, 0x8664, 1, timestamp, 0, 0, 240, 0x22)
    optional = 0x98
    struct.pack_into("<H", header, optional, 0x20B)
    struct.pack_into("<I", header, optional + 56, size_of_image)
    struct.pack_into("<I", header, optional + 108, 16)
    struct.pack_into("<II", header, optional + 112 + 6 * 8, 0x1000, 28)
    section = optional + 240
    header[section : section + 8] = b".rdata\0\0"
    record = b"RSDS" + guid.bytes_le + struct.pack("<I", age) + pdb.encode() + b"\0"
    body = bytearray(0x200)
    struct.pack_into("<12xII4xI", body, 0, 2, len(record), 0x400 + 28)
    body[28 : 28 + len(record)] = record
    struct.pack_into("<IIII", header, section + 8, 0x1000, 0x1000, len(body), 0x400)
    return bytes(header + body)


def _msf(label: str) -> bytes:
    return b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + label.encode()


def _recorded() -> dict[str, bytes]:
    return {
        UPDATES: (HTTP / f"msrc/updates-{CVE}.json").read_bytes(),
        CVRF: (HTTP / "msrc/cvrf-2025-Apr.json").read_bytes(),
    }


def _synthetic_world() -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Recorded MSRC data plus a Winbindex index that points at synthetic images."""
    responses = _recorded()
    guids = {"old": uuid.UUID(int=1), "new": uuid.UUID(int=2)}
    images = {
        "old": _pe(0x1111, 0x86000, "clfs.pdb", guids["old"], 1),
        # A CodeView name that differs from the file name, as with ntkrnlmp.pdb.
        "new": _pe(0x2222, 0x86000, "clfsdrv.pdb", guids["new"], 2),
        "arm64": _pe(0x3333, 0x90000, "clfs.pdb", uuid.UUID(int=3), 1),
    }
    index: dict[str, Any] = {}
    for side, kb, date, machine, os_key in (
        ("old", "KB5053656", "2025-03-27", 0x8664, "11-24H2"),
        ("new", "KB5055523", "2025-04-08", 0x8664, "11-24H2"),
        ("arm64", "KB5055523", "2025-04-08", 0xAA64, "11-24H2"),
    ):
        image = pe.parse(images[side])
        digest = hashlib.sha256(images[side]).hexdigest()
        index[digest] = {
            "fileInfo": {
                "machineType": machine,
                "timestamp": image.timestamp,
                "virtualSize": image.size_of_image,
                "size": len(images[side]),
                "version": f"10.0.26100.{len(index)} (WinBuild.160101.0800)",
            },
            "windowsVersions": {
                os_key: {
                    kb: {"updateInfo": {"releaseDate": date, "releaseVersion": "x"}}
                }
            },
        }
        key = f"{image.timestamp:08X}{image.size_of_image:x}"
        responses[f"{SYMBOL_SERVER}/clfs.sys/{key}/clfs.sys"] = images[side]
        assert image.pdb is not None
        name = image.pdb.name
        responses[f"{SYMBOL_SERVER}/{name}/{image.pdb.key}/{name}"] = _msf(side)
    responses[MIRROR] = gzip.compress(json.dumps(index).encode())
    return responses, images


def test_pe_reader_finds_codeview_pdb_reference() -> None:
    guid = uuid.UUID("12345678-9abc-def0-1122-334455667788")
    image = pe.parse(_pe(0x5F00AA11, 0x86000, "C:\\build\\clfs.pdb", guid, 3))
    assert (image.timestamp, image.size_of_image) == (0x5F00AA11, 0x86000)
    assert image.pdb is not None
    assert image.pdb.name == "clfs.pdb"
    assert image.pdb.key == "123456789ABCDEF0112233445566778" + "83"
    with pytest.raises(pe.PeError):
        pe.parse(b"MZ" + b"\0" * 10)


def test_msrc_document_gives_title_impact_cwe_component_and_updates() -> None:
    record = msrc.parse_document(
        json.loads((HTTP / "msrc/cvrf-2025-Apr.json").read_text()), CVE, "2025-Apr"
    )
    assert record is not None
    assert record.title == (
        "Windows Common Log File System Driver Elevation of Privilege Vulnerability"
    )
    assert (record.impact, record.impact_label) == ("eop", "Elevation of Privilege")
    assert record.cwe == ("CWE-416",)
    assert record.component == "Windows Common Log File System Driver"
    assert [(item.os, item.arch, item.kbs) for item in record.products] == [
        ("22H2", "x64", ("KB5055518",)),
        ("11-23H2", "x64", ("KB5055528",)),
        ("11-22H2", "x64", ("KB5055528",)),
        ("11-24H2", "arm64", ("KB5055523",)),
        ("11-24H2", "x64", ("KB5055523",)),
    ]
    assert msrc.parse_document({"Vulnerability": []}, CVE, "2025-Apr") is None


def test_recorded_winbindex_data_selects_the_fix_and_the_previous_build() -> None:
    index = json.loads((HTTP / "winbindex/clfs.sys.excerpt.json").read_text())
    builds = winbindex.versions(index, "11-24H2", "x64")
    assert [(item.kb, item.version) for item in builds] == [
        ("KB5051987", "10.0.26100.3037"),
        ("KB5053656", "10.0.26100.3624"),
        ("KB5055523", "10.0.26100.3775"),
    ]
    old, new = winbindex.select_pair(builds, ("KB5055523",))
    assert (old.kb, old.release_date, new.kb) == (
        "KB5053656",
        "2025-03-27",
        "KB5055523",
    )
    assert new.sha256.startswith("1236ade15a1d")
    # Updates filed under 22H2 also serve 23H2.
    shared = winbindex.versions(index, "11-23H2", "x64")
    assert [item.kb for item in shared] == ["KB5053657", "KB5055528"]
    assert winbindex.versions(index, "11-24H2", "arm64") == []
    with pytest.raises(NotFound):
        winbindex.select_pair(builds, ("KB5099999",))


def test_fetch_writes_both_builds_pdbs_and_manifest_then_reuses_the_cache(
    tmp_path: Path,
) -> None:
    responses, images = _synthetic_world()
    replay = Replay(responses)
    out = tmp_path / "out"
    result = fetch_windows(
        CVE, "clfs.sys", "x64", out, cache_dir=tmp_path / "cache", transport=replay
    )
    Draft202012Validator.check_schema(SCHEMA)
    Draft202012Validator(SCHEMA).validate(result.data)
    manifest = json.loads((out / "fetch.json").read_text(encoding="utf-8"))
    assert manifest == result.data
    assert result.manifest == (out / "fetch.json").resolve()
    assert (manifest["os"], manifest["kb"], manifest["product"]) == (
        "11-24H2",
        "KB5055523",
        "Windows 11 Version 24H2 for x64-based Systems",
    )
    assert manifest["advisory"] == {
        "source": "msrc",
        "document": "2025-Apr",
        "title": "Windows Common Log File System Driver Elevation of Privilege Vulnerability",
        "impact": "eop",
        "impact_label": "Elevation of Privilege",
        "cwe": ["CWE-416"],
        "component": "Windows Common Log File System Driver",
    }
    for side in ("old", "new"):
        entry = manifest[side]
        assert (out / entry["path"]).read_bytes() == images[side]
        assert entry["sha256"] == hashlib.sha256(images[side]).hexdigest()
        assert (out / entry["pdb"]["path"]).read_bytes() == _msf(side)
        assert entry["pdb"]["sha256"] == hashlib.sha256(_msf(side)).hexdigest()
    assert manifest["old"]["kb"] == "KB5053656"
    assert manifest["new"]["pdb"]["guid"] == "00000000-0000-0000-0000-000000000002"
    # Each PDB sits beside its file under the file's stem for `diff --symbols auto`.
    assert (manifest["new"]["pdb"]["name"], manifest["new"]["pdb"]["path"]) == (
        "clfsdrv.pdb",
        "new/clfs.pdb",
    )
    # The site failed, so the index came from the mirror.
    assert INDEX in replay.calls and MIRROR in replay.calls

    # The same request is answered from the cache without any network access.
    offline = Replay({})
    again = fetch_windows(
        CVE, "clfs.sys", "x64", out, cache_dir=tmp_path / "cache", transport=offline
    )
    assert offline.calls == []
    assert again.data == result.data

    # ARM64 uses its own build and has no earlier build in this index.
    with pytest.raises(NotFound, match="no build before"):
        fetch_windows(
            CVE,
            "clfs.sys",
            "arm64",
            tmp_path / "arm",
            cache_dir=tmp_path / "cache",
            transport=offline,
        )


def test_network_failure_and_bad_downloads_exit_with_code_four(tmp_path: Path) -> None:
    responses, _ = _synthetic_world()
    broken: dict[str, bytes | Exception] = dict(responses)
    broken[UPDATES] = FetchError("Could not reach api.msrc.microsoft.com")
    with pytest.raises(FetchError) as failure:
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            tmp_path / "a",
            cache_dir=tmp_path / "c1",
            transport=Replay(broken),
        )
    assert failure.value.exit_code == 4
    assert not (tmp_path / "a").exists()

    # Neither Winbindex source has the file, or neither can be reached.
    missing = {url: body for url, body in responses.items() if url != MIRROR}
    with pytest.raises(NotFound, match="Winbindex has no entry for clfs.sys") as gone:
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            tmp_path / "a",
            cache_dir=tmp_path / "c1",
            transport=Replay(missing),
        )
    assert gone.value.exit_code == 4
    offline: dict[str, bytes | Exception] = dict(missing)
    offline[INDEX] = FetchError("Could not reach winbindex.m417z.com")
    offline[MIRROR] = FetchError("HTTP 503 from raw.githubusercontent.com")
    with pytest.raises(FetchError, match="winbindex.m417z.com.*HTTP 503") as down:
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            tmp_path / "a",
            cache_dir=tmp_path / "c1",
            transport=Replay(offline),
        )
    assert down.value.exit_code == 4
    assert not (tmp_path / "a").exists()

    tampered = dict(responses)
    url = next(key for key in responses if key.endswith("/clfs.sys") and "2222" in key)
    tampered[url] = responses[url] + b"\0"
    with pytest.raises(FetchError, match="does not match"):
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            tmp_path / "b",
            cache_dir=tmp_path / "c2",
            transport=Replay(tampered),
        )
    # A rejected download is not cached.
    assert not any((tmp_path / "c2" / "fetch" / "http").glob("*")) or all(
        path.read_bytes() != tampered[url]
        for path in (tmp_path / "c2" / "fetch" / "http").iterdir()
    )


def test_release_choice_and_argument_errors(tmp_path: Path) -> None:
    responses, _ = _synthetic_world()
    with pytest.raises(
        NotFound, match="Affected releases: 11-22H2, 11-23H2, 11-24H2, 22H2"
    ):
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            tmp_path / "o",
            cache_dir=tmp_path / "c",
            os_key="21H2",
            transport=Replay(responses),
        )
    cases: tuple[tuple[str, str, str, str | None, str], ...] = (
        (CVE, "clfs.sys", "mips", None, "Architecture"),
        (CVE, "clfs.sys", "x64", "Windows 11", "Windows release"),
        ("CVE-25-1", "clfs.sys", "x64", None, "Expected a CVE ID"),
        (CVE, "../clfs.sys", "x64", None, "plain file name"),
    )
    for cve, file_name, arch, os_key, message in cases:
        with pytest.raises(PatchLensError, match=message) as failure:
            fetch_windows(
                cve,
                file_name,
                arch,
                tmp_path / "o",
                cache_dir=tmp_path / "c",
                os_key=os_key,
                transport=Replay(responses),
            )
        assert failure.value.exit_code == 1


def test_output_directory_keeps_unrelated_content(tmp_path: Path) -> None:
    responses, _ = _synthetic_world()
    out = tmp_path / "out"
    (out / "old").mkdir(parents=True)
    (out / "old" / "keep.txt").write_text("mine")
    with pytest.raises(PatchLensError, match="was not written by patchlens fetch"):
        fetch_windows(
            CVE,
            "clfs.sys",
            "x64",
            out,
            cache_dir=tmp_path / "c",
            transport=Replay(responses),
        )
    assert (out / "old" / "keep.txt").read_text() == "mine"


def test_cli_prints_manifest_path_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    responses, _ = _synthetic_world()
    monkeypatch.setattr(
        "patchlens.fetch._http.UrllibTransport.get",
        lambda self, url, headers: Replay(responses).get(url, headers),
    )
    out = tmp_path / "out"
    base = ["--cache-dir", str(tmp_path / "cache")]
    command = ["fetch", "windows", "--cve", CVE, "--file", "clfs.sys", "-o", str(out)]
    result = CliRunner().invoke(app, [*base, *command])
    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == str((out / "fetch.json").resolve())

    result = CliRunner().invoke(app, [*base, "--json", *command])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    Draft202012Validator(SCHEMA).validate(payload)
    assert payload["manifest"] == str((out / "fetch.json").resolve())

    monkeypatch.setattr(
        "patchlens.fetch._http.UrllibTransport.get",
        lambda self, url, headers: Replay({}).get(url, headers),
    )
    result = CliRunner().invoke(
        app, ["--cache-dir", str(tmp_path / "empty"), *command, "--refresh"]
    )
    assert result.exit_code == 4


@pytest.mark.network
def test_real_windows_fetch(tmp_path: Path) -> None:
    result = fetch_windows(
        CVE, "clfs.sys", "x64", tmp_path / "out", cache_dir=tmp_path / "cache"
    )
    Draft202012Validator(SCHEMA).validate(result.data)
    assert result.data["advisory"]["cwe"] == ["CWE-416"]
    assert result.data["new"]["kb"] == "KB5055523"
    for side in ("old", "new"):
        assert result.data[side]["pdb"] is not None
