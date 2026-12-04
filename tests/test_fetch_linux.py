import bz2
import gzip
import hashlib
import io
import itertools
import json
import lzma
import shutil
import struct
import tarfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import pytest
import zstandard
from jsonschema import Draft202012Validator
from patchlens.advisory import load_advisory
from patchlens.backends.base import SymbolConfig
from patchlens.cli import app
from patchlens.errors import PatchLensError
from patchlens.fetch import FetchError, NotFound, deb, fetch_linux, launchpad, nvd
from patchlens.fetch._http import CachedClient
from patchlens.fetch.snapshot import SNAPSHOT
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
HTTP = ROOT / "testdata/fixtures/http"
SCHEMA = json.loads((ROOT / "schemas/fetch-v1.schema.json").read_text(encoding="utf-8"))
DEBIAN_DEBUGINFOD = "https://debuginfod.debian.net"
LIB = "usr/lib/x86_64-linux-gnu"


class Replay:
    """Serve bodies by URL and count the requests that reach it."""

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


def _elf(build_id: bytes | None, *, dwarf: bool = False, label: bytes = b"") -> bytes:
    """Build a 64-bit ELF header with metadata sections and no executable code."""
    sections: list[tuple[str, int, bytes]] = [(".comment", 1, b"synthetic " + label)]
    if build_id is not None:
        padding = b"\0" * (-len(build_id) % 4)
        note = struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id + padding
        sections.append((".note.gnu.build-id", 7, note))
    if dwarf:
        sections.append((".debug_info", 1, b"\0" * 16))
    names = b"\0" + b"".join(
        name.encode() + b"\0" for name in [".shstrtab", *(item[0] for item in sections)]
    )
    payload = bytearray(64)
    headers = bytearray(64)
    for name, kind, data in [(".shstrtab", 3, names), *sections]:
        headers.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                names.index(name.encode() + b"\0"),
                kind,
                0,
                0,
                len(payload),
                len(data),
                0,
                0,
                1,
                0,
            )
        )
        payload.extend(data)
    payload[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01",
        3,
        62,
        1,
        0,
        0,
        len(payload),
        0,
        64,
        0,
        0,
        64,
        len(sections) + 2,
        1,
    )
    return bytes(payload + headers)


def _tar(files: Mapping[str, bytes], links: Mapping[str, str] = {}) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as archive:
        directory = tarfile.TarInfo("./")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
        for name, target in links.items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return stream.getvalue()


def _zstd(data: bytes) -> bytes:
    return zstandard.ZstdCompressor().compress(data)


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


_COMPRESSORS: dict[str, Callable[[bytes], bytes]] = {
    "gz": _gzip,
    "bz2": bz2.compress,
    "xz": lzma.compress,
    "zst": _zstd,
}


def _deb(
    files: Mapping[str, bytes],
    *,
    links: Mapping[str, str] = {},
    compression: str = "xz",
    data_name: str | None = None,
) -> bytes:
    """Build a Debian binary package: an ar archive with a data.tar member."""
    members = [
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", lzma.compress(_tar({"./control": b"Package: test\n"}))),
        (
            data_name or f"data.tar.{compression}",
            _COMPRESSORS[compression](_tar(files, links)),
        ),
    ]
    body = bytearray(b"!<arch>\n")
    for name, data in members:
        body += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n".encode()
        body += data + (b"\n" if len(data) % 2 else b"")
    return bytes(body)


def _snapshot(
    responses: dict[str, bytes | Exception],
    name: str,
    version: str,
    body: bytes,
    arch: str = "amd64",
) -> str:
    """Add a binfiles listing in snapshot.debian.org's format and its file."""
    digest = hashlib.sha1(body).hexdigest()
    file_name = f"{name}_{version.split(':')[-1]}_{arch}.deb"
    listing = {
        "_comment": "foo",
        "binary": name,
        "binary_version": version,
        "result": [
            {"architecture": "arm64", "hash": "0" * 40},
            {"architecture": arch, "hash": digest},
        ],
        "fileinfo": {
            "0" * 40: [
                {
                    "archive_name": "debian",
                    "first_seen": "20250101T000000Z",
                    "name": f"{name}_{version}_arm64.deb",
                    "path": "/pool/main/f/foo",
                    "size": 1,
                }
            ],
            digest: [
                {
                    "archive_name": "debian-debug"
                    if name.endswith("-dbgsym")
                    else "debian",
                    "first_seen": "20250102T000000Z",
                    "name": file_name,
                    "path": "/pool/main/f/foo",
                    "size": len(body),
                }
            ],
        },
    }
    responses[_binfiles(name, version)] = json.dumps(listing).encode()
    responses[f"{SNAPSHOT}/file/{digest}"] = body
    return f"{SNAPSHOT}/file/{digest}"


def _binfiles(name: str, version: str) -> str:
    return f"{SNAPSHOT}/mr/binary/{name}/{quote(version, safe='')}/binfiles?fileinfo=1"


def _debuginfod(build_id: bytes) -> str:
    return f"{DEBIAN_DEBUGINFOD}/buildid/{build_id.hex()}/debuginfo"


OLD_LIB = bytes.fromhex("aa" * 20)
NEW_LIB = bytes.fromhex("bb" * 20)
HELPER = bytes.fromhex("cc" * 20)


def _debian_world() -> dict[str, bytes | Exception]:
    """Two libfoo1 versions where the library's version suffix changes.

    The old library's debug file comes from debuginfod and the new one's from
    the -dbgsym package. The tool keeps its DWARF, and the new helper has no
    debug file anywhere.
    """
    responses: dict[str, bytes | Exception] = {}
    _snapshot(
        responses,
        "libfoo1",
        "1.0-1",
        _deb(
            {
                f"./{LIB}/libfoo.so.1.0.0": _elf(OLD_LIB, label=b"old"),
                "./usr/bin/foo-tool": _elf(b"\x01\x02\x03\x04", dwarf=True),
                "./usr/share/doc/libfoo1/README": b"not an ELF file",
                "./usr/share/doc/libfoo1/fake.so": b"\x7fEL",
            },
            links={f"./{LIB}/libfoo.so.1": "libfoo.so.1.0.0"},
        ),
    )
    _snapshot(
        responses,
        "libfoo1",
        "1.0-1+deb12u1",
        _deb(
            {
                f"./{LIB}/libfoo.so.1.0.1": _elf(NEW_LIB, label=b"new"),
                "./usr/bin/foo-tool": _elf(b"\x01\x02\x03\x05", dwarf=True),
                "./usr/bin/new-helper": _elf(HELPER),
            },
            compression="gz",
        ),
    )
    responses[_debuginfod(OLD_LIB)] = _elf(OLD_LIB, dwarf=True, label=b"debug old")
    _snapshot(
        responses,
        "libfoo1-dbgsym",
        "1.0-1+deb12u1",
        _deb(
            {
                f"./usr/lib/debug/.build-id/bb/{'bb' * 19}.debug": _elf(
                    NEW_LIB, dwarf=True, label=b"debug new"
                ),
                "./usr/lib/debug/.build-id/dd/unrelated.debug": _elf(None),
            }
        ),
    )
    return responses


def _fetch(tmp_path: Path, replay: Replay, **options: Any) -> dict[str, Any]:
    result = fetch_linux(
        "libfoo1",
        "1.0-1",
        "1.0-1+deb12u1",
        tmp_path / "work",
        cache_dir=tmp_path / "cache",
        transport=replay,
        **options,
    )
    assert result.manifest == (tmp_path / "work/fetch.json").resolve()
    Draft202012Validator(SCHEMA).validate(result.data)
    assert json.loads(result.manifest.read_text(encoding="utf-8")) == result.data
    return result.data


def test_deb_reader_yields_regular_elf_files_for_each_compression() -> None:
    files = {
        "./usr/bin/tool": _elf(b"\x01\x02\x03\x04"),
        "./usr/share/doc/README": b"text",
        "../escape": _elf(None),
        "/absolute": _elf(None),
        "./usr/lib/a/../b/lib.so": _elf(None, dwarf=True),
    }
    for compression in _COMPRESSORS:
        package = _deb(files, links={"./usr/bin/link": "tool"}, compression=compression)
        found = list(deb.elf_files(package))
        assert [item.path for item in found] == ["usr/bin/tool", "usr/lib/b/lib.so"]
        assert found[0].build_id == "01020304" and not found[0].dwarf
        assert found[1].build_id is None and found[1].dwarf
    package = _deb(files)
    assert [item.path for item in deb.elf_files(package, lambda p: "lib" in p)] == [
        "usr/lib/b/lib.so"
    ]
    for body, message in (
        (b"PK\x03\x04", "not an ar archive"),
        (b"!<arch>\n" + b"x" * 60, "damaged"),
        (_deb(files, data_name="data.tar.lzma", compression="xz"), "unsupported"),
        (_deb(files, data_name="data.tar.gz", compression="xz"), "cannot read"),
        (_deb(files)[:-40], "truncated"),
        (b"!<arch>\n", "no data.tar"),
    ):
        with pytest.raises(deb.DebError, match=message):
            list(deb.elf_files(body))


def test_debian_fetch_writes_elves_debug_files_and_manifest_then_uses_the_cache(
    tmp_path: Path,
) -> None:
    replay = Replay(_debian_world())
    data = _fetch(tmp_path, replay)
    work = tmp_path / "work"

    assert (data["source"], data["distro"], data["package"], data["arch"]) == (
        "linux",
        "debian",
        "libfoo1",
        "amd64",
    )
    assert data["cve"] is None and data["advisory"] is None
    assert data["old"]["version"] == "1.0-1"
    assert data["old"]["package"]["name"] == "libfoo1_1.0-1_amd64.deb"
    assert data["old"]["debug_package"] is None
    assert data["new"]["debug_package"]["name"] == (
        "libfoo1-dbgsym_1.0-1+deb12u1_amd64.deb"
    )
    files = {item["path"]: item for item in data["files"]}
    # The library pairs across its version suffix; the helper is new.
    assert list(files) == [
        "usr/bin/foo-tool",
        "usr/bin/new-helper",
        f"{LIB}/libfoo.so.1.0.1",
    ]
    library = files[f"{LIB}/libfoo.so.1.0.1"]
    assert library["old"]["path"] == f"old/{LIB}/libfoo.so.1.0.0"
    assert library["old"]["build_id"] == OLD_LIB.hex()
    assert library["old"]["dwarf"] == "separate"
    assert library["old"]["debug"]["source"] == "debuginfod"
    assert library["new"]["debug"]["source"] == "package"
    assert library["new"]["debug"]["path"] == (
        f"new/{LIB}/.build-id/bb/{'bb' * 19}.debug"
    )
    assert files["usr/bin/foo-tool"]["old"]["dwarf"] == "embedded"
    assert files["usr/bin/foo-tool"]["old"]["debug"] is None
    assert files["usr/bin/new-helper"]["old"] is None
    assert files["usr/bin/new-helper"]["new"]["dwarf"] == "none"

    for item in data["files"]:
        for side in ("old", "new"):
            record = item[side]
            if record is None:
                continue
            binary = work / record["path"]
            assert hashlib.sha256(binary.read_bytes()).hexdigest() == record["sha256"]
            found = SymbolConfig().local_dwarf(binary)
            if record["debug"] is None:
                assert found is None
            else:
                debug = work / record["debug"]["path"]
                assert found is not None and found.path == debug.resolve()
                assert found.kind == "build-id"
                assert (
                    hashlib.sha256(debug.read_bytes()).hexdigest()
                    == (record["debug"]["sha256"])
                )
    assert not (work / f"old/{LIB}/libfoo.so.1").exists()
    assert not list(work.rglob("README"))

    # A repeated fetch is answered from the cache without network access,
    # including the debug files that came from different sources.
    calls = len(replay.calls)
    assert _fetch(tmp_path, replay) == data
    assert len(replay.calls) == calls
    # --refresh downloads everything again.
    _fetch(tmp_path, replay, refresh=True)
    assert len(replay.calls) > calls


def test_file_selection_debuginfod_choice_and_missing_debug(tmp_path: Path) -> None:
    responses = _debian_world()
    replay = Replay(responses)
    data = _fetch(tmp_path, replay, files=["/usr/bin/new-helper", "libfoo.so.1.0.0"])
    # The old library's name selects its renamed counterpart as well.
    assert [item["path"] for item in data["files"]] == [
        "usr/bin/new-helper",
        f"{LIB}/libfoo.so.1.0.1",
    ]
    assert data["files"][1]["old"]["path"] == f"old/{LIB}/libfoo.so.1.0.0"
    assert not (tmp_path / "work/new/usr/bin/foo-tool").exists()

    # Without debuginfod, the old library has no debug file and the old side
    # has no -dbgsym package, which is not an error.
    replay = Replay(responses)
    data = _fetch(tmp_path, replay, debuginfod=(), refresh=True)
    assert not any("debuginfod" in url for url in replay.calls)
    library = data["files"][-1]
    assert library["old"]["dwarf"] == "none" and library["old"]["debug"] is None
    assert library["new"]["dwarf"] == "separate"

    # A private server replaces the distribution's server.
    mirror = "http://debuginfod.example.test:8002"
    responses[f"{mirror}/buildid/{OLD_LIB.hex()}/debuginfo"] = responses.pop(
        _debuginfod(OLD_LIB)
    )
    data = _fetch(tmp_path, Replay(responses), debuginfod=[f"{mirror}/"], refresh=True)
    assert data["files"][-1]["old"]["debug"]["url"].startswith(mirror)

    # A debuginfod answer for another build ID is not used.
    responses[_debuginfod(OLD_LIB)] = _elf(NEW_LIB, dwarf=True)
    with pytest.raises(FetchError, match="is not the debug file"):
        _fetch(tmp_path, Replay(responses), refresh=True)


def _launchpad_world() -> dict[str, bytes | Exception]:
    """Ubuntu packages with zstd data members, published on Launchpad."""
    responses: dict[str, bytes | Exception] = {}
    publication = itertools.count(1)
    for version, build_id in (("1.0-1ubuntu1", OLD_LIB), ("1.0-1ubuntu1.1", NEW_LIB)):
        packages = {
            "libfoo1": _deb(
                {f"./{LIB}/libfoo.so.1.0.0": _elf(build_id)}, compression="zst"
            ),
            "libfoo1-dbgsym": _deb(
                {
                    f"./usr/lib/debug/.build-id/{build_id[:1].hex()}/"
                    f"{build_id[1:].hex()}.debug": _elf(build_id, dwarf=True)
                },
                compression="zst",
            ),
        }
        for name, body in packages.items():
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
            entries = [
                {
                    "binary_package_name": name,
                    "binary_package_version": version,
                    "architecture_specific": True,
                    "distro_arch_series_link": f"{launchpad.API}/ubuntu/{series}",
                    "self_link": f"{launchpad.ARCHIVE}/+binarypub/{next(publication)}",
                    "status": "Published",
                }
                for series in ("noble/arm64", "jammy/amd64", "noble/amd64")
            ]
            responses[f"{launchpad.ARCHIVE}?{query}"] = json.dumps(
                {"start": 0, "total_size": len(entries), "entries": entries}
            ).encode()
            suffix = "ddeb" if name.endswith("-dbgsym") else "deb"
            url = (
                f"https://launchpad.net/ubuntu/+archive/primary/+files/"
                f"{name}_{version}_amd64.{suffix}"
            )
            files_query = urlencode({"ws.op": "binaryFileUrls", "include_meta": "true"})
            # The jammy publication's files were removed, so noble is used.
            responses[f"{entries[1]['self_link']}?{files_query}"] = b"[]"
            responses[f"{entries[2]['self_link']}?{files_query}"] = json.dumps(
                [
                    {
                        "url": url,
                        "size": len(body),
                        "sha1": hashlib.sha1(body).hexdigest(),
                        "sha256": hashlib.sha256(body).hexdigest(),
                    }
                ]
            ).encode()
            responses[url] = body
    return responses


def test_ubuntu_fetch_uses_launchpad_and_ddebs(tmp_path: Path) -> None:
    replay = Replay(_launchpad_world())
    result = fetch_linux(
        "libfoo1",
        "1.0-1ubuntu1",
        "1.0-1ubuntu1.1",
        tmp_path / "work",
        cache_dir=tmp_path / "cache",
        distro="ubuntu",
        transport=replay,
    )
    Draft202012Validator(SCHEMA).validate(result.data)
    assert any(url.startswith("https://debuginfod.ubuntu.com/") for url in replay.calls)
    assert result.data["new"]["package"]["url"].endswith(
        "libfoo1_1.0-1ubuntu1.1_amd64.deb"
    )
    assert result.data["new"]["debug_package"]["name"] == (
        "libfoo1-dbgsym_1.0-1ubuntu1.1_amd64.ddeb"
    )
    (library,) = result.data["files"]
    for side in ("old", "new"):
        assert library[side]["debug"]["source"] == "package"
        binary = tmp_path / "work" / library[side]["path"]
        assert SymbolConfig().local_dwarf(binary) is not None


def test_launchpad_lookup_prefers_the_architecture_and_checks_its_answers(
    tmp_path: Path,
) -> None:
    responses = _launchpad_world()

    def lookup(arch: str) -> Any:
        client = CachedClient(tmp_path / "cache", Replay(responses), refresh=True)
        return launchpad.lookup(client, "libfoo1", "1.0-1ubuntu1", arch)

    found = lookup("amd64")
    assert found.name == "libfoo1_1.0-1ubuntu1_amd64.deb"
    assert found.url in responses and found.sha256 and found.sha1
    with pytest.raises(NotFound, match="no riscv64 build of libfoo1"):
        lookup("riscv64")

    listing = next(url for url in responses if "binary_name=libfoo1&" in url)
    entries = json.loads(responses[listing])["entries"]  # type: ignore[arg-type]
    # Architecture-independent publications match any architecture.
    for entry in entries:
        entry["architecture_specific"] = False
    responses[listing] = json.dumps({"entries": entries}).encode()
    assert lookup("riscv64").name == "libfoo1_1.0-1ubuntu1_amd64.deb"
    entries[0]["self_link"] = "https://evil.example/+binarypub/1"
    responses[listing] = json.dumps({"entries": entries}).encode()
    with pytest.raises(FetchError, match="unexpected publication link"):
        lookup("riscv64")
    responses[listing] = b"{}"
    with pytest.raises(FetchError, match="publication list"):
        lookup("amd64")


def test_network_failures_bad_downloads_and_missing_packages_exit_with_code_four(
    tmp_path: Path,
) -> None:
    world = _debian_world()
    listing = _binfiles("libfoo1", "1.0-1")
    package = next(url for url in world if url.startswith(f"{SNAPSHOT}/file/"))
    entry = b'{"result": [{"architecture": "amd64"}], "fileinfo": {}}'
    for responses, message in (
        ({**world, listing: FetchError("HTTP 503 from snapshot")}, "HTTP 503"),
        ({**world, listing: b"not json"}, "did not return JSON"),
        ({**world, listing: entry}, "invalid file entry"),
        (
            {key: value for key, value in world.items() if key != listing},
            "no binary package libfoo1 1.0-1",
        ),
        ({**world, package: b"!<arch>\nchanged"}, "does not match"),
        (
            {**world, _debuginfod(OLD_LIB): FetchError("debuginfod is down")},
            "debuginfod is down",
        ),
    ):
        with pytest.raises(FetchError, match=message) as caught:
            _fetch(tmp_path, Replay(responses), refresh=True)
        assert caught.value.exit_code == 4

    bad_package = {**world}
    digest = hashlib.sha1(b"!<arch>\n").hexdigest()
    bad_package[listing] = json.dumps(
        {
            "result": [{"architecture": "all", "hash": digest}],
            "fileinfo": {
                digest: [{"name": "libfoo1_1.0-1_all.deb", "first_seen": "x"}]
            },
        }
    ).encode()
    bad_package[f"{SNAPSHOT}/file/{digest}"] = b"!<arch>\n"
    with pytest.raises(FetchError, match="is not a Debian package"):
        _fetch(tmp_path, Replay(bad_package), refresh=True)
    with pytest.raises(NotFound, match="no riscv64 build.*Architectures: amd64, arm64"):
        _fetch(tmp_path, Replay(world), arch="riscv64", refresh=True)


def test_argument_errors_exit_with_code_one(tmp_path: Path) -> None:
    replay = Replay(_debian_world())
    for options, message in (
        ({"distro": "fedora"}, "Distribution must be one of"),
        ({"arch": "AMD64"}, "architecture"),
        ({"cve": "CVE-12"}, "CVE ID"),
        ({"debuginfod": ["ftp://example.test"]}, "debuginfod server URL"),
    ):
        with pytest.raises(PatchLensError, match=message) as caught:
            _fetch(tmp_path, replay, **options)
        assert caught.value.exit_code == 1
    for package, old, new, message in (
        ("Libfoo", "1.0-1", "1.0-2", "binary package name"),
        ("libfoo1", "v1", "1.0-2", "package version"),
        ("libfoo1", "1.0-1", "1.0-1", "must differ"),
    ):
        with pytest.raises(PatchLensError, match=message) as caught:
            fetch_linux(package, old, new, tmp_path / "x", cache_dir=tmp_path / "c")
        assert caught.value.exit_code == 1
    assert replay.calls == []

    with pytest.raises(PatchLensError, match="no ELF file 'missing.so'") as caught:
        _fetch(tmp_path, replay, files=["missing.so"])
    assert caught.value.exit_code == 1

    responses: dict[str, bytes | Exception] = {}
    for version in ("1.0-1", "1.0-2"):
        _snapshot(responses, "libfoo-doc", version, _deb({"./usr/share/doc/x": b"x"}))
    with pytest.raises(PatchLensError, match="contains no ELF files") as caught:
        fetch_linux(
            "libfoo-doc",
            "1.0-1",
            "1.0-2",
            tmp_path / "doc",
            cache_dir=tmp_path / "cache",
            transport=Replay(responses),
        )
    assert caught.value.exit_code == 1


def test_output_directory_keeps_unrelated_content(tmp_path: Path) -> None:
    for name in ("old", "new"):
        (tmp_path / "work" / name).mkdir(parents=True)
        (tmp_path / "work" / name / "notes.txt").write_text("mine", encoding="utf-8")
        with pytest.raises(PatchLensError, match="was not written by patchlens fetch"):
            _fetch(tmp_path, Replay(_debian_world()))
        # Neither directory is replaced when one of them is refused.
        assert sorted(path.name for path in (tmp_path / "work").iterdir()) == [name]
        assert (tmp_path / "work" / name / "notes.txt").read_text(
            encoding="utf-8"
        ) == "mine"
        shutil.rmtree(tmp_path / "work" / name)


def test_cve_advisory_is_recorded_and_the_manifest_works_as_an_advisory(
    tmp_path: Path,
) -> None:
    cve = "CVE-2099-0002"
    responses = _debian_world()
    responses[f"{nvd.API}?cveId={cve}"] = (HTTP / f"nvd/{cve}.json").read_bytes()
    data = _fetch(tmp_path, Replay(responses), cve=cve.lower())
    assert data["cve"] == cve
    assert data["advisory"]["source"] == "nvd"
    assert data["advisory"]["cwe"] == ["CWE-416"]
    assert data["advisory"]["impact"] == "eop"

    advisory = load_advisory(tmp_path / "work/fetch.json")
    assert advisory.id == cve and advisory.source == "nvd"
    assert advisory.description is not None and "smb2_open" in advisory.description
    assert advisory.files == ("foo-tool", "new-helper", "libfoo.so.1.0.1")


def test_cli_prints_the_manifest_path_json_and_missing_debug_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = Replay(_debian_world())
    monkeypatch.setattr(
        "patchlens.fetch._http.UrllibTransport.get",
        lambda self, url, headers: replay.get(url, headers),
    )
    command = [
        "--cache-dir",
        str(tmp_path / "cache"),
        "fetch",
        "linux",
        "--package",
        "libfoo1",
        "--old",
        "1.0-1",
        "--new",
        "1.0-1+deb12u1",
        "-o",
        str(tmp_path / "work"),
    ]
    runner = CliRunner()
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    manifest = (tmp_path / "work/fetch.json").resolve()
    assert result.stdout.strip() == str(manifest)
    assert "No debug information for new/usr/bin/new-helper" in result.stderr

    result = runner.invoke(app, ["--lang", "zh-CN", *command, "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["manifest"] == str(manifest)
    Draft202012Validator(SCHEMA).validate(payload)
    assert "未找到 new/usr/bin/new-helper 的调试信息" in result.stderr

    result = runner.invoke(app, ["-q", *command])
    assert result.exit_code == 0 and result.stderr == ""

    result = runner.invoke(
        app, [*command, "--file", "foo-tool", "--file", "new-helper"]
    )
    assert result.exit_code == 0, result.output
    manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
    assert [item["path"] for item in manifest_data["files"]] == [
        "usr/bin/foo-tool",
        "usr/bin/new-helper",
    ]

    result = runner.invoke(
        app, [*command, "--debuginfod", "https://a.test", "--no-debuginfod"]
    )
    assert result.exit_code == 1
    result = runner.invoke(app, [*command, "--distro", "arch"])
    assert result.exit_code == 1

    monkeypatch.setattr(
        "patchlens.fetch._http.UrllibTransport.get",
        lambda self, url, headers: Replay({}).get(url, headers),
    )
    result = runner.invoke(app, [*command, "--refresh"])
    assert result.exit_code == 4


@pytest.mark.network
@pytest.mark.parametrize(
    ("distro", "old", "new"),
    [
        # CVE-2023-38545 was fixed in bookworm by 7.88.1-10+deb12u4.
        ("debian", "7.88.1-10", "7.88.1-10+deb12u4"),
        # USN-6429-1 fixed it in jammy with 7.81.0-1ubuntu1.14.
        ("ubuntu", "7.81.0-1ubuntu1.13", "7.81.0-1ubuntu1.14"),
    ],
)
def test_real_linux_fetch(tmp_path: Path, distro: str, old: str, new: str) -> None:
    result = fetch_linux(
        "libcurl4",
        old,
        new,
        tmp_path / "out",
        cache_dir=tmp_path / "cache",
        distro=distro,
        cve="CVE-2023-38545",
    )
    Draft202012Validator(SCHEMA).validate(result.data)
    (library,) = [item for item in result.data["files"] if "libcurl.so" in item["path"]]
    for side in ("old", "new"):
        assert library[side]["dwarf"] == "separate"
        binary = tmp_path / "out" / library[side]["path"]
        assert SymbolConfig().local_dwarf(binary) is not None
