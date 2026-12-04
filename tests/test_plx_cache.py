import json
import struct
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from patchlens.backends.base import BackendError, DwarfFile, SymbolConfig
from patchlens.plx.cache import export_cached, file_sha256


class FakeBackend:
    name = "fake"

    def __init__(self) -> None:
        self.release = "1"
        self.calls = 0
        self.fail = False

    def available(self) -> bool:
        return True

    def version(self) -> str:
        return self.release

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        self.calls += 1
        out_plx.write_text(f"fake export {self.calls}", encoding="utf-8")
        if self.fail:
            raise BackendError("Fake analysis failed")

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise NotImplementedError


def _write_metadata_elf(path: Path, sections: list[tuple[str, int, bytes]]) -> None:
    """Write only an ELF header and metadata sections, with no executable code."""
    names = b"\0" + b"".join(
        name.encode("ascii") + b"\0"
        for name in [".shstrtab", *(item[0] for item in sections)]
    )
    payload = bytearray(64)
    headers = bytearray(64)
    for name, kind, data in [(".shstrtab", 3, names), *sections]:
        headers.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                names.index(name.encode("ascii") + b"\0"),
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
        1,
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
    path.write_bytes(payload + headers)


def _build_id_note(build_id: bytes) -> tuple[str, int, bytes]:
    padding = b"\0" * (-len(build_id) % 4)
    return (
        ".note.gnu.build-id",
        7,
        struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id + padding,
    )


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    path = tmp_path / "synthetic.bin"
    path.write_bytes(b"generated test only")
    return path


def test_cache_uses_content_address_and_skips_the_backend(binary: Path) -> None:
    backend = FakeBackend()
    root = binary.parent / "cache"
    digest = file_sha256(binary)
    plx = export_cached(binary, root, backend)

    assert plx == root.resolve() / "plx" / digest[:2] / f"{digest}.plx"
    assert export_cached(binary, root, backend) == plx
    assert backend.calls == 1
    assert json.loads(plx.with_suffix(".json").read_text(encoding="utf-8")) == {
        "analysis_options": {},
        "backend": "fake",
        "backend_version": "1",
        "binary_sha256": digest,
        "symbols": {
            "directory": None,
            "enabled": True,
            "pdb_sha256": None,
            "dwarf_sha256": None,
            "dwarf_lookup_path": None,
        },
    }


def test_backend_options_and_binary_changes_invalidate(binary: Path) -> None:
    backend = FakeBackend()
    root = binary.parent / "cache"
    original = export_cached(binary, root, backend)
    backend.name = "other"
    assert export_cached(binary, root, backend) == original
    backend.release = "2"
    assert export_cached(binary, root, backend) == original
    options = {"feature_ids": False}
    assert export_cached(binary, root, backend, analysis_options=options) == original
    assert backend.calls == 4

    binary.write_bytes(b"changed generated test")
    assert export_cached(binary, root, backend, analysis_options=options) != original
    assert backend.calls == 5


def test_symbol_mode_and_local_symbol_contents_invalidate(binary: Path) -> None:
    backend = FakeBackend()
    root = binary.parent / "cache"
    plx = export_cached(binary, root, backend)
    pdb = binary.with_suffix(".pdb")
    pdb.write_bytes(b"generated symbol placeholder")
    assert export_cached(binary, root, backend) == plx
    pdb.write_bytes(b"different generated placeholder")
    assert export_cached(binary, root, backend) == plx
    assert backend.calls == 3

    disabled = SymbolConfig(enabled=False)
    assert export_cached(binary, root, backend, symbols=disabled) == plx
    pdb.unlink()
    assert export_cached(binary, root, backend, symbols=disabled) == plx
    assert backend.calls == 4

    symbols = SymbolConfig(directory=binary.parent / "symbols")
    assert export_cached(binary, root, backend, symbols=symbols) == plx
    assert backend.calls == 5


def test_local_debuglink_uses_exact_name_and_crc(tmp_path: Path) -> None:
    binary = tmp_path / "specimen.so"
    adjacent = tmp_path / ".debug"
    adjacent.mkdir()
    detached = adjacent / "specimen.debug"
    _write_metadata_elf(detached, [(".debug_info", 1, b"synthetic debug placeholder")])
    crc = zlib.crc32(detached.read_bytes())
    name = b"specimen.debug\0"
    section = name + b"\0" * (-len(name) % 4) + struct.pack("<I", crc)
    _write_metadata_elf(binary, [(".gnu_debuglink", 1, section)])

    (tmp_path / "specimen.debug").write_bytes(b"wrong CRC")
    lookup = Path(".debug/specimen.debug")
    symbols = SymbolConfig()
    assert symbols.local_dwarf(binary) == DwarfFile(
        detached.resolve(), lookup, "debuglink"
    )
    assert SymbolConfig(enabled=False).local_dwarf(binary) is None

    explicit = tmp_path / "symbols"
    explicit.mkdir()
    explicit_file = explicit / detached.name
    explicit_file.write_bytes(detached.read_bytes())
    assert SymbolConfig(directory=explicit).local_dwarf(binary) == DwarfFile(
        explicit_file.resolve(), lookup, "debuglink"
    )

    detached.write_bytes(b"now also the wrong CRC")
    assert symbols.local_dwarf(binary) is None


@pytest.mark.parametrize(
    "location", [".build-id/01/234567.debug", "01234567.debug", "01234567/debuginfo"]
)
def test_local_build_id_requires_a_matching_note_and_invalidates_cache(
    tmp_path: Path,
    location: str,
) -> None:
    binary = tmp_path / "specimen.so"
    build_id = bytes.fromhex("01234567")
    note = _build_id_note(build_id)
    _write_metadata_elf(binary, [note])
    lookup = Path(".build-id/01/234567.debug")
    symbols_dir = tmp_path / "symbols"
    detached = symbols_dir / location
    detached.parent.mkdir(parents=True)
    symbols = SymbolConfig(directory=symbols_dir)

    _write_metadata_elf(detached, [_build_id_note(bytes.fromhex("89abcdef"))])
    assert symbols.local_dwarf(binary) is None
    _write_metadata_elf(
        detached, [note, (".debug_info", 1, b"synthetic debug placeholder")]
    )
    assert symbols.local_dwarf(binary) == DwarfFile(
        detached.resolve(), lookup, "build-id"
    )

    backend = FakeBackend()
    cache_dir = tmp_path / "cache"
    path = export_cached(binary, cache_dir, backend, symbols=symbols)
    assert export_cached(binary, cache_dir, backend, symbols=symbols) == path
    assert backend.calls == 1

    with detached.open("ab") as stream:
        stream.write(b"changed debug content")
    assert export_cached(binary, cache_dir, backend, symbols=symbols) == path
    assert backend.calls == 2
    metadata = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert metadata["symbols"]["dwarf_sha256"] == file_sha256(detached)
    assert metadata["symbols"]["dwarf_lookup_path"] == lookup.as_posix()


def test_cache_failure_keeps_previous_export(binary: Path) -> None:
    backend = FakeBackend()
    root = binary.parent / "cache"
    plx = export_cached(binary, root, backend)
    contents = plx.read_bytes()
    sidecar = plx.with_suffix(".json")
    metadata = sidecar.read_bytes()
    backend.release = "2"
    backend.fail = True

    with pytest.raises(BackendError, match="Fake analysis failed"):
        export_cached(binary, root, backend)

    assert plx.read_bytes() == contents
    assert sidecar.read_bytes() == metadata
    assert not list(plx.parent.glob(".patchlens-export-*"))


def test_concurrent_requests_share_one_export(binary: Path) -> None:
    backend = FakeBackend()
    barrier = Barrier(2, timeout=5)

    def request() -> Path:
        barrier.wait()
        return export_cached(binary, binary.parent / "cache", backend)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(request)
        second = pool.submit(request)
        assert first.result(timeout=5) == second.result(timeout=5)
    assert backend.calls == 1
