import struct
import subprocess
from pathlib import Path

import pytest
from patchlens.bench._symbols import binary_code_layout_matches, read_label_rvas


def _write_elf(path: Path, text: bytes, data: bytes) -> None:
    """Build code-section metadata and a symbol table without running a compiler."""
    base = 0x400000
    text_address = base + 0x1000
    data_address = base + 0x2000
    strings = bytearray(b"\0")
    symbols = bytearray(24)
    for name, index, address in (
        ("alias", 2, text_address),
        ("patchlens_case", 2, text_address),
        ("helper", 2, text_address + 1),
        ("ambiguous", 2, text_address + 2),
        ("ambiguous", 2, text_address + 3),
        ("data", 3, data_address),
        ("undefined", 0, 0),
    ):
        symbols.extend(struct.pack("<IBBHQQ", len(strings), 0x12, 0, index, address, 1))
        strings.extend(name.encode("ascii") + b"\0")

    names = b"\0.shstrtab\0.text\0.data\0.strtab\0.symtab\0"
    payload = bytearray(64 + 56)
    headers = bytearray(64)
    for name, kind, flags, address, content in (
        (".shstrtab", 3, 0, 0, names),
        (".text", 1, 6, text_address, text),
        (".data", 1, 3, data_address, data),
        (".strtab", 3, 0, 0, strings),
        (".symtab", 2, 0, 0, symbols),
    ):
        is_symbols = name == ".symtab"
        headers.extend(
            struct.pack(
                "<IIQQQQIIQQ",
                names.index(name.encode("ascii") + b"\0"),
                kind,
                flags,
                address,
                len(payload),
                len(content),
                4 if is_symbols else 0,
                1 if is_symbols else 0,
                1,
                24 if is_symbols else 0,
            )
        )
        payload.extend(content)

    payload[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01",
        3,
        62,
        1,
        0,
        64,
        len(payload),
        0,
        64,
        56,
        1,
        64,
        6,
        1,
    )
    payload[64:120] = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, base, base, len(payload), len(payload), 0x1000
    )
    path.write_bytes(payload + headers)


def _write_pe(path: Path, text: bytes, data: bytes) -> None:
    image = bytearray(0x300)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", image, 0x84, 0x8664, 2)
    struct.pack_into("<H", image, 0x94, 0xF0)
    struct.pack_into("<H", image, 0x98, 0x20B)
    for index, (name, rva, raw, contents, flags) in enumerate(
        (
            (b".text", 0x1000, 0x220, text, 0x60000020),
            (b".data", 0x2000, 0x240, data, 0xC0000040),
        )
    ):
        offset = 0x188 + index * 40
        image[offset : offset + len(name)] = name
        struct.pack_into(
            "<IIII", image, offset + 8, len(contents), rva, len(contents), raw
        )
        struct.pack_into("<I", image, offset + 36, flags)
        image[raw : raw + len(contents)] = contents
    path.write_bytes(image)


def test_debug_elf_reads_unique_defined_executable_labels(tmp_path: Path) -> None:
    binary = tmp_path / "fixture.so"
    _write_elf(binary, b"code", b"data")

    assert read_label_rvas(binary, "elf-x86_64-gcc") == {
        "patchlens_case": 0x1000,
        "helper": 0x1001,
    }


def test_debug_pe_maps_pdb_section_and_decimal_offset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "fixture.dll"
    pdb = binary.with_suffix(".pdb")
    _write_pe(binary, b"synthetic code body", b"data")
    pdb.touch()
    monkeypatch.setenv("PATCHLENS_LLVM_PDBUTIL", "custom-pdbutil")
    monkeypatch.setattr("patchlens.bench._symbols.shutil.which", lambda tool: tool)
    dump = """
 72 | S_PUB32 [size = 32] `patchlens_case`
      flags = function, addr = 0001:0010
 104 | S_PUB32 [size = 32] `alias`
      flags = function, addr = 0001:0010
 136 | S_PUB32 [size = 32] `data`
      flags = none, addr = 0001:0001
 168 | S_PUB32 [size = 32] `not_code`
      flags = function, addr = 0002:0000
 200 | S_PUB32 [size = 32] `outside`
      flags = function, addr = 0001:0900
 232 | S_PUB32 [size = 32] `missing_section`
      flags = function, addr = 0003:0000
"""

    def run(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        assert command == ["custom-pdbutil", "dump", "-publics", str(pdb)]
        assert options["timeout"] == 30
        return subprocess.CompletedProcess(command, 0, dump, "")

    monkeypatch.setattr("patchlens.bench._symbols.subprocess.run", run)
    assert read_label_rvas(binary, "pe-x64") == {"patchlens_case": 0x100A}


@pytest.mark.parametrize("target", ["pe-x64", "elf-x86_64-gcc"])
def test_layout_comparison_uses_executable_sections(
    target: str, tmp_path: Path
) -> None:
    debug, selected = tmp_path / "debug", tmp_path / "selected"
    write = _write_pe if target == "pe-x64" else _write_elf
    write(debug, b"code", b"original data")
    write(selected, b"code", b"different data")
    assert binary_code_layout_matches(debug, selected, target)

    write(selected, b"edit", b"original data")
    assert not binary_code_layout_matches(debug, selected, target)
