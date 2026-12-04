"""Read independent function labels from generated synthetic debug artifacts."""

import os
import re
import shutil
import struct
import subprocess
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import Section, SymbolTableSection

_ELF_CODE_FLAGS = SH_FLAGS.SHF_ALLOC | SH_FLAGS.SHF_EXECINSTR
_PE_EXECUTABLE = 0x20000000
_PUBLIC_RECORD = re.compile(
    r"^\s*[0-9]+ \| S_PUB32 \[size = [0-9]+\] `([^`\r\n]+)`[ \t]*\n"
    r"[ \t]*flags = ([^\r\n]+), addr = ([0-9]+):([0-9]+)[ \t]*$",
    re.MULTILINE,
)
_CodeLayout = list[tuple[str, int, int, bytes]]


@dataclass(frozen=True)
class _PeSection:
    name: str
    rva: int
    size: int
    code: bytes | None


def _elf_base(elf: ELFFile) -> int:
    first_load = next(elf.iter_segments(type="PT_LOAD"), None)
    if first_load is None:
        raise ValueError("Synthetic ELF has no loadable segment")
    return int(first_load["p_vaddr"])


def _elf_executable(section: Section) -> bool:
    return int(section["sh_flags"]) & _ELF_CODE_FLAGS == _ELF_CODE_FLAGS


def _elf_symbols(binary: Path) -> Iterator[tuple[str, int]]:
    try:
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            base = _elf_base(elf)
            table = elf.get_section_by_name(".symtab")
            if not isinstance(table, SymbolTableSection):
                raise ValueError(f"Synthetic debug ELF has no symbol table: {binary}")
            for symbol in table.iter_symbols():
                index = symbol["st_shndx"]
                if (
                    not isinstance(index, int)
                    or not 0 < index < elf.num_sections()
                    or symbol["st_info"]["type"] != "STT_FUNC"
                    or not symbol.name
                ):
                    continue
                section = elf.get_section(index)
                address = int(symbol["st_value"])
                start = int(section["sh_addr"])
                if (
                    _elf_executable(section)
                    and start <= address < start + int(section["sh_size"])
                    and address >= base
                ):
                    yield symbol.name, address - base
    except ELFError as error:
        raise ValueError(f"Invalid synthetic ELF: {binary}") from error


def _elf_code_layout(binary: Path) -> _CodeLayout:
    try:
        with binary.open("rb") as stream:
            elf = ELFFile(stream)
            base = _elf_base(elf)
            return sorted(
                (
                    section.name,
                    int(section["sh_addr"]) - base,
                    int(section["sh_size"]),
                    section.data(),
                )
                for section in elf.iter_sections()
                if _elf_executable(section)
            )
    except ELFError as error:
        raise ValueError(f"Invalid synthetic ELF: {binary}") from error


def _pe_sections(binary: Path) -> list[_PeSection]:
    image = binary.read_bytes()
    if len(image) < 64 or image[:2] != b"MZ":
        raise ValueError(f"Invalid synthetic PE header: {binary}")
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    if pe < 64 or pe + 24 > len(image) or image[pe : pe + 4] != b"PE\0\0":
        raise ValueError(f"Invalid synthetic PE signature: {binary}")
    machine, count = struct.unpack_from("<HH", image, pe + 4)
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    start = pe + 24 + optional_size
    if machine != 0x8664 or optional_size < 2 or start + 40 * count > len(image):
        raise ValueError(f"Invalid synthetic PE x64 section table: {binary}")
    if struct.unpack_from("<H", image, pe + 24)[0] != 0x20B:
        raise ValueError(f"Invalid synthetic PE32+ optional header: {binary}")

    sections = []
    for offset in range(start, start + 40 * count, 40):
        name = (
            image[offset : offset + 8].rstrip(b"\0").decode("ascii", errors="replace")
        )
        virtual_size, rva, raw_size, raw_start = struct.unpack_from(
            "<IIII", image, offset + 8
        )
        flags = struct.unpack_from("<I", image, offset + 36)[0]
        size = virtual_size or raw_size
        code = None
        if flags & _PE_EXECUTABLE:
            if raw_start + raw_size > len(image):
                raise ValueError(f"Truncated synthetic PE executable section: {binary}")
            code = image[raw_start : raw_start + min(size, raw_size)]
        sections.append(_PeSection(name, rva, size, code))
    return sections


def _pdb_publics(pdb: Path) -> str:
    if not pdb.is_file():
        raise ValueError(f"Missing synthetic debug PDB: {pdb}")
    tool = shutil.which(os.environ.get("PATCHLENS_LLVM_PDBUTIL") or "llvm-pdbutil")
    if tool is None:
        raise ValueError(
            "llvm-pdbutil is required to read synthetic PE labels. Set PATCHLENS_LLVM_PDBUTIL to its executable."
        )
    try:
        return subprocess.run(
            [tool, "dump", "-publics", str(pdb)],
            check=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        ).stdout
    except subprocess.TimeoutExpired as error:
        raise ValueError(f"llvm-pdbutil timed out reading {pdb}") from error
    except subprocess.CalledProcessError as error:
        raise ValueError(
            f"llvm-pdbutil failed reading {pdb} with status {error.returncode}"
        ) from error


def _pe_symbols(binary: Path) -> Iterator[tuple[str, int]]:
    sections = _pe_sections(binary)
    for name, flags, section_id, offset in _PUBLIC_RECORD.findall(
        _pdb_publics(binary.with_suffix(".pdb"))
    ):
        if "function" not in flags.split(", "):
            continue
        index, relative = int(section_id), int(offset)
        if not 0 < index <= len(sections):
            continue
        section = sections[index - 1]
        if section.code is not None and relative < section.size:
            yield name, section.rva + relative


def _one_to_one(records: Iterable[tuple[str, int]]) -> dict[str, int]:
    by_name: dict[str, set[int]] = {}
    for name, address in records:
        by_name.setdefault(name, set()).add(address)

    labels: dict[str, int] = {}
    addresses: set[int] = set()
    for name in sorted(by_name, key=lambda label: (label != "patchlens_case", label)):
        candidates = by_name[name]
        if len(candidates) != 1:
            continue
        address = next(iter(candidates))
        if address not in addresses:
            labels[name] = address
            addresses.add(address)
    return labels


def read_label_rvas(binary: Path, target: str) -> dict[str, int]:
    """Read unique executable function labels from a generated debug artifact."""
    if target == "pe-x64":
        return _one_to_one(_pe_symbols(binary))
    if target.startswith("elf-"):
        return _one_to_one(_elf_symbols(binary))
    raise ValueError(f"Unknown synthetic target: {target}")


def binary_code_layout_matches(debug: Path, selected: Path, target: str) -> bool:
    """Check that executable sections keep their RVAs and code bytes."""
    if target == "pe-x64":
        return _pe_code_layout(debug) == _pe_code_layout(selected)
    if target.startswith("elf-"):
        return _elf_code_layout(debug) == _elf_code_layout(selected)
    raise ValueError(f"Unknown synthetic target: {target}")


def _pe_code_layout(binary: Path) -> _CodeLayout:
    return sorted(
        (section.name, section.rva, section.size, section.code)
        for section in _pe_sections(binary)
        if section.code is not None
    )
