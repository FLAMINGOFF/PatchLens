"""Read the facts a BinExport import needs from the original binary."""

import io
import struct
from dataclasses import dataclass, field

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.die import DIE
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

_ELF_MACHINES = {
    "EM_X86_64": "x86_64",
    "EM_386": "x86",
    "EM_AARCH64": "aarch64",
    "EM_ARM": "arm",
    "EM_MIPS": "mips",
    "EM_PPC": "powerpc",
    "EM_PPC64": "powerpc",
    "EM_RISCV": "riscv",
}
_PE_MACHINES = {0x8664: "x86_64", 0x14C: "x86", 0xAA64: "aarch64", 0x1C4: "arm"}
_PE_EXECUTABLE = 0x20000000


@dataclass(frozen=True)
class BinaryLayout:
    """Header facts and file-backed code ranges of a PE or ELF image.

    Each segment is ``(rva, file_offset, size)`` for bytes present in the file.
    RVAs count from the first ELF load segment or from the PE image base, as
    the PatchLens benchmarks and Ghidra exports do.
    """

    format: str
    arch: str
    bits: int
    endian: str
    image_base: int
    segments: tuple[tuple[int, int, int], ...]
    exports: dict[int, str] = field(default_factory=dict)
    # Embedded DWARF. A PE's program database is a separate local file.
    has_debug_info: bool = False
    # Functions DWARF declares with external linkage. Ghidra marks them as
    # external entry points like the exports.
    external_functions: frozenset[int] = frozenset()


def read_layout(image: bytes) -> BinaryLayout | None:
    """Return the layout of an ELF or PE image, or None for other formats."""
    if image.startswith(b"\x7fELF"):
        return _elf(image)
    if image.startswith(b"MZ") and len(image) >= 64:
        return _pe(image)
    return None


def _elf(image: bytes) -> BinaryLayout:
    try:
        elf = ELFFile(io.BytesIO(image))
        loads = list(elf.iter_segments(type="PT_LOAD"))
        if not loads:
            raise ValueError("ELF has no loadable segment")
        base = int(loads[0]["p_vaddr"])
        segments = tuple(
            (int(load["p_vaddr"]) - base, int(load["p_offset"]), int(load["p_filesz"]))
            for load in loads
            if int(load["p_flags"]) & 1 and int(load["p_filesz"]) > 0
        )
        exports: dict[int, str] = {}
        table = elf.get_section_by_name(".dynsym")
        if isinstance(table, SymbolTableSection):
            for symbol in table.iter_symbols():
                if (
                    symbol.name
                    and symbol["st_info"]["type"] == "STT_FUNC"
                    and symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                    and symbol["st_shndx"] != "SHN_UNDEF"
                ):
                    exports.setdefault(int(symbol["st_value"]) - base, symbol.name)
        machine = str(elf["e_machine"])
        has_debug_info = elf.get_section_by_name(".debug_info") is not None
        return BinaryLayout(
            format="elf",
            arch=_ELF_MACHINES.get(machine, machine.removeprefix("EM_").lower()),
            bits=int(elf.elfclass),
            endian="le" if elf.little_endian else "be",
            image_base=base,
            segments=segments,
            exports=exports,
            has_debug_info=has_debug_info,
            external_functions=_dwarf_externals(elf, base)
            if has_debug_info
            else frozenset(),
        )
    except (ELFError, struct.error, KeyError) as error:
        raise ValueError(f"Invalid ELF image: {error}") from error


def _dwarf_externals(elf: ELFFile, base: int) -> frozenset[int]:
    """Return RVAs of DWARF function definitions with external linkage."""
    found: set[int] = set()
    try:
        for unit in elf.get_dwarf_info().iter_CUs():
            for die in unit.get_top_DIE().iter_children():
                if (
                    die.tag != "DW_TAG_subprogram"
                    or "DW_AT_low_pc" not in die.attributes
                ):
                    continue
                if _external(die):
                    found.add(int(die.attributes["DW_AT_low_pc"].value) - base)
    except (DWARFError, ELFError, struct.error, KeyError, ValueError):
        # Damaged debug information only loses the entry point marks.
        return frozenset()
    return frozenset(found)


def _external(die: DIE) -> bool:
    # A definition can inherit linkage from its declaration or abstract origin.
    for _ in range(4):
        if die.attributes.get("DW_AT_external") is not None:
            return bool(die.attributes["DW_AT_external"].value)
        for link in ("DW_AT_specification", "DW_AT_abstract_origin"):
            if link in die.attributes:
                die = die.get_DIE_from_attribute(link)
                break
        else:
            return False
    return False


def _pe(image: bytes) -> BinaryLayout | None:
    try:
        header = struct.unpack_from("<I", image, 0x3C)[0]
        if image[header : header + 4] != b"PE\0\0":
            return None
        machine, count = struct.unpack_from("<HH", image, header + 4)
        optional_size = struct.unpack_from("<H", image, header + 20)[0]
        optional = header + 24
        magic = struct.unpack_from("<H", image, optional)[0]
        if magic == 0x20B:
            bits, base = 64, struct.unpack_from("<Q", image, optional + 24)[0]
            directories = optional + 112
        elif magic == 0x10B:
            bits, base = 32, struct.unpack_from("<I", image, optional + 28)[0]
            directories = optional + 96
        else:
            raise ValueError("unknown optional header")
        sections = []
        start = optional + optional_size
        for offset in range(start, start + 40 * count, 40):
            virtual_size, rva, raw_size, raw_start = struct.unpack_from(
                "<IIII", image, offset + 8
            )
            flags = struct.unpack_from("<I", image, offset + 36)[0]
            sections.append((rva, virtual_size or raw_size, raw_start, raw_size, flags))
        segments = tuple(
            (rva, raw_start, min(size, raw_size))
            for rva, size, raw_start, raw_size, flags in sections
            if flags & _PE_EXECUTABLE and min(size, raw_size) > 0
        )
        export_rva = struct.unpack_from("<I", image, directories)[0]
        return BinaryLayout(
            format="pe",
            arch=_PE_MACHINES.get(machine, f"pe-{machine:#x}"),
            bits=bits,
            endian="le",
            image_base=base,
            segments=segments,
            exports=_pe_exports(image, sections, export_rva),
        )
    except struct.error as error:
        raise ValueError(f"Invalid PE image: {error}") from error


def _pe_exports(
    image: bytes, sections: list[tuple[int, int, int, int, int]], directory: int
) -> dict[int, str]:
    def offset(rva: int) -> int:
        for start, size, raw_start, raw_size, _ in sections:
            if start <= rva < start + max(size, raw_size) and rva - start < raw_size:
                return raw_start + rva - start
        raise struct.error(f"RVA {rva:#x} is not backed by the file")

    def text(rva: int) -> str:
        position = offset(rva)
        end = image.index(b"\0", position)
        return image[position:end].decode("ascii", errors="replace")

    if directory == 0:
        return {}
    table = offset(directory)
    names, functions, name_rvas, ordinals = struct.unpack_from(
        "<IIII", image, table + 24
    )
    exports: dict[int, str] = {}
    for index in range(names):
        name_rva = struct.unpack_from("<I", image, offset(name_rvas) + 4 * index)[0]
        ordinal = struct.unpack_from("<H", image, offset(ordinals) + 2 * index)[0]
        function = struct.unpack_from("<I", image, offset(functions) + 4 * ordinal)[0]
        exports.setdefault(function, text(name_rva))
    return exports


def code_bytes(image: bytes, layout: BinaryLayout, rva: int, size: int) -> bytes | None:
    """Return file bytes at an RVA inside an executable segment."""
    for start, file_offset, length in layout.segments:
        if start <= rva and rva + size <= start + length:
            position = file_offset + rva - start
            return image[position : position + size]
    return None
