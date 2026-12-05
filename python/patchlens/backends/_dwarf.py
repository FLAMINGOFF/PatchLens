"""Resolve local GNU detached debug files for ELF inputs."""

import os
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection
from elftools.elf.segments import NoteSegment


@dataclass(frozen=True)
class DwarfFile:
    path: Path
    lookup_path: Path
    kind: Literal["debuglink", "build-id"]


def _debuglink(elf: ELFFile) -> tuple[str, int] | None:
    link = elf.get_dwarf_link()
    if link is None:
        return None
    name = os.fsdecode(link["filename"])
    if name in ("", ".", "..") or any(char in name for char in "/\\:"):
        return None
    return (name, int(link["checksum"]))


def elf_build_id(elf: ELFFile) -> str | None:
    """Return the GNU build ID of an ELF file as lowercase hex, if it has one."""
    notes: list[NoteSection | NoteSegment] = []
    section = elf.get_section_by_name(".note.gnu.build-id")
    if isinstance(section, NoteSection):
        notes.append(section)
    notes.extend(
        segment
        for segment in elf.iter_segments(type="PT_NOTE")
        if isinstance(segment, NoteSegment)
    )
    for store in notes:
        for note in store.iter_notes():
            if note["n_name"] == "GNU" and note["n_type"] == "NT_GNU_BUILD_ID":
                value = note["n_descdata"]
                if isinstance(value, bytes) and value:
                    return value.hex()
    return None


def _matches_crc(path: Path, expected: int) -> bool:
    checksum = 0
    try:
        if not path.is_file():
            return False
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                checksum = zlib.crc32(chunk, checksum)
    except OSError:
        return False
    return checksum == expected


def _matches_build_id(path: Path, expected: str) -> bool:
    try:
        if not path.is_file():
            return False
        with path.open("rb") as stream:
            return elf_build_id(ELFFile(stream)) == expected
    except (ELFError, OSError):
        return False


def find_local_dwarf(binary: Path, directory: Path) -> DwarfFile | None:
    """Find a matching debuglink or build-ID file only in the given directory."""
    try:
        with binary.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                return None
            stream.seek(0)
            elf = ELFFile(stream)
            if elf.has_dwarf_info(strict=True):
                return None
            link = _debuglink(elf)
            build_id = elf_build_id(elf)
    except (ELFError, OSError):
        return None

    if link is not None:
        name, checksum = link
        lookup = Path(".debug") / name
        for candidate in (directory / name, directory / lookup):
            if _matches_crc(candidate, checksum):
                return DwarfFile(candidate.resolve(), lookup, "debuglink")

    if build_id is not None:
        lookup = Path(".build-id") / build_id[:2] / f"{build_id[2:]}.debug"
        for candidate in (
            directory / lookup,
            directory / f"{build_id}.debug",
            directory / build_id / "debuginfo",
        ):
            if _matches_build_id(candidate, build_id):
                return DwarfFile(candidate.resolve(), lookup, "build-id")
    return None
