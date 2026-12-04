"""Read the PE fields used to address files and PDBs on a symbol server."""

import struct
import uuid
from dataclasses import dataclass
from typing import Any

_DEBUG_DIRECTORY = 6
_CODEVIEW = 2


class PeError(ValueError):
    """The bytes are not a PE image with the expected headers."""


@dataclass(frozen=True, slots=True)
class PdbReference:
    name: str
    guid: uuid.UUID
    age: int

    @property
    def key(self) -> str:
        """The symbol server directory for this PDB: GUID digits and age in hex."""
        return f"{self.guid.hex.upper()}{self.age:X}"


@dataclass(frozen=True, slots=True)
class PeImage:
    timestamp: int
    size_of_image: int
    pdb: PdbReference | None


def parse(data: bytes) -> PeImage:
    """Read the file header, optional header and CodeView debug record."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeError("missing MZ header")
    (offset,) = struct.unpack_from("<I", data, 0x3C)
    if data[offset : offset + 4] != b"PE\0\0":
        raise PeError("missing PE signature")
    sections, timestamp, optional_size = _unpack("<2xHI8xH2x", data, offset + 4)
    optional = offset + 24
    (magic,) = _unpack("<H", data, optional)
    if magic == 0x20B:
        directories = optional + 112
    elif magic == 0x10B:
        directories = optional + 96
    else:
        raise PeError(f"unknown optional header magic {magic:#x}")
    (size_of_image,) = _unpack("<I", data, optional + 56)
    (count,) = _unpack("<I", data, directories - 4)
    table = optional + optional_size
    section_rows = [
        _unpack("<8xIIII", data, table + index * 40) for index in range(sections)
    ]
    pdb = None
    if count > _DEBUG_DIRECTORY:
        rva, size = _unpack("<II", data, directories + _DEBUG_DIRECTORY * 8)
        start = _file_offset(section_rows, rva) if rva else None
        if start is not None:
            for index in range(size // 28):
                kind, _, pointer = _unpack("<12xII4xI", data, start + index * 28)
                if kind == _CODEVIEW:
                    pdb = _codeview(data, pointer)
                    if pdb is not None:
                        break
    return PeImage(timestamp, size_of_image, pdb)


def _codeview(data: bytes, pointer: int) -> PdbReference | None:
    if data[pointer : pointer + 4] != b"RSDS":
        return None
    raw_guid, age = _unpack("<16sI", data, pointer + 4)
    end = data.find(b"\0", pointer + 24)
    if end < 0:
        raise PeError("unterminated PDB path")
    try:
        path = data[pointer + 24 : end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise PeError("PDB path is not UTF-8") from error
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if not name or name in (".", ".."):
        raise PeError("empty PDB name")
    return PdbReference(name, uuid.UUID(bytes_le=raw_guid), age)


def _file_offset(sections: list[tuple[Any, ...]], rva: int) -> int | None:
    for virtual_size, virtual_address, raw_size, raw_pointer in sections:
        if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
            return int(raw_pointer + rva - virtual_address)
    return None


def _unpack(layout: str, data: bytes, offset: int) -> tuple[Any, ...]:
    try:
        return struct.unpack_from(layout, data, offset)
    except struct.error as error:
        raise PeError(f"truncated header at {offset:#x}") from error
