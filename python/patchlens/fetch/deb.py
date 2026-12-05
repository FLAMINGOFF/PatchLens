"""Read the ELF files inside a Debian binary package (.deb or .ddeb)."""

import io
import posixpath
import tarfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import IO, Literal

import zstandard
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from patchlens.backends._dwarf import elf_build_id

_AR_MAGIC = b"!<arch>\n"
_ELF_MAGIC = b"\x7fELF"
_Mode = Literal["r|", "r|gz", "r|bz2", "r|xz"]
# Compressed data members that tarfile reads directly as a stream.
_TAR_MODES: dict[str, _Mode] = {
    "data.tar": "r|",
    "data.tar.gz": "r|gz",
    "data.tar.bz2": "r|bz2",
    "data.tar.xz": "r|xz",
}


class DebError(ValueError):
    """The package is not a readable Debian binary package."""


@dataclass(frozen=True, slots=True)
class ElfFile:
    """One regular ELF file from a package, by its path inside the package."""

    path: str
    body: bytes
    build_id: str | None
    dwarf: bool


def elf_files(
    body: bytes, select: Callable[[str], bool] = lambda path: True
) -> Iterator[ElfFile]:
    """Yield the selected regular ELF files of a package in archive order.

    Paths are relative, with `./` removed. Links, devices and paths that
    would leave the package root are skipped.
    """
    name, data = _data_member(body)
    with _open_data(name, data) as stream:
        try:
            with tarfile.open(fileobj=stream, mode=_mode(name)) as archive:
                for member in archive:
                    path = _relative(member.name)
                    if path is None or not member.isreg() or not select(path):
                        continue
                    handle = archive.extractfile(member)
                    if handle is None or handle.read(4) != _ELF_MAGIC:
                        continue
                    content = _ELF_MAGIC + handle.read()
                    yield _describe(path, content)
        except (tarfile.TarError, OSError, EOFError, zstandard.ZstdError) as error:
            raise DebError(f"cannot read {name}: {error}") from error


def describe_elf(body: bytes) -> tuple[str | None, bool]:
    """Return the GNU build ID and whether the ELF file carries DWARF."""
    try:
        elf = ELFFile(io.BytesIO(body))
        build_id = elf_build_id(elf)
        dwarf = bool(elf.has_dwarf_info(strict=True))
        # Debug file paths split the ID after its first byte.
        return (build_id if build_id and len(build_id) >= 4 else None), dwarf
    except (ELFError, OSError, ValueError, KeyError, IndexError):
        # pyelftools raises several exception types for damaged headers.
        return None, False


def _describe(path: str, body: bytes) -> ElfFile:
    build_id, dwarf = describe_elf(body)
    return ElfFile(path, body, build_id, dwarf)


def _data_member(body: bytes) -> tuple[str, bytes]:
    if not body.startswith(_AR_MAGIC):
        raise DebError("not an ar archive")
    offset = len(_AR_MAGIC)
    while offset + 60 <= len(body):
        header = body[offset : offset + 60]
        if header[58:60] != b"`\n":
            raise DebError("damaged ar member header")
        try:
            name = header[:16].decode("ascii").rstrip().removesuffix("/")
            size = int(header[48:58].decode("ascii").strip())
        except (UnicodeDecodeError, ValueError) as error:
            raise DebError("damaged ar member header") from error
        start = offset + 60
        if size < 0 or start + size > len(body):
            raise DebError(f"ar member {name!r} is truncated")
        if name.startswith("data.tar"):
            return name, body[start : start + size]
        # Members start on even offsets.
        offset = start + size + (size & 1)
    raise DebError("no data.tar member")


def _mode(name: str) -> _Mode:
    return "r|" if name == "data.tar.zst" else _TAR_MODES[name]


def _open_data(name: str, data: bytes) -> IO[bytes]:
    if name == "data.tar.zst":
        reader: IO[bytes] = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data))
        return reader
    if name not in _TAR_MODES:
        raise DebError(f"unsupported data member {name!r}")
    return io.BytesIO(data)


def _relative(name: str) -> str | None:
    if not name or "\\" in name or "\0" in name or name.startswith("/"):
        return None
    path = posixpath.normpath(name)
    if path in (".", "..") or path.startswith("../"):
        return None
    return path
