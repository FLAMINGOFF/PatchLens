"""Interfaces shared by PatchLens analysis backends."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from patchlens.backends._dwarf import DwarfFile as DwarfFile
from patchlens.backends._dwarf import find_local_dwarf
from patchlens.errors import PatchLensError

DEFAULT_ANALYSIS_TIMEOUT_S = 30 * 60


@dataclass(frozen=True)
class SymbolConfig:
    """Use embedded symbols and an optional directory of local debug files."""

    directory: Path | None = None
    enabled: bool = True

    def local_pdb(self, binary: Path) -> Path | None:
        """Find a same-stem PDB next to the binary or in the configured directory."""
        if not self.enabled:
            return None
        directory = self.directory if self.directory is not None else binary.parent
        candidate = directory / f"{binary.stem}.pdb"
        return candidate if candidate.is_file() else None

    def local_dwarf(self, binary: Path) -> DwarfFile | None:
        """Find a detached ELF debug file using only the configured local root."""
        if not self.enabled:
            return None
        directory = self.directory if self.directory is not None else binary.parent
        return find_local_dwarf(binary, directory)


class BackendError(PatchLensError):
    """An analysis backend failed to produce its requested output."""

    def __init__(self, message: str, *, exit_code: int = 3) -> None:
        super().__init__(message, exit_code=exit_code)


class Backend(Protocol):
    name: str

    def available(self) -> bool: ...

    def version(self) -> str: ...

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None: ...

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None: ...
