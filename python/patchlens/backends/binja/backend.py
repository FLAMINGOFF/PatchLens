"""Run Binary Ninja structural export in a worker process.

The worker is a separate ``python -m`` process that loads Binary Ninja's
headless Python API, so that a crash or hang in the disassembler cannot take
PatchLens down. Binary Ninja exports disassembly and Medium Level IL
operation counts; PatchLens does not read its decompiler output.
"""

import sys
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.backends import _worker
from patchlens.backends.base import (
    DEFAULT_ANALYSIS_TIMEOUT_S,
    BackendError,
    SymbolConfig,
)
from patchlens.plx.cache import cache_metadata, export_cached, file_sha256

STRUCTURAL_EXPORT_REVISION = 1
EXPORT_WORKER = "patchlens.backends.binja.export"
# Starting Binary Ninja and checking its license.
_STARTUP_S = 120


def _cache_options() -> dict[str, int]:
    return {"structural_export_revision": STRUCTURAL_EXPORT_REVISION}


def _api_installed() -> bool:
    return find_spec("binaryninja") is not None


class BinjaBackend:
    """Binary Ninja client that caches PLX exports."""

    name = "binja"

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir.resolve()
        self._version: str | None = None

    def _command(self, *arguments: str) -> list[str]:
        return [sys.executable, "-m", EXPORT_WORKER, *arguments]

    def available(self) -> bool:
        if not _api_installed():
            return False
        try:
            self.version()
        except BackendError:
            return False
        return True

    def version(self) -> str:
        """Return the Binary Ninja core version, such as ``5.2.8722 Ultimate``."""
        if self._version is not None:
            return self._version
        if not _api_installed():
            raise BackendError(
                "Binary Ninja with a headless license is required; "
                "install its binaryninja Python API"
            )
        stdout = _worker.run(
            self._command("--version"), timeout_s=_STARTUP_S, label="Binary Ninja"
        )
        self._version = _worker.reported_version(stdout, "Binary Ninja")
        return self._version

    def export_cached(
        self,
        binary: Path,
        *,
        symbols: SymbolConfig = SymbolConfig(),
        timeout_s: int = DEFAULT_ANALYSIS_TIMEOUT_S,
        snapshot: Path | None = None,
    ) -> Path:
        return export_cached(
            binary,
            self.cache_dir,
            self,
            symbols=symbols,
            analysis_options=_cache_options(),
            timeout_s=timeout_s,
            snapshot=snapshot,
        )

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("Analysis timeout must be positive")
        if not self.available():
            raise BackendError("Binary Ninja with a headless license is required")
        binary = binary.resolve(strict=True)
        digest = file_sha256(binary)
        metadata = cache_metadata(binary, digest, self, symbols, _cache_options())
        out_plx = out_plx.absolute()
        out_plx.parent.mkdir(parents=True, exist_ok=True)
        arguments = [str(binary)]
        if not symbols.enabled:
            arguments.append("--no-symbols")
        elif symbols.directory is not None:
            arguments.extend(("--symbols", str(symbols.directory.resolve())))
        with TemporaryDirectory(dir=out_plx.parent, prefix=".plx-") as scratch:
            staged = Path(scratch) / "export.plx"
            _worker.run(
                self._command(*arguments, "--out", str(staged)),
                timeout_s=timeout_s,
                label="Binary Ninja analysis",
            )
            if not staged.is_file():
                raise BackendError("Binary Ninja did not produce a PLX file")
            if (
                file_sha256(binary) != digest
                or cache_metadata(binary, digest, self, symbols, _cache_options())
                != metadata
            ):
                raise BackendError("Binary Ninja inputs changed during export")
            staged.replace(out_plx)

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise BackendError(
            "The Binary Ninja backend exports no pseudocode; compare the assembly "
            "or use the Ghidra or IDA Pro backend",
            exit_code=3,
        )
