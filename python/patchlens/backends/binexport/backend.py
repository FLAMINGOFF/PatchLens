"""Cache PLX imports of BinExport2 files written by other disassemblers."""

from pathlib import Path

from patchlens import _core
from patchlens.backends.base import (
    DEFAULT_ANALYSIS_TIMEOUT_S,
    BackendError,
    SymbolConfig,
)
from patchlens.backends.binexport._import import (
    STRUCTURAL_IMPORT_REVISION,
    BinExportInputError,
    import_binexport,
)
from patchlens.backends.binexport._proto import BinExportFormatError, parse_binexport
from patchlens.errors import PatchLensError
from patchlens.plx.cache import export_cached, file_sha256

SUFFIX = ".BinExport"


def is_binexport(path: Path) -> bool:
    """Recognize a BinExport2 file by the suffix its exporters write."""
    return path.suffix.lower() == SUFFIX.lower()


def sidecar(binary: Path) -> Path | None:
    """Find ``<name>.BinExport`` or ``<stem>.BinExport`` next to a binary."""
    for candidate in (
        binary.with_name(binary.name + SUFFIX),
        binary.with_name(binary.stem + SUFFIX),
    ):
        if candidate.is_file():
            return candidate
    return None


def original_binary(source: Path) -> Path | None:
    """Find the exported binary next to a BinExport file by name and SHA-256."""
    try:
        meta = parse_binexport(source.read_bytes()).meta
    except (OSError, BinExportFormatError):
        return None
    names = [meta.executable_name, source.stem]
    for name in dict.fromkeys(name for name in names if name):
        candidate = source.with_name(Path(name).name)
        if candidate == source or not candidate.is_file():
            continue
        if file_sha256(candidate) == meta.executable_id.lower():
            return candidate
    return None


class BinExportBackend:
    """Import BinExport2 files instead of running a disassembler.

    An input that is itself a ``.BinExport`` file is imported directly and the
    original binary is used when it sits next to the file. A binary input reads
    the BinExport file saved beside it.
    """

    name = "binexport"

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir.resolve()

    def available(self) -> bool:
        return True

    def version(self) -> str:
        return f"{_core.version()}+import.{STRUCTURAL_IMPORT_REVISION}"

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        source, original = self._inputs(binary)
        self._import(source, original, out_plx)

    def export_cached(
        self,
        binary: Path,
        *,
        symbols: SymbolConfig = SymbolConfig(),
        timeout_s: int = DEFAULT_ANALYSIS_TIMEOUT_S,
        snapshot: Path | None = None,
    ) -> Path:
        source, original = self._inputs(binary)
        options = {
            "binexport_sha256": file_sha256(source),
            "binary_sha256": file_sha256(original) if original is not None else None,
        }
        return export_cached(
            binary,
            self.cache_dir,
            self,
            symbols=symbols,
            analysis_options=options,
            timeout_s=timeout_s,
            snapshot=snapshot,
            _exporter=lambda _binary, staged: self._import(source, original, staged),
        )

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise BackendError(
            "BinExport files contain no pseudocode; compare the assembly instead",
            exit_code=3,
        )

    @staticmethod
    def _inputs(path: Path) -> tuple[Path, Path | None]:
        if is_binexport(path):
            return path, original_binary(path)
        source = sidecar(path)
        if source is None:
            raise PatchLensError(
                f"No BinExport file next to {path}; expected {path.name}{SUFFIX}",
                exit_code=2,
            )
        return source, path

    @staticmethod
    def _import(source: Path, binary: Path | None, out_plx: Path) -> None:
        try:
            import_binexport(source, out_plx, binary=binary)
        except BinExportInputError as error:
            raise PatchLensError(str(error), exit_code=2) from error
        issues = _core.validate_plx(str(out_plx))
        if issues:
            out_plx.unlink(missing_ok=True)
            raise PatchLensError(
                f"Imported PLX from {source} is invalid: {issues[0]}", exit_code=5
            )
