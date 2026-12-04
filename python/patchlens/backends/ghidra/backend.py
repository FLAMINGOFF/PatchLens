"""Run Ghidra structural export in a separate process."""

import hashlib
import os
import shutil
import subprocess
import sys
from functools import partial
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.backends.base import (
    DEFAULT_ANALYSIS_TIMEOUT_S,
    BackendError,
    SymbolConfig,
)
from patchlens.plx.cache import cache_metadata, export_cached, file_sha256

ANALYSIS_OPTIONS_PATH = Path(__file__).with_name("analysis.toml")
STRUCTURAL_EXPORT_REVISION = 2


def _cache_options(options: bytes) -> dict[str, str | int]:
    return {
        "sha256": hashlib.sha256(options).hexdigest(),
        "structural_export_revision": STRUCTURAL_EXPORT_REVISION,
    }


class GhidraBackend:
    """Headless Ghidra client with persistent projects and structural PLX caching."""

    name = "ghidra"

    def __init__(
        self,
        cache_dir: Path,
        *,
        install_dir: Path | None = None,
        analysis_options: Path | None = None,
    ) -> None:
        configured = os.environ.get("GHIDRA_INSTALL_DIR")
        self.install_dir = install_dir or (Path(configured) if configured else None)
        self.cache_dir = cache_dir.resolve()
        self.analysis_options = analysis_options or ANALYSIS_OPTIONS_PATH

    def available(self) -> bool:
        try:
            self.version()
        except BackendError:
            return False
        java_home = os.environ.get("JAVA_HOME")
        programs = ("java.exe", "javac.exe") if os.name == "nt" else ("java", "javac")
        if java_home:
            java_bin = Path(java_home) / "bin"
            jdk_available = all((java_bin / program).is_file() for program in programs)
        else:
            jdk_available = all(shutil.which(program) for program in programs)
        return find_spec("pyghidra") is not None and jdk_available

    def version(self) -> str:
        if self.install_dir is None:
            raise BackendError("Set GHIDRA_INSTALL_DIR to a Ghidra installation")
        properties = self.install_dir / "Ghidra" / "application.properties"
        try:
            for line in properties.read_text(encoding="utf-8").splitlines():
                key, _, value = line.partition("=")
                if key.strip() == "application.version" and value.strip():
                    return value.strip()
        except (OSError, UnicodeDecodeError) as error:
            raise BackendError(
                f"Cannot read Ghidra version from {properties}"
            ) from error
        raise BackendError(f"Missing application.version in {properties}")

    def export_cached(
        self,
        binary: Path,
        *,
        symbols: SymbolConfig = SymbolConfig(),
        timeout_s: int = DEFAULT_ANALYSIS_TIMEOUT_S,
        snapshot: Path | None = None,
    ) -> Path:
        options = self.analysis_options.read_bytes()
        exporter = partial(
            self._export_with_options,
            symbols=symbols,
            timeout_s=timeout_s,
            options=options,
        )
        return export_cached(
            binary,
            self.cache_dir,
            self,
            symbols=symbols,
            analysis_options=_cache_options(options),
            timeout_s=timeout_s,
            snapshot=snapshot,
            _exporter=exporter,
        )

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        self._export_with_options(
            binary,
            out_plx,
            symbols=symbols,
            timeout_s=timeout_s,
            options=self.analysis_options.read_bytes(),
        )

    def _export_with_options(
        self,
        binary: Path,
        out_plx: Path,
        *,
        symbols: SymbolConfig,
        timeout_s: int,
        options: bytes,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("Analysis timeout must be positive")
        if not self.available():
            raise BackendError("Ghidra, its bundled PyGhidra, and JDK 21 are required")

        binary = binary.resolve(strict=True)
        digest = file_sha256(binary)
        settings = _cache_options(options)
        metadata = cache_metadata(binary, digest, self, symbols, settings)
        key = hashlib.sha256(metadata.encode("utf-8")).hexdigest()
        project_root = self.cache_dir / "ghidra" / digest
        project_root.mkdir(parents=True, exist_ok=True)
        project = project_root / key
        out_plx = out_plx.absolute()
        out_plx.parent.mkdir(parents=True, exist_ok=True)

        with (
            TemporaryDirectory(prefix="patchlens-ghidra-") as project_scratch,
            TemporaryDirectory(dir=out_plx.parent, prefix=".plx-") as output_scratch,
        ):
            staged_project = Path(project_scratch) / "project"
            staged_plx = Path(output_scratch) / "export.plx"
            staged_options = Path(output_scratch) / "analysis.toml"
            staged_options.write_bytes(options)
            self._export_process(
                binary, staged_plx, staged_project, staged_options, symbols, timeout_s
            )
            if not staged_plx.is_file() or not staged_project.is_dir():
                raise BackendError("Ghidra did not produce its PLX and project")
            if (
                file_sha256(binary) != digest
                or cache_metadata(binary, digest, self, symbols, settings) != metadata
            ):
                raise BackendError("Ghidra inputs changed during export")

            if not project.exists():
                # Ghidra rejects dot-prefixed path components, including ~/.cache.
                # Move the closed project from its process directory before publishing.
                with TemporaryDirectory(
                    dir=project_root, prefix=".project-"
                ) as scratch:
                    pending = Path(scratch) / "project"
                    shutil.move(staged_project, pending)
                    try:
                        pending.rename(project)
                    except OSError:
                        if not project.is_dir():
                            raise
            staged_plx.replace(out_plx)

    def _export_process(
        self,
        binary: Path,
        out_plx: Path,
        project: Path,
        options: Path,
        symbols: SymbolConfig,
        timeout_s: int,
    ) -> None:
        assert self.install_dir is not None
        command = [
            sys.executable,
            "-m",
            "patchlens.backends.ghidra.export",
            str(binary),
            "--out",
            str(out_plx),
            "--project-dir",
            str(project),
            "--analysis-options",
            str(options),
        ]
        if not symbols.enabled:
            command.append("--no-symbols")
        elif symbols.directory is not None:
            command.extend(("--symbols", str(symbols.directory.resolve())))
        environment = {
            **os.environ,
            "GHIDRA_INSTALL_DIR": str(self.install_dir.resolve()),
        }
        try:
            result = subprocess.run(
                command,
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BackendError(
                f"Ghidra analysis timed out after {timeout_s} seconds"
            ) from error
        except OSError as error:
            raise BackendError(f"Cannot start Ghidra exporter: {error}") from error
        if result.returncode:
            details = (result.stderr.strip() or result.stdout.strip())[-4000:]
            raise BackendError(
                f"Ghidra exporter exited with status {result.returncode}\n{details}".rstrip(),
                exit_code=result.returncode if result.returncode in (2, 5) else 3,
            )

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise NotImplementedError("On-demand Ghidra decompilation is not implemented")
