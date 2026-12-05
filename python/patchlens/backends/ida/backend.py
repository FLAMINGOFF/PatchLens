"""Run IDA Pro structural export and Hex-Rays decompilation in idalib workers.

Each worker is a separate ``python -m`` process, so that idalib, which loads
IDA into the process, cannot take PatchLens down. The export worker saves the
IDA database next to the PLX cache; decompilation opens only a private copy of
a saved database whose binary SHA-256 and analysis options match the PLX.
"""

import hashlib
import json
import re
import subprocess
import sys
import time
from functools import partial
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens.backends.base import (
    DEFAULT_ANALYSIS_TIMEOUT_S,
    BackendError,
    SymbolConfig,
)
from patchlens.backends.ghidra._decompile import (
    FunctionCode,
    SessionCode,
    read_plx,
    requested_rvas,
    session_code,
    validate_results,
    write_plx,
)
from patchlens.plx.cache import cache_metadata, export_cached, file_sha256

STRUCTURAL_EXPORT_REVISION = 1
# The saved database and the analysis options and image base of its PLX.
DATABASE_FILE = "analysis.i64"
SIDECAR_FILE = "patchlens.json"
EXPORT_WORKER = "patchlens.backends.ida.export"
DECOMPILE_WORKER = "patchlens.backends.ida.decompile"
_DIGEST = re.compile(r"[0-9a-f]{64}")
# Starting idalib and opening a database copy, before the first function.
_STARTUP_S = 120
_POLL_S = 0.2


def _cache_options() -> dict[str, int]:
    return {"structural_export_revision": STRUCTURAL_EXPORT_REVISION}


def _metadata_key(metadata: str) -> str:
    return hashlib.sha256(metadata.encode("utf-8")).hexdigest()


def _idalib_installed() -> bool:
    return find_spec("idapro") is not None


def _details(stdout: str, stderr: str) -> str:
    return (stderr.strip() or stdout.strip())[-4000:]


class IdaBackend:
    """idalib client that caches PLX exports and their saved IDA databases."""

    name = "ida"

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir.resolve()
        self._version: str | None = None

    def _command(self, module: str, *arguments: str) -> list[str]:
        return [sys.executable, "-m", module, *arguments]

    def available(self) -> bool:
        if not _idalib_installed():
            return False
        try:
            self.version()
        except BackendError:
            return False
        return True

    def version(self) -> str:
        """Return the IDA kernel version that idalib loads, such as ``9.2``."""
        if self._version is not None:
            return self._version
        if not _idalib_installed():
            raise BackendError(
                "IDA Pro 9 with idalib is required; install its idapro Python package"
            )
        try:
            completed = subprocess.run(
                self._command(EXPORT_WORKER, "--version"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=_STARTUP_S,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BackendError("idalib did not start in time") from error
        except OSError as error:
            raise BackendError(f"Cannot start idalib: {error}") from error
        if completed.returncode:
            raise BackendError(
                f"idalib exited with status {completed.returncode}\n"
                f"{_details(completed.stdout, completed.stderr)}".rstrip()
            )
        try:
            version = json.loads(completed.stdout.strip().splitlines()[-1])["version"]
        except (IndexError, KeyError, TypeError, ValueError) as error:
            raise BackendError("idalib did not report the IDA version") from error
        if not isinstance(version, str) or not version:
            raise BackendError("idalib did not report the IDA version")
        self._version = version
        return version

    # Structural export -----------------------------------------------------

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
            _exporter=partial(self.export, symbols=symbols, timeout_s=timeout_s),
        )

    def project_key(self, binary: Path, symbols: SymbolConfig = SymbolConfig()) -> str:
        """Return the saved-database key for the current local export inputs."""
        binary = binary.resolve(strict=True)
        return _metadata_key(
            cache_metadata(binary, file_sha256(binary), self, symbols, _cache_options())
        )

    def database_dir(self, digest: str, key: str) -> Path:
        return self.cache_dir / "ida" / digest / key

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("Analysis timeout must be positive")
        if not self.available():
            raise BackendError("IDA Pro 9 with idalib is required")

        binary = binary.resolve(strict=True)
        digest = file_sha256(binary)
        metadata = cache_metadata(binary, digest, self, symbols, _cache_options())
        key = _metadata_key(metadata)
        root = self.cache_dir / "ida" / digest
        root.mkdir(parents=True, exist_ok=True)
        destination = root / key
        out_plx = out_plx.absolute()
        out_plx.parent.mkdir(parents=True, exist_ok=True)

        with (
            TemporaryDirectory(dir=root, prefix=".database-") as database_scratch,
            TemporaryDirectory(dir=out_plx.parent, prefix=".plx-") as output_scratch,
        ):
            staged = Path(database_scratch) / "database"
            staged_plx = Path(output_scratch) / "export.plx"
            self._export_process(
                binary, staged_plx, staged / DATABASE_FILE, symbols, timeout_s, key
            )
            if not (
                staged_plx.is_file()
                and (staged / DATABASE_FILE).is_file()
                and (staged / SIDECAR_FILE).is_file()
            ):
                raise BackendError("idalib did not produce its PLX and database")
            if (
                file_sha256(binary) != digest
                or cache_metadata(binary, digest, self, symbols, _cache_options())
                != metadata
            ):
                raise BackendError("IDA inputs changed during export")
            if not destination.exists():
                try:
                    staged.rename(destination)
                except OSError:
                    if not destination.is_dir():
                        raise
            staged_plx.replace(out_plx)

    def _export_process(
        self,
        binary: Path,
        out_plx: Path,
        database: Path,
        symbols: SymbolConfig,
        timeout_s: int,
        key: str,
    ) -> None:
        arguments = [
            str(binary),
            "--out",
            str(out_plx),
            "--database",
            str(database),
            "--project-cache-key",
            key,
        ]
        if not symbols.enabled:
            arguments.append("--no-symbols")
        elif symbols.directory is not None:
            arguments.extend(("--symbols", str(symbols.directory.resolve())))
        try:
            completed = subprocess.run(
                self._command(EXPORT_WORKER, *arguments),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BackendError(
                f"IDA analysis timed out after {timeout_s} seconds"
            ) from error
        except OSError as error:
            raise BackendError(f"Cannot start the IDA exporter: {error}") from error
        if completed.returncode:
            raise BackendError(
                f"IDA exporter exited with status {completed.returncode}\n"
                f"{_details(completed.stdout, completed.stderr)}".rstrip(),
                exit_code=completed.returncode if completed.returncode in (2, 5) else 3,
            )

    # Decompilation ---------------------------------------------------------

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        """Append Hex-Rays pseudocode and its token tree for function entries."""
        rvas = requested_rvas(rvas, timeout_s)
        if not rvas:
            return
        try:
            plx = plx.resolve(strict=True)
            digest = file_sha256(binary)
        except (OSError, RuntimeError, ValueError) as error:
            raise BackendError(
                f"Cannot open decompilation input: {error}", exit_code=2
            ) from error
        target = read_plx(plx, rvas, backend=self.name)
        if target.digest != digest:
            raise BackendError("Binary SHA-256 does not match PLX", exit_code=2)
        if target.version != self.version():
            raise BackendError("IDA version does not match PLX", exit_code=2)
        result = self._decompile_batch(
            digest, target.project_key, target.analysis_options, rvas, timeout_s
        )
        try:
            unchanged = file_sha256(binary) == digest
        except OSError as error:
            raise BackendError(
                f"Cannot verify binary after decompilation: {error}", exit_code=2
            ) from error
        if not unchanged:
            raise BackendError("Binary changed during decompilation", exit_code=2)
        write_plx(plx, target, result)

    def decompile_project(
        self,
        digest: str,
        project_key: str,
        analysis_options: str,
        rvas: list[int],
        *,
        timeout_s: int,
    ) -> dict[int, SessionCode]:
        """Return pseudocode and line spans without changing the saved database."""
        rvas = requested_rvas(rvas, timeout_s)
        if not rvas:
            return {}
        result = self._decompile_batch(
            digest, project_key, analysis_options, rvas, timeout_s
        )
        return {row["rva"]: session_code(row) for row in result}

    def _decompile_batch(
        self,
        digest: str,
        project_key: str | None,
        analysis_options: str,
        rvas: list[int],
        timeout_s: int,
    ) -> list[FunctionCode]:
        if (
            not _DIGEST.fullmatch(digest)
            or project_key is not None
            and not _DIGEST.fullmatch(project_key)
        ):
            raise BackendError("Invalid IDA database identity", exit_code=2)
        if not self.available():
            raise BackendError("IDA Pro 9 with idalib is required")
        root = self.cache_dir / "ida" / digest
        if project_key is None:
            possible = sorted(root.iterdir()) if root.is_dir() else []
        else:
            possible = [root / project_key]
        databases = [
            str(path / DATABASE_FILE)
            for path in possible
            if _DIGEST.fullmatch(path.name)
            and not path.is_symlink()
            and (path / DATABASE_FILE).is_file()
            and (path / SIDECAR_FILE).is_file()
        ]
        if not databases:
            raise BackendError(
                "A matching saved IDA database is required; analyze the local binary first",
                exit_code=2,
            )
        with TemporaryDirectory(prefix="patchlens-ida-decompile-") as scratch:
            return self._decompile_rounds(
                Path(scratch), digest, databases, analysis_options, rvas, timeout_s
            )

    def _decompile_rounds(
        self,
        scratch: Path,
        digest: str,
        databases: list[str],
        analysis_options: str,
        rvas: list[int],
        timeout_s: int,
    ) -> list[FunctionCode]:
        """Run workers until every function has a result.

        Hex-Rays has no time limit of its own. A worker writes one result line
        per function; when no line arrives in time, the function it is working
        on is marked ``timeout`` and a new worker continues with the rest.
        """
        results: list[FunctionCode] = []
        remaining = list(rvas)
        attempt = 0
        while remaining:
            attempt += 1
            request = scratch / f"request-{attempt}.json"
            output = scratch / f"result-{attempt}.jsonl"
            request.write_text(
                json.dumps(
                    {
                        "digest": digest,
                        "databases": databases,
                        "analysis_options": analysis_options,
                        "rvas": remaining,
                        "timeout_s": timeout_s,
                        "include_ast": True,
                    }
                ),
                encoding="utf-8",
            )
            timed_out = self._watch(
                self._command(
                    DECOMPILE_WORKER, "--request", str(request), "--out", str(output)
                ),
                output,
                scratch / f"worker-{attempt}.log",
                timeout_s,
            )
            try:
                rows = [json.loads(line) for line in _complete(output).splitlines()]
                done = validate_results(rows, remaining[: len(rows)], include_ast=True)
            except (OSError, ValueError, RecursionError) as error:
                raise BackendError(
                    f"Invalid IDA decompilation output: {error}"
                ) from error
            results.extend(done)
            remaining = remaining[len(done) :]
            if not remaining:
                break
            if not timed_out:
                raise BackendError("IDA decompilation worker stopped early")
            results.append(
                {"rva": remaining[0], "status": "timeout", "text": None, "nodes": []}
            )
            remaining = remaining[1:]
        return results

    def _watch(
        self, command: list[str], output: Path, log: Path, timeout_s: int
    ) -> bool:
        """Run one worker; return whether it stopped making progress in time."""
        with log.open("w+", encoding="utf-8", errors="replace") as messages:
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=messages,
                    stderr=subprocess.STDOUT,
                )
            except OSError as error:
                raise BackendError(
                    f"Cannot start the IDA decompilation worker: {error}"
                ) from error
            seen = 0
            deadline = time.monotonic() + _STARTUP_S + timeout_s
            try:
                while True:
                    try:
                        status = process.wait(timeout=_POLL_S)
                    except subprocess.TimeoutExpired:
                        status = None
                    count = _complete(output).count(b"\n")
                    if count != seen:
                        seen = count
                        deadline = time.monotonic() + timeout_s
                    if status is not None:
                        break
                    if time.monotonic() > deadline:
                        return True
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            if status:
                messages.seek(0)
                detail = messages.read()[-4000:].strip()
                raise BackendError(
                    f"IDA decompilation worker exited with status {status}\n{detail}".rstrip(),
                    exit_code=2 if status == 2 else 3,
                )
        return False


def _complete(path: Path) -> bytes:
    """Return the complete lines a worker has written so far."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return b""
    return data[: data.rfind(b"\n") + 1]
