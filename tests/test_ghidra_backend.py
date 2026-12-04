import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.backends.ghidra import GhidraBackend
from patchlens.backends.ghidra.backend import STRUCTURAL_EXPORT_REVISION
from patchlens.plx.cache import export_cached, file_sha256


@pytest.fixture
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GhidraBackend:
    install = tmp_path / "Ghidra package"
    properties = install / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True)
    properties.write_text("application.version=12.1.4\n", encoding="utf-8")
    options = tmp_path / "analysis.toml"
    options.write_bytes(b"[analysis]\n")
    monkeypatch.setattr(GhidraBackend, "available", lambda self: True)
    return GhidraBackend(
        tmp_path / ".cache", install_dir=install, analysis_options=options
    )


def _argument(command: list[str], flag: str) -> Path:
    return Path(command[command.index(flag) + 1])


def _stage_worker_outputs(command: list[str]) -> None:
    _argument(command, "--out").write_bytes(b"simulated PLX")
    project = _argument(command, "--project-dir")
    project.mkdir()
    (project / "input.gpr").touch()


def test_backend_requires_jdk_not_only_java(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install = tmp_path / "ghidra"
    properties = install / "Ghidra" / "application.properties"
    properties.parent.mkdir(parents=True)
    properties.write_text("application.version=12.1.4\n", encoding="utf-8")
    java_home = tmp_path / "java"
    java_bin = java_home / "bin"
    java_bin.mkdir(parents=True)
    extension = ".exe" if os.name == "nt" else ""
    (java_bin / f"java{extension}").touch()
    monkeypatch.setenv("JAVA_HOME", str(java_home))
    monkeypatch.setattr(
        "patchlens.backends.ghidra.backend.find_spec", lambda name: object()
    )

    backend = GhidraBackend(tmp_path / "cache", install_dir=install)
    assert not backend.available()
    (java_bin / f"javac{extension}").touch()
    assert backend.available()


def test_worker_launch_cache_and_options_invalidation(
    backend: GhidraBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "test specimen.bin"
    binary.write_bytes(b"simulated input")
    symbols = SymbolConfig(directory=tmp_path / "local symbols")
    recorded: list[bytes] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert command[:4] == [
            sys.executable,
            "-m",
            "patchlens.backends.ghidra.export",
            str(binary.resolve()),
        ]
        assert _argument(command, "--symbols") == (tmp_path / "local symbols").resolve()
        assert isinstance(kwargs["env"], dict)
        assert kwargs["env"]["GHIDRA_INSTALL_DIR"] == str(
            (tmp_path / "Ghidra package").resolve()
        )
        assert kwargs["timeout"] == 12
        assert all(
            not part.startswith(".")
            for part in _argument(command, "--project-dir").parts
        )
        recorded.append(_argument(command, "--analysis-options").read_bytes())
        _stage_worker_outputs(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    result = backend.export_cached(binary, symbols=symbols, timeout_s=12)
    assert result.read_bytes() == b"simulated PLX"
    assert backend.export_cached(binary, symbols=symbols, timeout_s=12) == result
    assert recorded == [b"[analysis]\n"]

    updated = b"[analysis]\r\nfeature_ids = false\r\n"
    backend.analysis_options.write_bytes(updated)
    assert backend.export_cached(binary, symbols=symbols, timeout_s=12) == result
    assert recorded == [b"[analysis]\n", updated]
    projects = backend.cache_dir / "ghidra" / file_sha256(binary)
    assert len(list(projects.glob("*/input.gpr"))) == 2
    assert not list(projects.glob(".project-*"))


def test_cache_export_uses_exactly_the_hashed_options_snapshot(
    backend: GhidraBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "input.bin"
    binary.write_bytes(b"simulated input")
    original = backend.analysis_options.read_bytes()
    modified = b"[analysis]\nfeature_ids = false\n"
    observed: list[bytes] = []

    def interrupt_cache(*args: Any, **kwargs: Any) -> Path:
        backend.analysis_options.write_bytes(modified)
        try:
            return export_cached(*args, **kwargs)
        finally:
            backend.analysis_options.write_bytes(original)

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert backend.analysis_options.read_bytes() == modified
        applied = _argument(command, "--analysis-options").read_bytes()
        observed.append(applied)
        _stage_worker_outputs(command)
        _argument(command, "--out").write_bytes(applied)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(
        "patchlens.backends.ghidra.backend.export_cached", interrupt_cache
    )
    monkeypatch.setattr(subprocess, "run", run)
    result = backend.export_cached(binary)
    assert backend.export_cached(binary) == result
    metadata = json.loads(result.with_suffix(".json").read_text(encoding="utf-8"))
    assert (
        metadata["analysis_options"]["sha256"] == hashlib.sha256(original).hexdigest()
    )
    assert result.read_bytes() == original
    assert observed == [original]


def test_normalization_revision_invalidates_legacy_plx(
    backend: GhidraBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "input.bin"
    binary.write_bytes(b"simulated input")
    exports = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        exports.append(command)
        _stage_worker_outputs(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    output = backend.export_cached(binary)
    sidecar = output.with_suffix(".json")
    metadata = json.loads(sidecar.read_text(encoding="utf-8"))
    assert (
        metadata["analysis_options"].pop("structural_export_revision")
        == STRUCTURAL_EXPORT_REVISION
    )
    sidecar.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", "utf-8")

    assert backend.export_cached(binary) == output
    assert len(exports) == 2
    assert backend.export_cached(binary) == output
    assert len(exports) == 2


@pytest.mark.parametrize(
    ("failure", "exit_code", "message"),
    [
        ("timeout", 3, "timed out"),
        ("crash", 3, "status -11"),
        ("input", 2, "unsupported format"),
        ("validation", 5, "invalid PLX"),
    ],
)
def test_worker_failure_preserves_destination_and_discards_staging(
    backend: GhidraBackend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    exit_code: int,
    message: str,
) -> None:
    binary = tmp_path / "input.bin"
    binary.write_bytes(b"simulated input")
    destination = tmp_path / "output.plx"
    destination.write_bytes(b"previous export")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "--no-symbols" in command
        assert "--symbols" not in command
        _stage_worker_outputs(command)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, timeout=1)
        if failure == "input":
            return subprocess.CompletedProcess(command, 2, "", "unsupported format")
        if failure == "validation":
            return subprocess.CompletedProcess(command, 5, "", "invalid PLX")
        return subprocess.CompletedProcess(command, -11, "", "worker failed")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(BackendError, match=message) as caught:
        backend.export(
            binary, destination, symbols=SymbolConfig(enabled=False), timeout_s=1
        )

    assert caught.value.exit_code == exit_code
    assert destination.read_bytes() == b"previous export"
    assert not list(tmp_path.glob(".plx-*"))
    assert not list((backend.cache_dir / "ghidra" / file_sha256(binary)).iterdir())
