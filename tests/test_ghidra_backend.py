import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import zstandard
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.backends.ghidra import GhidraBackend
from patchlens.backends.ghidra._decompile import DecompileRequest
from patchlens.backends.ghidra._launcher import start_headless
from patchlens.backends.ghidra.backend import STRUCTURAL_EXPORT_REVISION
from patchlens.backends.ghidra.decompile import _decompile_functions
from patchlens.plx import create_plx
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


@pytest.mark.parametrize("jdk_source", ["path", "home", "environment", "properties"])
def test_worker_launch_uses_read_only_jdk_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, jdk_source: str
) -> None:
    install = tmp_path / "Ghidra release"
    support = install / "support"
    support.mkdir(parents=True)
    (support / "LaunchSupport.jar").touch()
    discovered = tmp_path / "compatible JDK"
    discovered.mkdir()
    configured = tmp_path / "configured JDK"
    overrides = jdk_source in {"environment", "properties"}
    monkeypatch.delenv("JAVA_HOME_OVERRIDE", raising=False)
    if jdk_source == "environment":
        monkeypatch.setenv("JAVA_HOME_OVERRIDE", str(configured))
    value = str(configured) if jdk_source == "properties" else ""
    (support / "launch.properties").write_text(
        f"JAVA_HOME_OVERRIDE={value}\n", encoding="utf-8"
    )
    home = tmp_path / "JAVA_HOME"
    home.mkdir()
    monkeypatch.setenv("JAVA_HOME", str(home))
    path_java = str(tmp_path / "PATH" / "java") if jdk_source == "path" else None
    monkeypatch.setattr("shutil.which", lambda command: path_java)
    calls: list[list[str]] = []
    launched: list[Path] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs.get("shell", False) is False
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, f"{discovered}\n", "")

    launcher = SimpleNamespace(install_dir=install, java_home=configured)
    launcher.start = lambda: launched.append(launcher.java_home)
    pyghidra = ModuleType("pyghidra")
    pyghidra.__dict__.update(
        started=lambda: False, HeadlessPyGhidraLauncher=lambda: launcher
    )
    monkeypatch.setattr(subprocess, "run", run)
    start_headless(pyghidra)

    if overrides:
        assert launched == [configured]
        assert calls == []
    else:
        home_java = home / "bin" / ("java.exe" if os.name == "nt" else "java")
        if path_java is not None:
            assert calls.pop(0) == [path_java, "-version"]
        assert calls == [
            [
                path_java or str(home_java),
                "-cp",
                str(support / "LaunchSupport.jar"),
                "LaunchSupport",
                str(install),
                "-jdk_home",
            ]
        ]
        assert launched == [discovered]
        assert "JAVA_HOME_OVERRIDE" not in os.environ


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


def _decompile_fixture(backend: GhidraBackend, temporary: Path) -> tuple[Path, Path]:
    binary = temporary / "fixture.bin"
    binary.write_bytes(b"local synthetic fixture")
    digest = file_sha256(binary)
    key = backend.project_key(binary)
    project = backend.cache_dir / "ghidra" / digest / key
    (project / "analysis.rep").mkdir(parents=True)
    (project / "analysis.gpr").touch()
    plx = temporary / "fixture.plx"
    with create_plx(plx) as db:
        db.execute(
            """INSERT INTO program
                   (sha256, file_name, file_size, format, arch, bits, endian, image_base, symbol_source)
               VALUES (?, 'fixture.bin', 23, 'raw', 'x86_64', 64, 'le', 0, 'none')""",
            (digest,),
        )
        db.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            (
                ("backend", "ghidra"),
                ("backend_version", backend.version()),
                ("analysis_options", '{"fixture":true}'),
                ("project_cache_key", key),
            ),
        )
        db.executemany(
            """INSERT INTO function (id, entry_rva, name_source, size, n_blocks, n_insns)
               VALUES (?, ?, 'inferred', 0, 0, 0)""",
            ((1, 16), (2, 32), (3, 48)),
        )
        db.executemany(
            "INSERT INTO pseudocode (function_id, status, text_zst) VALUES (?, 'ok', ?)",
            [
                (1, zstandard.compress(b"existing first code")),
                (3, zstandard.compress(b"existing unrelated code")),
            ],
        )
        db.executemany(
            "INSERT INTO ast_node (function_id, id, kind, label) VALUES (?, 0, 'function', ?)",
            [(1, "old first"), (3, "unrelated")],
        )
    return binary, plx


def _worker_output(command: list[str]) -> None:
    _argument(command, "--out").write_text(
        json.dumps(
            [
                {"rva": 16, "status": "timeout", "text": None, "nodes": []},
                {
                    "rva": 32,
                    "status": "ok",
                    "text": "int fixture(void) { return 7; }\n",
                    "nodes": [
                        {
                            "id": 0,
                            "parent": None,
                            "kind": "function",
                            "label": None,
                            "line": 1,
                            "min_rva": 32,
                            "max_rva": 33,
                        },
                        {
                            "id": 1,
                            "parent": 0,
                            "kind": "const",
                            "label": "7",
                            "line": 1,
                            "min_rva": 33,
                            "max_rva": 33,
                        },
                    ],
                },
            ]
        ),
        encoding="utf-8",
    )


def test_decompile_records_timeout_and_continues_in_a_single_worker(
    backend: GhidraBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, plx = _decompile_fixture(backend, tmp_path)
    requests = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert command[:3] == [
            sys.executable,
            "-m",
            "patchlens.backends.ghidra.decompile",
        ]
        request = json.loads(
            _argument(command, "--request").read_text(encoding="utf-8")
        )
        assert request == {
            "digest": file_sha256(binary),
            "projects": [
                str(
                    backend.cache_dir
                    / "ghidra"
                    / file_sha256(binary)
                    / backend.project_key(binary)
                )
            ],
            "analysis_options": '{"fixture":true}',
            "rvas": [16, 32],
            "timeout_s": 5,
            "include_ast": True,
        }
        assert isinstance(kwargs["timeout"], int) and kwargs["timeout"] > 10
        requests.append(request)
        _worker_output(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    backend.decompile(binary, plx, [32, 16, 32], timeout_s=5)
    assert len(requests) == 1
    with closing(sqlite3.connect(plx)) as db:
        rows = db.execute(
            "SELECT function_id, status, text_zst FROM pseudocode ORDER BY function_id"
        ).fetchall()
        assert rows[0] == (1, "timeout", None)
        assert rows[1][:2] == (2, "ok")
        assert zstandard.decompress(rows[1][2]) == b"int fixture(void) { return 7; }\n"
        assert rows[2][:2] == (3, "ok")
        assert zstandard.decompress(rows[2][2]) == b"existing unrelated code"
        assert db.execute(
            "SELECT function_id, id, parent, kind, label FROM ast_node ORDER BY function_id, id"
        ).fetchall() == [
            (2, 0, None, "function", None),
            (2, 1, 0, "const", "7"),
            (3, 0, None, "function", "unrelated"),
        ]


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("worker", "status 3"),
        ("invalid", "Invalid Ghidra decompilation output"),
        ("changed", "Binary changed during decompilation"),
        ("trigger", "Cannot append decompilation to PLX"),
    ],
)
def test_decompile_fatal_error_keeps_prior_rows(
    backend: GhidraBackend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    message: str,
) -> None:
    binary, plx = _decompile_fixture(backend, tmp_path)
    if failure == "trigger":
        with closing(sqlite3.connect(plx)) as db, db:
            db.execute(
                """CREATE TRIGGER audit_ast AFTER INSERT ON ast_node
                   BEGIN INSERT INTO meta VALUES ('audit', 'code appended'); END"""
            )

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        _worker_output(command)
        if failure == "worker":
            return subprocess.CompletedProcess(command, 3, "", "worker stopped")
        if failure == "invalid":
            _argument(command, "--out").write_text("[]", encoding="utf-8")
        if failure == "changed":
            binary.write_bytes(b"different local synthetic fixture")
        return subprocess.CompletedProcess(command, 0, "", "")

    with closing(sqlite3.connect(plx)) as db:
        before = list(db.iterdump())
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(BackendError, match=message):
        backend.decompile(binary, plx, [16, 32], timeout_s=5)
    with closing(sqlite3.connect(plx)) as db:
        assert list(db.iterdump()) == before


def test_decompile_checks_binary_sha_before_starting_worker(
    backend: GhidraBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, plx = _decompile_fixture(backend, tmp_path)
    binary.write_bytes(b"other synthetic bytes")

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("the worker must not start with mismatched inputs")

    monkeypatch.setattr(subprocess, "run", unexpected)
    with pytest.raises(BackendError, match="Binary SHA-256 does not match PLX"):
        backend.decompile(binary, plx, [16], timeout_s=5)


def test_native_timeout_allows_the_next_function_in_the_same_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[object] = []
    calls: list[tuple[int, int, object]] = []
    disposed: list[bool] = []

    class Interface:
        def openProgram(self, program: object) -> bool:
            opened.append(program)
            return True

        def decompileFunction(
            self, function: int, timeout: int, monitor: object
        ) -> SimpleNamespace:
            calls.append((function, timeout, monitor))
            timed_out = function == 16
            return SimpleNamespace(
                isTimedOut=lambda: timed_out,
                decompileCompleted=lambda: not timed_out,
                getDecompiledFunction=lambda: SimpleNamespace(
                    getC=lambda: "int fixture(void) { return 7; }\n"
                ),
            )

        def dispose(self) -> None:
            disposed.append(True)

    decompiler = ModuleType("ghidra.app.decompiler")
    decompiler.DecompInterface = Interface  # type: ignore[attr-defined]
    decompiler.ClangToken = SimpleNamespace(CONST_COLOR=5)  # type: ignore[attr-defined]
    address = ModuleType("ghidra.program.model.address")
    address.AddressOverflowException = OverflowError  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, decompiler.__name__, decompiler)
    monkeypatch.setitem(sys.modules, address.__name__, address)

    program = SimpleNamespace(
        getImageBase=lambda: SimpleNamespace(addNoWrap=lambda rva: rva),
        getFunctionManager=lambda: SimpleNamespace(getFunctionAt=lambda entry: entry),
    )
    monitors = [object(), object()]
    remaining = iter(monitors)
    pyghidra = SimpleNamespace(task_monitor=lambda: next(remaining))
    request: DecompileRequest = {
        "digest": "0" * 64,
        "projects": [],
        "analysis_options": "{}",
        "rvas": [16, 32],
        "timeout_s": 3,
        "include_ast": False,
    }

    assert _decompile_functions(pyghidra, program, request) == [
        {"rva": 16, "status": "timeout", "text": None, "nodes": []},
        {
            "rva": 32,
            "status": "ok",
            "text": "int fixture(void) { return 7; }\n",
            "nodes": [],
        },
    ]
    assert opened == [program]
    assert calls == [(16, 3, monitors[0]), (32, 3, monitors[1])]
    assert disposed == [True]
