"""Run the Binary Ninja backend against simulated workers and a simulated API."""

import json
import os
import sqlite3
import sys
import textwrap
from contextlib import closing
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from patchlens.api import analyze_file
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.backends.binja import BinjaBackend
from patchlens.backends.binja import backend as binja
from patchlens.backends.binja import export as worker
from patchlens.config import resolve_settings
from patchlens.plx.cache import file_sha256

from tests.test_binexport_import import _pe
from tests.test_binja_reader import _BINJA_INSNS, _View
from tests.test_ida_reader import _CODE, _check

# The worker stands in for `python -m patchlens.backends.binja.export`.
_WORKER = textwrap.dedent(
    """
    import json, os, shutil, sys, time
    from pathlib import Path

    module, *args = sys.argv[1:]
    with open(os.environ["FAKE_BINJA_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(args) + "\\n")
    if args == ["--version"]:
        if os.environ.get("FAKE_BINJA_BROKEN"):
            sys.exit("Binary Ninja has no license")
        print("Binary Ninja banner")
        print(json.dumps({"version": "5.2.8722 Ultimate"}))
        sys.exit(0)
    if os.environ.get("FAKE_BINJA_HANG"):
        time.sleep(60)
    exit_code = int(os.environ.get("FAKE_BINJA_EXIT", "0"))
    if exit_code:
        sys.exit(exit_code)
    if not os.environ.get("FAKE_BINJA_EMPTY"):
        out = Path(args[args.index("--out") + 1])
        shutil.copyfile(os.environ["FAKE_BINJA_PLX"], out)
    """
)


@pytest.fixture
def workers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run simulated workers and return the log of their arguments."""
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")
    log = tmp_path / "workers.jsonl"
    log.touch()
    monkeypatch.setenv("FAKE_BINJA_LOG", str(log))
    for name in ("PATCHLENS_CACHE_DIR", "PATCHLENS_BACKEND", "PATCHLENS_SYMBOLS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(binja, "_api_installed", lambda: True)
    monkeypatch.setattr(
        BinjaBackend,
        "_command",
        lambda self, *arguments: [
            sys.executable,
            str(script),
            binja.EXPORT_WORKER,
            *arguments,
        ],
    )
    return log


def _starts(log: Path) -> list[list[str]]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _exports(log: Path) -> list[list[str]]:
    return [arguments for arguments in _starts(log) if "--out" in arguments]


def _binary(tmp_path: Path) -> Path:
    binary = tmp_path / "tiny.dll"
    binary.write_bytes(_pe(_CODE))
    return binary


# A simulated binaryninja module around the simulated view ------------------


class _Api(ModuleType):
    def __init__(self, syntax: str = "BN_INTEL") -> None:
        super().__init__("binaryninja")
        self.syntax = syntax
        self.loads: list[dict[str, Any]] = []
        self.closed = 0

    def core_version(self) -> str:
        return "5.2.8722 Ultimate"

    def Settings(self) -> Any:  # noqa: N802 - the binaryninja name
        return SimpleNamespace(get_string=lambda key: self.syntax)

    def load(self, path: str, *, update_analysis: bool, options: Any) -> Any:
        work = Path(path)
        self.loads.append(
            {
                "name": work.name,
                "pdb": work.with_suffix(".pdb").is_file(),
                "options": options,
                "user": [
                    os.environ.get(name)
                    for name in (
                        "BN_DISABLE_USER_SETTINGS",
                        "BN_DISABLE_USER_PLUGINS",
                        "BN_DISABLE_REPOSITORY_PLUGINS",
                    )
                ],
                "symbol_path": os.environ.get("_NT_SYMBOL_PATH"),
                "update_analysis": update_analysis,
            }
        )
        view = _View()
        view.update_analysis_and_wait = lambda: None  # type: ignore[attr-defined]
        view.file = SimpleNamespace(close=self._close)  # type: ignore[attr-defined]
        return view

    def _close(self) -> None:
        self.closed += 1


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> _Api:
    module = _Api()
    monkeypatch.setitem(sys.modules, "binaryninja", module)
    # The worker changes these; the test restores them.
    for name in (
        "BN_DISABLE_USER_SETTINGS",
        "BN_DISABLE_USER_PLUGINS",
        "BN_DISABLE_REPOSITORY_PLUGINS",
    ):
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("_NT_SYMBOL_PATH", "srv*https://symbols.example")
    return module


# Tests ---------------------------------------------------------------------


def test_version_comes_from_the_worker_once(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = BinjaBackend(tmp_path / "cache")
    assert backend.available()
    assert backend.version() == "5.2.8722 Ultimate"
    assert backend.version() == "5.2.8722 Ultimate"
    assert _starts(workers) == [["--version"]]

    monkeypatch.setenv("FAKE_BINJA_BROKEN", "1")
    broken = BinjaBackend(tmp_path / "cache")
    assert not broken.available()
    with pytest.raises(BackendError, match="no license"):
        broken.version()

    monkeypatch.setattr(binja, "_api_installed", lambda: False)
    with pytest.raises(BackendError, match="binaryninja Python API"):
        BinjaBackend(tmp_path / "cache").version()


def test_export_runs_the_worker_and_caches_the_plx(
    workers: Path, api: _Api, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = _binary(tmp_path)
    plx = tmp_path / "worker.plx"
    worker.export_plx(binary, plx, use_symbols=False)
    monkeypatch.setenv("FAKE_BINJA_PLX", str(plx))
    cache = tmp_path / "cache"
    settings = resolve_settings(config={"cache_dir": str(cache), "symbols": "none"})

    exported = analyze_file(binary, settings, backend="binja")
    digest = file_sha256(binary)
    assert exported == cache.resolve() / "plx" / digest[:2] / f"{digest}.plx"
    [export] = _exports(workers)
    assert export[0] == str(binary.resolve()) and "--no-symbols" in export
    with closing(sqlite3.connect(exported)) as db:
        assert db.execute(
            "SELECT value FROM meta WHERE key = 'backend'"
        ).fetchall() == [("binja",)]
    # Staging leaves nothing behind, and a second analysis reuses the cache.
    assert not [path for path in exported.parent.iterdir() if path.is_dir()]
    assert analyze_file(binary, settings, backend="binja") == exported
    assert _exports(workers) == [export]

    BinjaBackend(cache).export(
        binary,
        tmp_path / "direct.plx",
        symbols=SymbolConfig(directory=tmp_path / "symbols"),
        timeout_s=60,
    )
    direct = _exports(workers)[-1]
    assert direct[direct.index("--symbols") + 1] == str(
        (tmp_path / "symbols").resolve()
    )


@pytest.mark.parametrize(
    ("variable", "value", "message", "exit_code"),
    [
        ("FAKE_BINJA_EXIT", "5", "status 5", 5),
        ("FAKE_BINJA_EXIT", "2", "status 2", 2),
        ("FAKE_BINJA_EXIT", "7", "status 7", 3),
        ("FAKE_BINJA_EMPTY", "1", "did not produce", 3),
        ("FAKE_BINJA_HANG", "1", "timed out after 1 seconds", 3),
    ],
)
def test_worker_failures_are_backend_errors(
    workers: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
    message: str,
    exit_code: int,
) -> None:
    binary = _binary(tmp_path)
    monkeypatch.setenv(variable, value)
    backend = BinjaBackend(tmp_path / "cache")
    with pytest.raises(BackendError, match=message) as failure:
        backend.export(
            binary, tmp_path / "out.plx", symbols=SymbolConfig(), timeout_s=1
        )
    assert failure.value.exit_code == exit_code
    assert not (tmp_path / "out.plx").exists()
    assert [
        path.name for path in tmp_path.iterdir() if path.name.startswith(".plx-")
    ] == []


def test_binja_has_no_pseudocode(tmp_path: Path) -> None:
    with pytest.raises(BackendError, match="no pseudocode") as failure:
        BinjaBackend(tmp_path).decompile(
            tmp_path / "a", tmp_path / "a.plx", [0x1000], timeout_s=1
        )
    assert failure.value.exit_code == 3


def test_worker_writes_the_plx_from_the_view(api: _Api, tmp_path: Path) -> None:
    binary = _binary(tmp_path)
    plx = tmp_path / "out" / "tiny.plx"
    worker.export_plx(binary, plx, use_symbols=False)

    _check(plx, insns=_BINJA_INSNS, backend="binja")
    with closing(sqlite3.connect(plx)) as db:
        meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
        hist = db.execute("SELECT ir_kind, op_hist FROM ir_summary").fetchall()
    assert json.loads(meta["analysis_options"])["binja_version"] == "5.2.8722 Ultimate"
    assert meta["backend_version"] == "5.2.8722 Ultimate"
    assert hist == [("mlil", '{"CMP_E":1,"CONST":2,"IF":1,"RET":2,"VAR":2}')]
    [load] = api.loads
    options = load["options"]
    assert load["name"] == "tiny.dll" and load["update_analysis"]
    assert load["user"] == ["True"] * 3 and load["symbol_path"] is None
    assert options["analysis.debugInfo.internal"] is False
    assert options["network.pdbAutoDownload"] is False
    assert options["pdb.files.symbolServerList"] == []
    assert options["analysis.limits.maxFunctionSize"] == 0
    assert "analysis.debugInfo.external" not in options
    assert api.closed == 1


def test_worker_uses_only_the_local_pdb(api: _Api, tmp_path: Path) -> None:
    binary = _binary(tmp_path)
    (tmp_path / "tiny.pdb").write_bytes(b"Microsoft C/C++ MSF 7.00")
    plx = tmp_path / "tiny.plx"
    worker.export_plx(binary, plx)

    [load] = api.loads
    assert load["pdb"]
    assert load["options"]["analysis.debugInfo.internal"] is True
    store = Path(load["options"]["pdb.files.localStoreAbsolute"])
    assert store.name == "symbols" and not store.exists()
    with closing(sqlite3.connect(plx)) as db:
        meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
    options = json.loads(meta["analysis_options"])
    assert options["pdb_sha256"] == file_sha256(tmp_path / "tiny.pdb")
    assert options["symbols"] is True


def test_worker_refuses_att_syntax(
    api: _Api, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    api.syntax = "AT&T"
    binary = _binary(tmp_path)
    assert worker.main([str(binary), "--out", str(tmp_path / "x.plx")]) == 3
    assert "BN_INTEL" in capsys.readouterr().err
    assert api.closed == 1
    assert not (tmp_path / "x.plx").exists()


def test_worker_reports_its_version_and_bad_input(
    api: _Api, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert worker.main(["--version"]) == 0
    assert json.loads(capsys.readouterr().out) == {"version": "5.2.8722 Ultimate"}
    missing = tmp_path / "missing.dll"
    assert worker.main([str(missing), "--out", str(tmp_path / "x.plx")]) == 2
    assert "Invalid Binary Ninja export input" in capsys.readouterr().err
