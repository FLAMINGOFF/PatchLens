"""Run the IDA backend against simulated idalib workers."""

import json
import shutil
import sqlite3
import sys
import textwrap
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens import diff
from patchlens.api import analyze_file
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.backends.ida import IdaBackend
from patchlens.backends.ida import backend as ida
from patchlens.config import resolve_settings
from patchlens.plx.cache import file_sha256
from patchlens.session import _pseudocode_projects as projects

from tests.test_ida_reader import records, write_plx

ROOT = Path(__file__).resolve().parents[1]

# The worker stands in for `python -m <module>` under idalib. It logs each
# start, and answers like the real export and decompilation workers.
_WORKER = textwrap.dedent(
    """
    import json, os, shutil, sqlite3, sys, time
    from pathlib import Path

    module, *args = sys.argv[1:]
    name = module.rsplit(".", 1)[1]

    def value(flag):
        return Path(args[args.index(flag) + 1])

    rvas = None
    if "--request" in args:
        rvas = json.loads(value("--request").read_text(encoding="utf-8"))["rvas"]
    with open(os.environ["FAKE_IDA_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps([name, args, rvas]) + "\\n")

    if args == ["--version"]:
        if os.environ.get("FAKE_IDA_BROKEN"):
            sys.exit("idalib cannot find IDA")
        print("idalib banner")
        print(json.dumps({"version": "9.2"}))
    elif name == "export":
        shutil.copyfile(os.environ["FAKE_IDA_PLX"], value("--out"))
        key = value("--project-cache-key").name
        with sqlite3.connect(value("--out")) as db:
            db.execute(
                "UPDATE meta SET value = ? WHERE key = 'project_cache_key'", (key,)
            )
            (options,) = db.execute(
                "SELECT value FROM meta WHERE key = 'analysis_options'"
            ).fetchone()
        database = value("--database")
        database.parent.mkdir(parents=True)
        database.write_bytes(b"IDA database")
        (database.parent / "patchlens.json").write_text(
            json.dumps({"analysis_options": options, "image_base": 0}),
            encoding="utf-8",
        )
    else:
        exit_code = int(os.environ.get("FAKE_IDA_EXIT", "0"))
        if exit_code:
            sys.exit(exit_code)
        request = json.loads(value("--request").read_text(encoding="utf-8"))
        hang = {int(rva) for rva in os.environ.get("FAKE_IDA_HANG", "").split()}
        stop = os.environ.get("FAKE_IDA_STOP")
        with value("--out").open("x", encoding="utf-8") as out:
            for rva in request["rvas"]:
                if rva in hang:
                    time.sleep(60)
                if str(rva) == stop:
                    break
                node = {
                    "id": 0, "parent": None, "kind": "function", "label": None,
                    "line": 1, "min_rva": rva, "max_rva": rva,
                }
                row = {
                    "rva": rva, "status": "ok", "text": f"return {rva};\\n",
                    "nodes": [node],
                }
                out.write(json.dumps(row) + "\\n")
                out.flush()
    """
)


@pytest.fixture
def workers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run simulated workers and return the log of their starts."""
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")
    log = tmp_path / "workers.jsonl"
    log.touch()
    monkeypatch.setenv("FAKE_IDA_LOG", str(log))
    for name in ("PATCHLENS_CACHE_DIR", "PATCHLENS_BACKEND", "PATCHLENS_SYMBOLS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ida, "_idalib_installed", lambda: True)
    monkeypatch.setattr(
        IdaBackend,
        "_command",
        lambda self, module, *arguments: [
            sys.executable,
            str(script),
            module,
            *arguments,
        ],
    )
    return log


def _log(log: Path) -> list[tuple[str, list[str], list[int] | None]]:
    return [
        (name, arguments, rvas)
        for name, arguments, rvas in (
            json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()
        )
    ]


def _starts(log: Path) -> list[tuple[str, list[str]]]:
    return [(name, arguments) for name, arguments, _ in _log(log)]


def _decompile_requests(log: Path) -> list[list[int] | None]:
    return [rvas for name, _, rvas in _log(log) if name == "decompile"]


def _database(cache: Path, digest: str, key: str, options: str) -> Path:
    directory = cache / "ida" / digest / key
    directory.mkdir(parents=True)
    (directory / "analysis.i64").write_bytes(b"IDA database")
    (directory / "patchlens.json").write_text(
        json.dumps({"analysis_options": options, "image_base": 0}), encoding="utf-8"
    )
    return directory


def test_version_comes_from_idalib_once(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = IdaBackend(tmp_path / "cache")
    assert backend.available()
    assert backend.version() == "9.2"
    assert _starts(workers) == [("export", ["--version"])]

    monkeypatch.setenv("FAKE_IDA_BROKEN", "1")
    broken = IdaBackend(tmp_path / "cache")
    assert not broken.available()
    with pytest.raises(BackendError, match="cannot find IDA"):
        broken.version()

    monkeypatch.setattr(ida, "_idalib_installed", lambda: False)
    with pytest.raises(BackendError, match="idapro"):
        IdaBackend(tmp_path / "cache").version()


def test_export_caches_the_plx_and_publishes_the_database(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plx = write_plx(records(), tmp_path)
    binary = tmp_path / "tiny.dll"
    monkeypatch.setenv("FAKE_IDA_PLX", str(plx))
    cache = tmp_path / "cache"
    settings = resolve_settings(config={"cache_dir": str(cache), "symbols": "none"})

    exported = analyze_file(binary, settings, backend="ida")
    backend = IdaBackend(cache)
    symbols = SymbolConfig(enabled=False)
    key = backend.project_key(binary, symbols)
    digest = file_sha256(binary)
    database = cache.resolve() / "ida" / digest / key
    assert sorted(path.name for path in database.iterdir()) == [
        "analysis.i64",
        "patchlens.json",
    ]
    assert exported == cache.resolve() / "plx" / digest[:2] / f"{digest}.plx"
    with closing(sqlite3.connect(exported)) as db:
        assert db.execute(
            "SELECT value FROM meta WHERE key IN ('backend', 'project_cache_key')"
            " ORDER BY key"
        ).fetchall() == [("ida",), (key,)]
    [export] = [args for _, args in _starts(workers) if "--out" in args]
    assert export[export.index("--project-cache-key") + 1] == key
    assert export[0] == str(binary.resolve()) and "--no-symbols" in export
    # Staging leaves nothing behind, and a second analysis reuses the cache.
    assert sorted(path.name for path in database.parent.iterdir()) == [key]
    assert analyze_file(binary, settings, backend="ida") == exported
    assert [args for _, args in _starts(workers) if "--out" in args] == [export]


def test_each_function_gets_its_own_time_limit(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    digest, key = "a" * 64, "b" * 64
    _database(cache, digest, key, "{}")
    monkeypatch.setattr(ida, "_STARTUP_S", 10)
    monkeypatch.setenv("FAKE_IDA_HANG", "32")
    backend = IdaBackend(cache)

    started = time.monotonic()
    result = backend.decompile_project(digest, key, "{}", [48, 16, 32, 16], timeout_s=1)
    assert time.monotonic() - started < 30
    assert {rva: code["status"] for rva, code in result.items()} == {
        16: "ok",
        32: "timeout",
        48: "ok",
    }
    assert result[16] == {
        "status": "ok",
        "text": "return 16;\n",
        "lines": [{"line": 1, "min_rva": 16, "max_rva": 16}],
    }
    assert _decompile_requests(workers) == [[16, 32, 48], [48]]


def test_worker_failures_are_backend_errors(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "cache"
    digest, key = "a" * 64, "b" * 64
    backend = IdaBackend(cache)
    with pytest.raises(BackendError, match="saved IDA database") as missing:
        backend.decompile_project(digest, key, "{}", [16], timeout_s=5)
    assert missing.value.exit_code == 2
    with pytest.raises(BackendError, match="identity"):
        backend.decompile_project(digest, "../other", "{}", [16], timeout_s=5)

    _database(cache, digest, key, "{}")
    monkeypatch.setenv("FAKE_IDA_EXIT", "2")
    with pytest.raises(BackendError, match="status 2") as mismatch:
        backend.decompile_project(digest, key, "{}", [16], timeout_s=5)
    assert mismatch.value.exit_code == 2

    monkeypatch.setenv("FAKE_IDA_EXIT", "0")
    monkeypatch.setenv("FAKE_IDA_STOP", "32")
    with pytest.raises(BackendError, match="stopped early"):
        backend.decompile_project(digest, key, "{}", [16, 32], timeout_s=5)


def test_decompile_appends_pseudocode_to_an_ida_plx(
    workers: Path, tmp_path: Path
) -> None:
    plx = write_plx(records(), tmp_path)
    binary = tmp_path / "tiny.dll"
    cache = tmp_path / "cache"
    with closing(sqlite3.connect(plx)) as db:
        meta = dict(db.execute("SELECT key, value FROM meta"))
    _database(cache, file_sha256(binary), "4" * 64, meta["analysis_options"])
    backend = IdaBackend(cache)

    backend.decompile(binary, plx, [0x1010, 0x1000], timeout_s=5)
    with closing(sqlite3.connect(plx)) as db:
        assert db.execute(
            """SELECT f.entry_rva, p.status FROM pseudocode AS p
               JOIN function AS f ON f.id = p.function_id ORDER BY 1"""
        ).fetchall() == [(0x1000, "ok"), (0x1010, "ok")]
        assert db.execute("SELECT count(*) FROM ast_node").fetchone() == (2,)

    with pytest.raises(BackendError, match="does not contain function"):
        backend.decompile(binary, plx, [0x1004], timeout_s=5)
    ghidra = tmp_path / "ghidra.plx"
    shutil.copyfile(plx, ghidra)
    with closing(sqlite3.connect(ghidra)) as db, db:
        db.execute("UPDATE meta SET value = 'ghidra' WHERE key = 'backend'")
    with pytest.raises(BackendError, match="invalid ida backend metadata"):
        backend.decompile(binary, ghidra, [0x1000], timeout_s=5)


def test_sessions_remember_ida_databases_for_pseudocode(
    workers: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plx = write_plx(records(), tmp_path)
    monkeypatch.setenv("FAKE_IDA_PLX", str(plx))
    old = tmp_path / "old" / "tiny.dll"
    new = tmp_path / "new" / "tiny.dll"
    for path in (old, new):
        path.parent.mkdir()
        shutil.copyfile(tmp_path / "tiny.dll", path)
    cache = tmp_path / "cache"
    config: dict[str, Any] = {"cache_dir": str(cache), "backend": "ida"}
    session = diff(old, new, out=tmp_path / "session.pldb", config=config)

    with closing(sqlite3.connect(session.path)) as db:
        (payload,) = db.execute(
            "SELECT value FROM meta WHERE key = ?", (projects.PROJECTS_KEY,)
        ).fetchone()
    saved = json.loads(payload)
    schema = json.loads(
        (ROOT / "schemas/pldb-v1.schema.json").read_text(encoding="utf-8")
    )
    schema["$ref"] = "#/$defs/PseudocodeProjects"
    Draft202012Validator(schema).validate(saved)
    reference = saved["1"]["old"]
    assert reference == saved["1"]["new"]
    assert reference["backend"] == "ida"
    assert str(cache) not in payload

    def no_ghidra(*args: object, **kwargs: object) -> None:
        raise AssertionError("Ghidra is not needed for IDA databases")

    monkeypatch.setattr(projects, "GhidraBackend", no_ghidra)
    sides = projects.load_pseudocode(
        session.path,
        1,
        {"old": 0x1000, "new": 0x1010},
        cache_dir=cache,
        install_dir=None,
    )
    assert sides == {
        "old": {
            "status": "ok",
            "text": f"return {0x1000};\n",
            "lines": [{"line": 1, "min_rva": 0x1000, "max_rva": 0x1000}],
        },
        "new": {
            "status": "ok",
            "text": f"return {0x1010};\n",
            "lines": [{"line": 1, "min_rva": 0x1010, "max_rva": 0x1010}],
        },
    }
    assert _decompile_requests(workers) == [[0x1000, 0x1010]]

    # A reference to a backend the session does not know is rejected.
    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute(
            "UPDATE meta SET value = ? WHERE key = ?",
            (
                json.dumps({"1": {"new": {**reference, "backend": "radare"}}}),
                projects.PROJECTS_KEY,
            ),
        )
    with pytest.raises(Exception, match="invalid project reference"):
        projects.load_pseudocode(
            session.path, 1, {"new": 0x1010}, cache_dir=cache, install_dir=None
        )
