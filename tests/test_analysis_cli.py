import hashlib
import json
import os
import sqlite3
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier, Event

import patchlens
import pytest
from jsonschema import Draft202012Validator
from patchlens import _core, api
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.cli import app
from patchlens.config import Settings, resolve_settings
from patchlens.plx import create_plx
from patchlens.plx.cache import export_cached
from patchlens.session._pseudocode_projects import ProjectReference
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata/fixtures/plx/minimal.sql"
ELF_HEADER = bytes.fromhex(
    "7f454c46020101000000000000000000"
    "02003e000100000000000000000000000000000000000000000000000000000000000000"
    "400038000000400000000000"
)
RUNNER = CliRunner()


def _write_plx(
    binary: Path,
    output: Path,
    *,
    malformed: bool = False,
    symbol_immediate: int | None = None,
) -> None:
    payload = binary.read_bytes()
    value = (
        payload[len(ELF_HEADER) + 5] if symbol_immediate is None else symbol_immediate
    )
    with create_plx(output) as db:
        db.executescript("BEGIN;\n" + FIXTURE.read_text(encoding="utf-8"))
        db.execute(
            "UPDATE program SET sha256 = ?, file_name = ?, file_size = ?, format = 'elf'",
            (hashlib.sha256(payload).hexdigest(), binary.name, len(payload)),
        )
        db.execute("UPDATE function SET name_source = 'dwarf'")
        db.execute(
            "UPDATE insn SET bytes = ?, operands = ?, norm = ? WHERE block_id = 2 AND idx = 0",
            (bytes([0xB8, value, 0, 0, 0]), f"eax, {value}", f"mov eax 0x{value:x}"),
        )
        if malformed:
            db.execute("UPDATE function SET n_blocks = 99 WHERE id = 2")


class LocalBackend:
    name = "ghidra"

    def __init__(self) -> None:
        self.cache_dir: Path | None = None
        self.exports: list[tuple[Path, SymbolConfig, int]] = []
        self.failure: Exception | None = None
        self.malformed = False

    def version(self) -> str:
        return "local-test-backend"

    def available(self) -> bool:
        return True

    def export_cached(
        self,
        binary: Path,
        *,
        symbols: SymbolConfig,
        timeout_s: int,
        snapshot: Path | None = None,
    ) -> Path:
        assert self.cache_dir is not None
        return export_cached(
            binary,
            self.cache_dir,
            self,
            symbols=symbols,
            timeout_s=timeout_s,
            snapshot=snapshot,
        )

    def export(
        self, binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        self.exports.append((binary, symbols, timeout_s))
        if self.failure is not None:
            raise self.failure
        sidecar = symbols.local_pdb(binary)
        _write_plx(
            binary,
            out_plx,
            malformed=self.malformed,
            symbol_immediate=int(sidecar.read_text("ascii"))
            if sidecar is not None
            else None,
        )

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise AssertionError("Analyze and diff must run without decompilation")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    for key in tuple(os.environ):
        if key.startswith("PATCHLENS_") or key in (
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "GHIDRA_INSTALL_DIR",
        ):
            monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home.resolve()


@pytest.fixture(autouse=True)
def backend(monkeypatch: pytest.MonkeyPatch) -> LocalBackend:
    fake = LocalBackend()

    def select(settings: Settings, backend: str | None = None) -> LocalBackend:
        assert (backend or settings.backend) == "ghidra"
        fake.cache_dir = settings.cache_dir
        return fake

    monkeypatch.setattr(api, "_backend", select)
    return fake


@pytest.fixture
def binaries(tmp_path: Path) -> tuple[Path, Path]:
    old = tmp_path / "old sample.elf"
    new = tmp_path / "new sample.elf"
    for value, path in enumerate((old, new), 1):
        path.write_bytes(
            ELF_HEADER
            + b"\x31\xc0\xc3\x90\xb8"
            + bytes([value])
            + b"\x00\x00\x00\xc3"
            + b"\x90" * 6
            + b"\xe8\xef\xff\xff\xff\xc3"
        )
    return old.resolve(), new.resolve()


def _payload(command: str, stdout: str) -> dict[str, object]:
    schema = json.loads((ROOT / f"schemas/{command}-v1.schema.json").read_text("utf-8"))
    payload = json.loads(stdout)
    Draft202012Validator(schema).validate(payload)
    assert isinstance(payload, dict)
    assert payload["schema"] == f"patchlens.{command}/v1"
    assert payload["patchlens_version"] == _core.version()
    return payload


def _assert_session(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute(
            "SELECT old_fid, new_fid, changed FROM function_match ORDER BY old_fid"
        ).fetchall() == [(1, 1, 0), (2, 2, 1), (3, 3, 0)]
        assert db.execute("SELECT COUNT(*) FROM function_view").fetchone() == (1,)


def test_analyze_json_keeps_localized_diagnostics_off_stdout_and_reuses_cache(
    tmp_path: Path, binaries: tuple[Path, Path], backend: LocalBackend
) -> None:
    binary = binaries[0]
    cache = tmp_path / "cache"
    verbose = RUNNER.invoke(
        app,
        [
            "--cache-dir",
            str(cache),
            "--lang",
            "zh-CN",
            "-v",
            "analyze",
            str(binary),
            "--json",
            "--backend",
            "ghidra",
        ],
    )
    assert verbose.exit_code == 0, verbose.output
    payload = _payload("analyze", verbose.stdout)
    result = Path(str(payload["plx"]))
    assert result.is_file() and result.is_relative_to(cache.resolve())
    assert _core.validate_plx(str(result)) == []
    assert any("\u4e00" <= char <= "\u9fff" for char in verbose.stderr)

    quiet = RUNNER.invoke(
        app,
        [
            "--json",
            "--lang",
            "en",
            "--cache-dir",
            str(cache),
            "-q",
            "analyze",
            str(binary),
        ],
    )
    assert quiet.exit_code == 0, quiet.output
    assert _payload("analyze", quiet.stdout) == payload
    assert quiet.stderr == ""
    assert backend.exports == [(binary, SymbolConfig(), 1800)]


@pytest.mark.parametrize(
    "invalid_lower_settings", [False, True], ids=["global-json", "leaf-overrides"]
)
def test_diff_json_writes_session_and_turns_off_symbols(
    tmp_path: Path,
    binaries: tuple[Path, Path],
    backend: LocalBackend,
    monkeypatch: pytest.MonkeyPatch,
    invalid_lower_settings: bool,
) -> None:
    old, new = binaries
    destination = (tmp_path / "output session.pldb").resolve()
    args = [
        "diff",
        str(old),
        str(new),
        "-o",
        str(destination),
        "--backend",
        "ghidra",
        "--symbols",
        "none",
    ]
    if invalid_lower_settings:
        monkeypatch.setenv("PATCHLENS_BACKEND", "")
        monkeypatch.setenv("PATCHLENS_SYMBOLS", "")
        monkeypatch.setenv("PATCHLENS_JSON", "not-a-boolean")
        args.append("--json")
    else:
        args.insert(0, "--json")
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 0, result.output
    payload = _payload("diff", result.stdout)
    assert Path(str(payload["session"])) == destination
    summary = payload["summary"]
    assert isinstance(summary, dict)
    assert (
        summary["old_functions"] == summary["new_functions"] == summary["anchors"] == 3
    )
    assert Counter(backend.exports) == Counter(
        (binary, SymbolConfig(enabled=False), 1800) for binary in binaries
    )
    _assert_session(destination)


def test_diff_plain_accepts_a_symbol_directory(
    tmp_path: Path, binaries: tuple[Path, Path], backend: LocalBackend
) -> None:
    symbols = (tmp_path / "symbol files").resolve()
    symbols.mkdir()
    destination = (tmp_path / "session.pldb").resolve()
    result = RUNNER.invoke(
        app,
        [
            "diff",
            *map(str, binaries),
            "--out",
            str(destination),
            "--symbols",
            str(symbols),
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.splitlines() == [str(destination)]
    assert Counter(backend.exports) == Counter(
        (binary, SymbolConfig(directory=symbols), 1800) for binary in binaries
    )
    _assert_session(destination)


def test_settings_precedence_through_analyze(
    tmp_path: Path,
    isolated_home: Path,
    binaries: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def cache_used(options: list[str]) -> Path:
        result = RUNNER.invoke(app, [*options, "analyze", str(binaries[0])])
        assert result.exit_code == 0, result.output
        return Path(result.stdout.strip())

    assert cache_used([]).is_relative_to(isolated_home / ".cache/patchlens")
    default_config = isolated_home / ".config/patchlens/config.toml"
    default_config.parent.mkdir(parents=True)
    default_config.write_text('cache_dir = "file-cache"\n', encoding="utf-8")
    assert cache_used([]).is_relative_to(default_config.parent / "file-cache")

    explicit_config = tmp_path / "explicit config.toml"
    explicit_config.write_text('cache_dir = "explicit-cache"\n', encoding="utf-8")
    assert cache_used(["--config", str(explicit_config)]).is_relative_to(
        tmp_path.resolve() / "explicit-cache"
    )
    monkeypatch.setenv("PATCHLENS_CONFIG", str(explicit_config))
    assert cache_used([]).is_relative_to(tmp_path.resolve() / "explicit-cache")
    assert cache_used(["--config", str(default_config)]).is_relative_to(
        default_config.parent / "file-cache"
    )

    env_cache = (tmp_path / "env-cache").resolve()
    monkeypatch.setenv("PATCHLENS_CACHE_DIR", str(env_cache))
    assert cache_used(["--config", str(explicit_config)]).is_relative_to(env_cache)
    cli_cache = (tmp_path / "cli-cache").resolve()
    assert cache_used(
        ["--config", str(explicit_config), "--cache-dir", str(cli_cache)]
    ).is_relative_to(cli_cache)


def test_python_diff_uses_default_session_location_and_open_round_trips(
    binaries: tuple[Path, Path],
    backend: LocalBackend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = (tmp_path / "api cache").resolve()
    monkeypatch.setenv("PATCHLENS_CACHE_DIR", str(cache))
    session = patchlens.diff(*binaries)
    assert session.path.parent == cache / "sessions"
    assert session.path.suffix == ".pldb"
    assert patchlens.open(session.path).path == session.path
    assert patchlens.diff(*binaries).path == session.path
    assert Counter(backend.exports) == Counter(
        (binary, SymbolConfig(), 1800) for binary in binaries
    )
    _assert_session(session.path)


def test_diff_exports_distinct_inputs_concurrently_and_reuses_the_cache(
    binaries: tuple[Path, Path],
    backend: LocalBackend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = Barrier(2, timeout=10)
    export = backend.export

    def wait_for_other_export(
        binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        gate.wait()
        export(binary, out_plx, symbols=symbols, timeout_s=timeout_s)

    monkeypatch.setattr(backend, "export", wait_for_other_export)
    settings = resolve_settings(cache_dir=tmp_path / "cache")
    cold, _ = api.diff_files(*binaries, settings, out=tmp_path / "cold.pldb")
    warm, _ = api.diff_files(*binaries, settings, out=tmp_path / "warm.pldb")

    assert Counter(backend.exports) == Counter(
        (binary, SymbolConfig(), 1800) for binary in binaries
    )
    for session in (cold, warm):
        _assert_session(session.path)
        with closing(sqlite3.connect(session.path)) as db:
            assert db.execute(
                "SELECT old_text, new_text FROM insn_edit"
            ).fetchall() == [("mov eax, 1", "mov eax, 2")]
    assert not list(settings.cache_dir.glob(".patchlens-diff-*"))


def test_repeated_input_path_exports_only_once(
    binaries: tuple[Path, Path], backend: LocalBackend, tmp_path: Path
) -> None:
    source = binaries[0]
    settings = resolve_settings(cache_dir=tmp_path / "cache")
    session, _ = api.diff_files(source, source, settings)
    assert backend.exports == [(source, SymbolConfig(), 1800)]
    assert session.summary()["changed"] == 0


def test_parallel_export_failures_keep_old_error_and_preserve_output(
    binaries: tuple[Path, Path],
    backend: LocalBackend,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = Barrier(2, timeout=10)
    new_failed = Event()
    old, new = binaries

    def fail_export(
        binary: Path, out_plx: Path, *, symbols: SymbolConfig, timeout_s: int
    ) -> None:
        assert symbols == SymbolConfig() and timeout_s == 1800
        _write_plx(binary, out_plx)
        gate.wait()
        if binary == new:
            new_failed.set()
            raise BackendError("new export failed", exit_code=5)
        assert new_failed.wait(timeout=10)
        raise BackendError("old export failed", exit_code=3)

    monkeypatch.setattr(backend, "export", fail_export)
    settings = resolve_settings(cache_dir=tmp_path / "cache")
    output = tmp_path / "already.pldb"
    previous = b"previous output stays untouched"
    output.write_bytes(previous)
    with pytest.raises(BackendError, match="old export failed") as caught:
        api.diff_files(old, new, settings, out=output)
    assert caught.value.exit_code == 3
    assert output.read_bytes() == previous
    assert not list(settings.cache_dir.glob(".patchlens-diff-*"))
    assert not list(settings.cache_dir.rglob(".patchlens-export-*"))
    assert not list(settings.cache_dir.rglob("*.plx"))


def test_concurrent_diffs_keep_each_symbols_configuration(
    binaries: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for binary, value in zip(binaries, (5, 9), strict=True):
        binary.with_suffix(".pdb").write_text(str(value), encoding="ascii")
    gate = Barrier(2, timeout=10)
    compare = api._compare

    def compare_after_both_diffs_pin_exports(
        old: Path,
        new: Path,
        output: Path,
        config_json: str,
        projects: dict[str, ProjectReference],
    ) -> dict[str, object]:
        gate.wait()
        return compare(old, new, output, config_json, projects)

    monkeypatch.setattr(api, "_compare", compare_after_both_diffs_pin_exports)
    cache = tmp_path / "shared-cache"
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(
            api.diff_files,
            *binaries,
            resolve_settings(cache_dir=cache, symbols="auto"),
            out=tmp_path / "symbols.pldb",
        )
        second = pool.submit(
            api.diff_files,
            *binaries,
            resolve_settings(cache_dir=cache, symbols="none"),
            out=tmp_path / "no-symbols.pldb",
        )
        (with_symbols, _), (without_symbols, _) = first.result(), second.result()

    for session, edits in (
        (with_symbols, ("mov eax, 5", "mov eax, 9")),
        (without_symbols, ("mov eax, 1", "mov eax, 2")),
    ):
        _assert_session(session.path)
        with closing(sqlite3.connect(session.path)) as db:
            assert db.execute(
                "SELECT old_text, new_text FROM insn_edit"
            ).fetchall() == [edits]


@pytest.mark.parametrize("warm_cache", [False, True], ids=["cache-miss", "cache-hit"])
def test_identical_binaries_keep_each_local_symbol_export(
    tmp_path: Path, binaries: tuple[Path, Path], backend: LocalBackend, warm_cache: bool
) -> None:
    old = tmp_path / "old" / "same.elf"
    new = tmp_path / "new" / "same.elf"
    payload = binaries[0].read_bytes()
    for value, binary in enumerate((old, new), 1):
        binary.parent.mkdir()
        binary.write_bytes(payload)
        # Tiny fake sidecars give the analysis of each input a distinct immediate.
        binary.with_suffix(".pdb").write_text(str(value), encoding="ascii")

    if warm_cache:
        initial = RUNNER.invoke(app, ["analyze", str(old)])
        assert initial.exit_code == 0, initial.output
        assert backend.exports == [(old.resolve(), SymbolConfig(), 1800)]

    destination = tmp_path / "session.pldb"
    result = RUNNER.invoke(app, ["diff", str(old), str(new), "-o", str(destination)])
    assert result.exit_code == 0, result.output
    assert backend.exports == [
        (binary.resolve(), SymbolConfig(), 1800) for binary in (old, new)
    ]
    _assert_session(destination)
    with closing(sqlite3.connect(destination)) as db:
        assert db.execute("SELECT COUNT(DISTINCT sha256) FROM side").fetchone() == (1,)
        assert db.execute("SELECT old_text, new_text FROM insn_edit").fetchall() == [
            ("mov eax, 1", "mov eax, 2")
        ]


@pytest.mark.parametrize("plx_on_right", [False, True], ids=["plx-old", "plx-new"])
def test_explicit_plx_keeps_its_original_contents_when_the_cache_key_matches(
    tmp_path: Path,
    binaries: tuple[Path, Path],
    backend: LocalBackend,
    monkeypatch: pytest.MonkeyPatch,
    plx_on_right: bool,
) -> None:
    binary = binaries[0]
    binary.with_suffix(".pdb").write_text("2", encoding="ascii")
    monkeypatch.setenv("PATCHLENS_SYMBOLS", "none")
    initial = RUNNER.invoke(app, ["analyze", str(binary)])
    assert initial.exit_code == 0, initial.output
    cached = Path(initial.stdout.strip())

    old, new = (binary, cached) if plx_on_right else (cached, binary)
    destination = tmp_path / "session.pldb"
    result = RUNNER.invoke(
        app, ["diff", str(old), str(new), "-o", str(destination), "--symbols", "auto"]
    )
    assert result.exit_code == 0, result.output
    assert backend.exports == [
        (binary, SymbolConfig(enabled=False), 1800),
        (binary, SymbolConfig(), 1800),
    ]
    _assert_session(destination)
    expected = (
        ("mov eax, 2", "mov eax, 1") if plx_on_right else ("mov eax, 1", "mov eax, 2")
    )
    with closing(sqlite3.connect(destination)) as db:
        assert db.execute("SELECT old_text, new_text FROM insn_edit").fetchall() == [
            expected
        ]


@pytest.mark.parametrize(
    "missing_out", [False, True], ids=["global-option", "diff-output"]
)
def test_bad_cli_usage_returns_one(
    binaries: tuple[Path, Path], missing_out: bool
) -> None:
    args = (
        ["diff", *map(str, binaries)]
        if missing_out
        else ["--not-a-global-option", "analyze"]
    )
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 1, result.output
    assert result.stdout == "" and result.stderr


def test_invalid_cli_config_returns_one(
    tmp_path: Path, binaries: tuple[Path, Path]
) -> None:
    config = tmp_path / "invalid.toml"
    config.write_text("cache_dir = 42\n", encoding="utf-8")
    result = RUNNER.invoke(app, ["--config", str(config), "analyze", str(binaries[0])])
    assert result.exit_code == 1, result.output
    assert result.stdout == "" and "cache_dir" in result.stderr


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "bad-format"])
def test_invalid_binary_input_returns_two(
    tmp_path: Path, backend: LocalBackend, missing: bool
) -> None:
    source = tmp_path / "invalid.bin"
    if not missing:
        source.write_bytes(b"not an executable")
    result = RUNNER.invoke(app, ["--json", "analyze", str(source)])
    assert result.exit_code == 2, result.output
    assert result.stdout == "" and result.stderr
    assert backend.exports == []


def test_unknown_plx_schema_returns_two(
    tmp_path: Path, binaries: tuple[Path, Path], backend: LocalBackend
) -> None:
    inputs = (tmp_path / "old.plx", tmp_path / "new.plx")
    for binary, output in zip(binaries, inputs, strict=True):
        _write_plx(binary, output)
    with closing(sqlite3.connect(inputs[0])) as db:
        db.execute("PRAGMA user_version = 99")
    result = RUNNER.invoke(
        app, ["diff", *map(str, inputs), "-o", str(tmp_path / "unwritten.pldb")]
    )
    assert result.exit_code == 2, result.output
    assert result.stdout == "" and "99" in result.stderr
    assert backend.exports == []


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (BackendError("fake backend failure"), 3),
        (BackendError("fake acquisition failure", exit_code=4), 4),
        (RuntimeError("unexpected fake backend failure"), 10),
    ],
    ids=["backend", "network", "internal"],
)
def test_backend_errors_use_stable_exit_codes(
    binaries: tuple[Path, Path], backend: LocalBackend, error: Exception, code: int
) -> None:
    backend.failure = error
    result = RUNNER.invoke(app, ["--json", "-q", "analyze", str(binaries[0])])
    assert result.exit_code == code, result.output
    assert result.stdout == "" and result.stderr
    assert len(backend.exports) == 1


def test_invalid_export_returns_five(
    binaries: tuple[Path, Path], backend: LocalBackend
) -> None:
    backend.malformed = True
    result = RUNNER.invoke(app, ["--json", "analyze", str(binaries[0])])
    assert result.exit_code == 5, result.output
    assert result.stdout == "" and "n_blocks" in result.stderr
    assert len(backend.exports) == 1
