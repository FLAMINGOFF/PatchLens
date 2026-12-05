import hashlib
import json
import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import patchlens
import pytest
from jsonschema import Draft202012Validator
from patchlens import _core, api, tree
from patchlens.backends.base import BackendError, SymbolConfig
from patchlens.cli import app
from patchlens.config import Settings, resolve_settings
from patchlens.plx import create_plx
from patchlens.plx.cache import export_cached
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata/fixtures/plx/minimal.sql"
SCHEMA = ROOT / "schemas/diff-tree-v1.schema.json"
TRIAGE_SCHEMA = ROOT / "schemas/triage-v1.schema.json"
ELF_HEADER = bytes.fromhex(
    "7f454c46020101000000000000000000"
    "02003e000100000000000000000000000000000000000000000000000000000000000000"
    "400038000000400000000000"
)
RUNNER = CliRunner()
# Relative path -> (old value, new value); None leaves the file out of that tree.
# Each value becomes the immediate of the second synthetic function.
BINARIES: dict[str, tuple[int | None, int | None]] = {
    "bin/alpha": (1, 2),
    "bin/same": (5, 5),
    "bin/added": (None, 6),
    "lib/libbeta.so": (3, 4),
    "lib/removed.so": (7, None),
}
TEXT = {"etc/version": (b"1.0\n", b"1.1\n"), "etc/motd": (b"hello\n", b"hello\n")}


def _binary(value: int) -> bytes:
    return (
        ELF_HEADER
        + b"\x31\xc0\xc3\x90\xb8"
        + bytes([value])
        + b"\x00\x00\x00\xc3"
        + b"\x90" * 6
        + b"\xe8\xef\xff\xff\xff\xc3"
    )


def _write_plx(binary: Path, output: Path) -> None:
    payload = binary.read_bytes()
    value = payload[len(ELF_HEADER) + 5]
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


class LocalBackend:
    name = "ghidra"

    def __init__(self) -> None:
        self.cache_dir: Path | None = None
        self.exports: list[Path] = []
        self.failures: dict[str, Exception] = {}
        self.barrier: threading.Barrier | None = None
        self.lock = threading.Lock()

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
        with self.lock:
            self.exports.append(binary)
            first = len(self.exports) <= 2
        if self.barrier is not None and first:
            # Both comparisons must be running at once to pass the barrier.
            self.barrier.wait()
        failure = self.failures.get(binary.name)
        if failure is not None:
            raise failure
        _write_plx(binary, out_plx)

    def decompile(
        self, binary: Path, plx: Path, rvas: list[int], *, timeout_s: int
    ) -> None:
        raise AssertionError("A directory comparison must not decompile")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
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
    monkeypatch.setenv("PATCHLENS_CACHE_DIR", str(tmp_path / "cache"))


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
def trees(tmp_path: Path) -> tuple[Path, Path]:
    roots = (tmp_path / "v1", tmp_path / "v2")
    for index, root in enumerate(roots):
        for name, values in BINARIES.items():
            value = values[index]
            if value is not None:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(_binary(value))
        for name, contents in TEXT.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents[index])
    return roots


def _rows(path: Path, query: str) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(path)) as db:
        return db.execute(query).fetchall()


def _meta(path: Path) -> dict[str, str]:
    with closing(sqlite3.connect(path)) as db:
        return dict(db.execute("SELECT key, value FROM meta"))


def _settings(tmp_path: Path) -> Settings:
    return resolve_settings(cache_dir=tmp_path / "cache", symbols="none")


def test_diff_tree_compares_only_changed_binaries_into_one_session(
    tmp_path: Path, trees: tuple[Path, Path], backend: LocalBackend
) -> None:
    out = tmp_path / "reports" / "fw.pldb"
    result = RUNNER.invoke(
        app,
        ["diff-tree", str(trees[0]), str(trees[1]), "-o", str(out), "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    Draft202012Validator(json.loads(SCHEMA.read_text("utf-8"))).validate(payload)
    assert payload["schema"] == "patchlens.diff-tree/v1"
    assert payload["patchlens_version"] == _core.version()
    assert payload["session"] == str(out.resolve())
    assert payload["summary"] == {
        "changed": 3,
        "same": 2,
        "added": 1,
        "removed": 1,
        "compared": 2,
        "ignored": 0,
    }
    assert payload["files"] == [
        {"pair_id": 1, "path": "bin/added", "status": "added", "compared": False},
        {"pair_id": 2, "path": "bin/alpha", "status": "changed", "compared": True},
        {"pair_id": 5, "path": "etc/version", "status": "changed", "compared": False},
        {"pair_id": 6, "path": "lib/libbeta.so", "status": "changed", "compared": True},
        {
            "pair_id": 7,
            "path": "lib/removed.so",
            "status": "removed",
            "compared": False,
        },
    ]
    # Unchanged, added, removed and non-binary files are never analyzed.
    assert sorted(
        path.relative_to(tmp_path).as_posix() for path in backend.exports
    ) == [
        "v1/bin/alpha",
        "v1/lib/libbeta.so",
        "v2/bin/alpha",
        "v2/lib/libbeta.so",
    ]
    assert _rows(out, "SELECT id, path, status FROM pair ORDER BY id") == [
        (1, "bin/added", "added"),
        (2, "bin/alpha", "changed"),
        (3, "bin/same", "same"),
        (4, "etc/motd", "same"),
        (5, "etc/version", "changed"),
        (6, "lib/libbeta.so", "changed"),
        (7, "lib/removed.so", "removed"),
    ]
    assert _rows(out, "SELECT pair_id, side, file_name FROM side ORDER BY 1, 2") == [
        (2, "new", "alpha"),
        (2, "old", "alpha"),
        (6, "new", "libbeta.so"),
        (6, "old", "libbeta.so"),
    ]
    # Each compared pair keeps its own function relations and change details.
    assert _rows(
        out,
        "SELECT pair_id, old_fid, new_fid, changed FROM function_match ORDER BY id",
    ) == [
        (2, 1, 1, 0),
        (2, 2, 2, 1),
        (2, 3, 3, 0),
        (6, 1, 1, 0),
        (6, 2, 2, 1),
        (6, 3, 3, 0),
    ]
    assert _rows(
        out,
        """SELECT fm.pair_id, count(*) FROM function_view AS fv
           JOIN function_match AS fm ON fm.id = fv.match_id GROUP BY fm.pair_id""",
    ) == [(2, 1), (6, 1)]
    for table in ("block_match", "insn_edit", "diff_summary"):
        assert _rows(
            out,
            f"""SELECT DISTINCT fm.pair_id FROM {table} AS t
                JOIN function_match AS fm ON fm.id = t.match_id ORDER BY 1""",
        ) == [(2,), (6,)]
    assert _rows(out, "PRAGMA foreign_key_check") == []
    meta = _meta(out)
    # Noise counts add up over the compared pairs.
    covered = total = 0
    for name in ("bin/alpha", "lib/libbeta.so"):
        single, _ = api.diff_files(
            trees[0] / name,
            trees[1] / name,
            _settings(tmp_path),
            out=tmp_path / "single" / f"{Path(name).name}.pldb",
        )
        counts = json.loads(_meta(single.path)["noise_summary"])
        covered += counts["covered"]
        total += counts["total"]
    assert total > 0
    assert json.loads(meta["noise_summary"]) == {
        "covered": covered,
        "total": total,
        "tags": [],
    }
    assert meta["patchlens_version"] == _core.version()
    assert json.loads(meta["config_json"])["matcher"]["confidence"]
    summary = patchlens.open(out).summary()
    assert summary["pairs"] == 7
    assert summary["changed"] == 2
    # The staging directory is removed after the session is published.
    assert sorted(path.name for path in out.parent.iterdir()) == ["fw.pldb"]


def test_tree_candidates_rank_across_files(
    tmp_path: Path, trees: tuple[Path, Path]
) -> None:
    advisory = tmp_path / "advisory.json"
    advisory.write_text(
        json.dumps(
            {
                "schema": "patchlens.advisory/v1",
                "id": "CVE-2026-0001",
                "files": ["libbeta.so"],
            }
        ),
        encoding="utf-8",
    )
    session = patchlens.diff_tree(
        trees[0], trees[1], out=tmp_path / "fw.pldb", symbols="none"
    )
    ranked = session.triage(advisory=advisory)
    # The advisory names the later file, so its change ranks first.
    assert [(item.rank, item.file, item.new.name) for item in ranked] == [
        (1, "lib/libbeta.so", "return_one"),
        (2, "bin/alpha", "return_one"),
    ]
    assert ranked[0].score > ranked[1].score

    # Each file scores the same as in its own single-file session.
    settings = _settings(tmp_path)
    for item in ranked:
        assert item.file is not None
        single, _ = api.diff_files(
            trees[0] / item.file,
            trees[1] / item.file,
            settings,
            out=tmp_path / f"{Path(item.file).name}.pldb",
        )
        (alone,) = single.triage(advisory=advisory)
        assert alone.file is None
        assert alone.score == pytest.approx(item.score)
        assert alone.breakdown == pytest.approx(item.breakdown)

    result = RUNNER.invoke(app, ["triage", str(session.path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    Draft202012Validator(json.loads(TRIAGE_SCHEMA.read_text("utf-8"))).validate(payload)
    assert [row["file"] for row in payload["candidates"]] == [
        "lib/libbeta.so",
        "bin/alpha",
    ]
    result = RUNNER.invoke(app, ["--lang", "zh-CN", "triage", str(session.path)])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0] == "名次\t分数\t函数\t规则\t文件"
    assert [line.split("\t")[-1] for line in lines[1:]] == [
        "lib/libbeta.so",
        "bin/alpha",
    ]


def test_parallel_comparisons_match_a_serial_run(
    tmp_path: Path, trees: tuple[Path, Path], backend: LocalBackend
) -> None:
    backend.barrier = threading.Barrier(2, timeout=30)
    settings = _settings(tmp_path)
    parallel = tree.diff_tree_files(
        trees[0], trees[1], settings, out=tmp_path / "parallel.pldb", jobs=2
    )
    backend.barrier = None
    serial = tree.diff_tree_files(
        trees[0], trees[1], settings, out=tmp_path / "serial.pldb", jobs=1
    )
    assert parallel.files == serial.files
    for table in (
        "pair",
        "side",
        "function_match",
        "block_match",
        "edge_change",
        "insn_edit",
        "ast_edit",
        "diff_summary",
        "function_view",
    ):
        query = f"SELECT * FROM {table} ORDER BY 1, 2"
        assert _rows(parallel.session.path, query) == _rows(serial.session.path, query)


def test_progress_and_summary_on_stderr(
    tmp_path: Path, trees: tuple[Path, Path]
) -> None:
    out = tmp_path / "fw.pldb"
    if hasattr(os, "symlink"):
        try:
            os.symlink("alpha", trees[1] / "bin" / "link")
        except OSError:
            pass
    linked = (trees[1] / "bin" / "link").is_symlink()
    result = RUNNER.invoke(
        app,
        [
            "--lang",
            "zh-CN",
            "-v",
            "diff-tree",
            str(trees[0]),
            str(trees[1]),
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == f"{out.resolve()}\n"
    lines = result.stderr.splitlines()
    assert sorted(lines[:2]) == ["已对比 bin/alpha", "已对比 lib/libbeta.so"]
    expected = "变化 3 个（已对比 2 个），未变 2 个，新增 1 个，删除 1 个"
    if linked:
        expected += "，忽略 1 个链接或特殊文件"
    assert lines[2:] == [expected, f"已写入会话库 {out.resolve()}"]

    result = RUNNER.invoke(
        app, ["-q", "diff-tree", str(trees[0]), str(trees[1]), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert result.stderr == ""


def test_the_first_failing_path_stops_the_comparison(
    tmp_path: Path, trees: tuple[Path, Path], backend: LocalBackend
) -> None:
    backend.failures["libbeta.so"] = BackendError("fake analysis failure")
    out = tmp_path / "out" / "fw.pldb"
    result = RUNNER.invoke(
        app,
        ["diff-tree", str(trees[0]), str(trees[1]), "-o", str(out), "-j", "1"],
    )
    assert result.exit_code == 3
    assert "lib/libbeta.so: fake analysis failure" in result.stderr
    assert sorted(path.name for path in out.parent.iterdir()) == []


def test_tree_without_changed_binaries_still_records_files(
    tmp_path: Path, backend: LocalBackend
) -> None:
    old, new = tmp_path / "a", tmp_path / "b"
    for root, text in ((old, b"1\n"), (new, b"2\n")):
        (root / "etc").mkdir(parents=True)
        (root / "etc" / "version").write_bytes(text)
        (root / "bin").mkdir()
        (root / "bin" / "tool").write_bytes(_binary(9))
    result = tree.diff_tree_files(
        old, new, _settings(tmp_path), out=tmp_path / "s.pldb"
    )
    assert result.summary() == {
        "changed": 1,
        "same": 1,
        "added": 0,
        "removed": 0,
        "compared": 0,
        "ignored": 0,
    }
    assert backend.exports == []
    assert result.session.triage() == []
    assert _rows(result.session.path, "SELECT id, path, status FROM pair") == [
        (1, "bin/tool", "same"),
        (2, "etc/version", "changed"),
    ]
    meta = _meta(result.session.path)
    assert json.loads(meta["noise_summary"]) == {"covered": 0, "total": 0, "tags": []}


def test_saved_analysis_projects_move_to_their_pair(
    tmp_path: Path, trees: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    def projects(settings: Settings, sides: object) -> dict[str, dict[str, str]]:
        return {"new": {"key": "a" * 64, "analysis_options": "{}"}}

    monkeypatch.setattr(tree, "_projects", projects)
    result = tree.diff_tree_files(
        trees[0], trees[1], _settings(tmp_path), out=tmp_path / "fw.pldb"
    )
    meta = _meta(result.session.path)
    reference = {"new": {"key": "a" * 64, "analysis_options": "{}"}}
    assert json.loads(meta["pseudocode_projects"]) == {"2": reference, "6": reference}


@pytest.mark.parametrize(
    ("arguments", "code", "message"),
    [
        (["{old}", "{new}", "-o", "{old}/fw.pldb"], 1, "outside both directories"),
        (["{old}", "{new}", "-o", "{tmp}/fw.pldb", "-j", "0"], 1, "--jobs"),
        (["{old}", "{tmp}/missing", "-o", "{tmp}/fw.pldb"], 2, "missing"),
        (["{old}", "{old}/etc/version", "-o", "{tmp}/fw.pldb"], 2, "not a directory"),
        (["{old}", "{new}", "-o", "{tmp}"], 1, "is a directory"),
    ],
)
def test_invalid_tree_arguments(
    tmp_path: Path,
    trees: tuple[Path, Path],
    backend: LocalBackend,
    arguments: list[str],
    code: int,
    message: str,
) -> None:
    values = {"old": trees[0], "new": trees[1], "tmp": tmp_path}
    result = RUNNER.invoke(
        app, ["diff-tree", *(item.format(**values) for item in arguments)]
    )
    assert result.exit_code == code, result.output
    assert message in result.output
    assert backend.exports == []


def test_reports_name_each_candidate_file(
    tmp_path: Path, trees: tuple[Path, Path]
) -> None:
    session = patchlens.diff_tree(
        trees[0], trees[1], out=tmp_path / "fw.pldb", symbols="none"
    )
    session.triage()
    markdown = patchlens.report(session, "md", tmp_path / "fw.md").read_text("utf-8")
    assert "| Rank | File | Old function |" in markdown
    assert "- File: `bin/alpha`" in markdown
    html = patchlens.report(session, "html", tmp_path / "fw.html", lang="zh-CN")
    assert '<th scope="col">文件</th>' in html.read_text("utf-8")
    payload = json.loads(
        patchlens.report(session, "json", tmp_path / "fw.json").read_text("utf-8")
    )
    assert {row["file"] for row in payload["candidates"]} == {
        "bin/alpha",
        "lib/libbeta.so",
    }
    # SARIF and BinDiff describe a single comparison.
    for fmt in ("sarif", "bindiff"):
        result = RUNNER.invoke(
            app, ["report", str(session.path), "-f", fmt, "-o", str(tmp_path / fmt)]
        )
        assert result.exit_code == 1, result.output

    (trees[1] / "lib/libbeta.so").write_bytes(
        (trees[0] / "lib/libbeta.so").read_bytes()
    )
    single = patchlens.diff_tree(
        trees[0], trees[1], out=tmp_path / "one.pldb", symbols="none"
    )
    target = patchlens.report(single, "bindiff", tmp_path / "one.BinDiff")
    assert target.is_file()
