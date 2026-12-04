import hashlib
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from math import fsum
from pathlib import Path
from time import perf_counter

import patchlens
import pytest
from patchlens import _core
from patchlens.backends.ghidra.backend import GhidraBackend
from patchlens.backends.ghidra.export import export_plx, main
from patchlens.rules import load_rules
from patchlens.rules.evaluator import evaluate
from patchlens.session._views import decode_function_view

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("elf-x86_64-gcc", "elf-x86_64-clang", "elf-aarch64", "pe-x64")
SHARED_NAMES = {f"patchlens_shared_{index:02d}" for index in range(22)}
PDB_NAMES = {"patchlens_case", *SHARED_NAMES}
TOP_ONE_CASES = {
    "added-length-check",
    "integer-overflow-check",
    "null-check",
    "safer-api",
    "feature-flag",
}


@pytest.fixture(scope="module")
def corpus() -> Path:
    path = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    assert (path / "manifest.json").is_file(), "Build the inputs with `just synth`"
    return path


@pytest.mark.parametrize("target", TARGETS)
def test_all_generated_binaries_export_and_validate(
    corpus: Path, target: str, tmp_path: Path
) -> None:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    entries = [
        entry
        for entry in manifest["artifacts"]
        if entry["target"] == target and Path(entry["path"]).suffix in {".so", ".dll"}
    ]
    truth = json.loads((ROOT / "testdata/synth/truth.json").read_text(encoding="utf-8"))
    assert {
        (entry["case_id"], entry["side"], entry["symbols"]) for entry in entries
    } == {
        (case["id"], side, symbols)
        for case in truth["cases"]
        for side in ("old", "new")
        for symbols in ("debug", "stripped")
    }
    assert len(entries) == len(truth["cases"]) * 4

    saved_root = os.environ.get("PATCHLENS_PLX_CORPUS")
    debug_helpers: dict[tuple[str, str], set[int]] = {}
    debug_plxs: dict[tuple[str, str], Path] = {}
    stripped_entries: dict[tuple[str, str], set[int]] = {}
    for index, entry in enumerate(entries):
        binary = corpus / entry["path"]
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == entry["sha256"]
        output = (
            Path(saved_root)
            / entry["case_id"]
            / target
            / entry["side"]
            / entry["symbols"]
            / "sample.plx"
            if saved_root
            else tmp_path / f"{index}.plx"
        )
        project = tmp_path / f"project-{index}"
        export_plx(binary, output, project, use_symbols=entry["symbols"] == "debug")
        assert _core.validate_plx(str(output)) == [], entry["path"]

        with closing(sqlite3.connect(output)) as connection:
            assert connection.execute("SELECT sha256 FROM program").fetchone() == (
                entry["sha256"],
            )
            assert connection.execute("SELECT COUNT(*) FROM function").fetchone()[0] > 0
            assert connection.execute("SELECT COUNT(*) FROM insn").fetchone()[0] > 0
            key = (entry["case_id"], entry["side"])
            functions = connection.execute(
                "SELECT entry_rva, name, name_source FROM function"
            ).fetchall()
            if entry["symbols"] == "debug":
                debug_plxs[key] = output
                debug_helpers[key] = {
                    rva for rva, name, _ in functions if name in SHARED_NAMES
                }
                assert len(debug_helpers[key]) == len(SHARED_NAMES), entry["path"]
            else:
                assert all(name not in SHARED_NAMES for _, name, _ in functions)
                stripped_entries[key] = {
                    rva for rva, _, source in functions if source == "inferred"
                }
            if target == "pe-x64" and entry["symbols"] == "debug":
                assert connection.execute(
                    "SELECT symbol_source FROM program"
                ).fetchone() == ("pdb",)
                names = {name for _, name, _ in functions}
                assert PDB_NAMES <= names, (entry["path"], sorted(PDB_NAMES - names))

    # Compare same-side siblings. Native unwind metadata should recover these
    # uncalled functions even though their names are absent from stripped files.
    assert debug_helpers.keys() == stripped_entries.keys()
    for key, expected in debug_helpers.items():
        missing = expected - stripped_entries[key]
        assert not missing, (target, key, sorted(missing))

    rules = load_rules()
    active = {rule.id for rule in rules}
    patch_cases = {case["id"] for case in truth["cases"] if case["kind"] == "patch"}
    assert len(patch_cases) == 13
    assert TOP_ONE_CASES <= patch_cases
    assert {f"generic.{case_id}" for case_id in TOP_ONE_CASES} <= active
    for case in truth["cases"]:
        case_id = case["id"]
        session = tmp_path / f"{case_id}.pldb"
        _core.match_and_diff(
            str(debug_plxs[case_id, "old"]),
            str(debug_plxs[case_id, "new"]),
            str(session),
            "{}",
        )
        with closing(sqlite3.connect(session)) as connection:
            matches = connection.execute(
                """SELECT match.changed, view.view_zst
                   FROM function_match AS match
                   LEFT JOIN function_view AS view ON view.match_id = match.id
                   WHERE match.kind = 'matched'
                       AND match.old_name = 'patchlens_case'
                       AND match.new_name = 'patchlens_case'"""
            ).fetchall()
        assert len(matches) == 1, (target, case_id, matches)
        changed, data = matches[0]
        hits = set()
        if changed:
            view = decode_function_view(data)
            for rule in rules:
                hit = evaluate(rule, view)
                if hit is not None:
                    assert hit.evidence, (target, case_id, rule.id)
                    hits.add(hit.rule_id)
        expected_hits = (
            {f"generic.{case_id}"} & active if case["kind"] == "patch" else set()
        )
        assert hits == expected_hits, (target, case_id, hits, expected_hits)
        if case_id in patch_cases:
            _assert_triage(
                session,
                case["fixed_functions"],
                max_rank=1 if case_id in TOP_ONE_CASES else 5,
                context=(target, case_id),
            )


def _assert_triage(
    session: Path,
    fixed_functions: list[str],
    *,
    max_rank: int,
    context: tuple[str, str],
) -> None:
    candidates = patchlens.open(session).triage()
    assert fixed_functions and candidates, context
    assert [entry.rank for entry in candidates] == list(
        range(1, len(candidates) + 1)
    ), context
    for entry in candidates:
        assert set(entry.breakdown) == {
            "rules",
            "magnitude",
            "reach",
            "advisory",
            "noise",
        }, (context, entry)
        assert entry.breakdown["advisory"] == 0.0, (context, entry)
        assert entry.score == pytest.approx(
            fsum(entry.breakdown.values()), abs=1e-9, rel=0
        ), (
            context,
            entry,
        )
    for name in fixed_functions:
        fixed = [
            entry
            for entry in candidates
            if entry.old.name == name and entry.new.name == name
        ]
        assert len(fixed) == 1, (context, name, candidates)
        assert fixed[0].old.rva is not None and fixed[0].new.rva is not None, (
            context,
            fixed,
        )
        assert fixed[0].rank <= max_rank, (context, max_rank, fixed)


def _dump_without_timestamp(path: Path) -> list[str]:
    with closing(sqlite3.connect(path)) as connection:
        return [
            line
            for line in connection.iterdump()
            if not line.startswith("INSERT INTO \"meta\" VALUES('created_at',")
        ]


def test_exports_match_between_fresh_projects(corpus: Path, tmp_path: Path) -> None:
    binary = corpus / "added-length-check/pe-x64/new/debug/sample.dll"
    first = tmp_path / "first.plx"
    second = tmp_path / "second.plx"
    export_plx(binary, first, tmp_path / "first-project")
    export_plx(binary, second, tmp_path / "second-project")

    assert _dump_without_timestamp(first) == _dump_without_timestamp(second)


def test_real_backend_second_call_hits_cache_within_two_seconds(
    corpus: Path, tmp_path: Path
) -> None:
    binary = corpus / "added-length-check/elf-x86_64-gcc/new/debug/sample.so"
    backend = GhidraBackend(tmp_path / ".cache" / "patchlens")
    output = backend.export_cached(binary)
    stamp = output.stat().st_mtime_ns

    with closing(sqlite3.connect(output)) as connection:
        branches = connection.execute(
            """SELECT edge.kind FROM edge
               JOIN block ON edge.src_block = block.id
               JOIN function ON function.id = block.function_id
               WHERE function.name = 'patchlens_case' ORDER BY edge.kind"""
        ).fetchall()
        assert branches == [("false",), ("true",)]
        assert connection.execute("SELECT COUNT(*) FROM call").fetchone()[0] > 0
        assert connection.execute("SELECT COUNT(*) FROM ref").fetchone()[0] > 0
        assert connection.execute("SELECT COUNT(*) FROM ir_summary").fetchone()[0] > 0

    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert (
        len(list((backend.cache_dir / "ghidra" / digest).glob("*/analysis.gpr"))) == 1
    )

    started = perf_counter()
    cached = backend.export_cached(binary)
    elapsed = perf_counter() - started

    assert cached == output
    assert cached.stat().st_mtime_ns == stamp
    assert elapsed < 2.0, elapsed


def test_validation_failure_preserves_previous_output(
    corpus: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    binary = corpus / "added-length-check/elf-x86_64-gcc/new/debug/sample.so"
    output = tmp_path / "result.plx"
    output.write_bytes(b"previous output")
    monkeypatch.setattr(
        _core, "validate_plx", lambda _path: ["synthetic validation issue"]
    )

    code = main(
        [str(binary), "--out", str(output), "--project-dir", str(tmp_path / "project")]
    )

    assert code == 5
    assert "synthetic validation issue" in capsys.readouterr().err
    assert output.read_bytes() == b"previous output"
    assert not list(tmp_path.glob(".patchlens-export-*"))


@pytest.mark.parametrize("locator", ["debuglink", "build-id"])
def test_explicit_local_dwarf_is_loaded(
    corpus: Path, tmp_path: Path, locator: str
) -> None:
    source = corpus / "added-length-check/elf-x86_64-gcc/new/debug/sample.so"
    symbols = tmp_path / "symbols"
    elf = tmp_path / "detached.so"
    output = tmp_path / "result.plx"
    strip = ["objcopy", "--strip-debug"]
    if locator == "debuglink":
        debug = symbols / "sample.so.debug"
        strip.append(f"--add-gnu-debuglink={debug}")
    else:
        notes = subprocess.check_output(
            ["readelf", "--notes", source], text=True, env={**os.environ, "LC_ALL": "C"}
        )
        build_id = notes.split("Build ID: ", 1)[1].splitlines()[0]
        debug = symbols / ".build-id" / build_id[:2] / f"{build_id[2:]}.debug"
    debug.parent.mkdir(parents=True)
    subprocess.run(["objcopy", "--only-keep-debug", source, debug], check=True)
    subprocess.run([*strip, str(source), str(elf)], check=True)

    export_plx(elf, output, tmp_path / "project", symbols_dir=symbols)

    assert _core.validate_plx(str(output)) == []
    with closing(sqlite3.connect(output)) as connection:
        assert connection.execute("SELECT symbol_source FROM program").fetchone() == (
            "dwarf",
        )
