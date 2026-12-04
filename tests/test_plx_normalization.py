import json
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import pytest
from patchlens import _core
from patchlens.backends.ghidra.export import export_plx
from patchlens.bench._symbols import binary_code_layout_matches, read_label_rvas
from patchlens.bench.synth import CORPUS_FUNCTIONS

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ("elf-x86_64-gcc", "elf-x86_64-clang", "elf-aarch64", "pe-x64")
SIDES = ("old", "new")
LAYOUT_FUNCTIONS = {
    "patchlens_case",
    "patchlens_layout_first",
    "patchlens_layout_second",
}
COOKIE_HELPERS = {"__stack_chk_fail", "__security_check_cookie"}


@dataclass(frozen=True)
class Snapshot:
    hashes: dict[int, str]
    encodings: dict[int, list[bytes]]
    labels: dict[str, int]
    stack_cookie: set[int]


@pytest.fixture(scope="module")
def corpus() -> Path:
    path = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    assert (path / "manifest.json").is_file(), "Build the inputs with `just synth`"
    return path


def _snapshot(output: Path) -> Snapshot:
    with closing(sqlite3.connect(output)) as connection:
        named = connection.execute(
            """SELECT id, entry_rva, name FROM function
               WHERE name IS NOT NULL AND name_source != 'inferred'"""
        ).fetchall()
        instructions: dict[int, list[str]] = {}
        encodings: dict[int, list[bytes]] = {}
        for entry, normalized, encoding in connection.execute(
            """SELECT function.entry_rva, insn.norm, insn.bytes FROM function
               JOIN block ON block.function_id = function.id
               JOIN insn ON insn.block_id = block.id
               ORDER BY function.entry_rva, block.start_rva, insn.idx"""
        ):
            instructions.setdefault(entry, []).append(normalized)
            encodings.setdefault(entry, []).append(encoding)
        stack_cookie = {
            entry
            for (entry,) in connection.execute(
                """SELECT function.entry_rva FROM tag
                   JOIN function ON function.id = tag.function_id
                   WHERE tag.tag = 'stack_cookie'"""
            )
        }
    symbols = {function_id: name for function_id, _, name in named}
    return Snapshot(
        hashes={
            entry: _core.normalized_hash(tokens, symbols)
            for entry, tokens in instructions.items()
        },
        encodings=encodings,
        labels={name: entry for _, entry, name in named},
        stack_cookie=stack_cookie,
    )


def _export_pairs(
    corpus: Path, case: str, target: str, work: Path
) -> tuple[dict[str, dict[str, Snapshot]], dict[str, dict[str, int]]]:
    filename = "sample.dll" if target == "pe-x64" else "sample.so"
    exports: dict[str, dict[str, Snapshot]] = {"debug": {}, "stripped": {}}
    labels = {}
    for side in SIDES:
        directory = corpus / case / target / side
        debug = directory / "debug" / filename
        stripped = directory / "stripped" / filename
        assert binary_code_layout_matches(debug, stripped, target)
        for profile, binary in (("debug", debug), ("stripped", stripped)):
            output = work / f"{side}-{profile}.plx"
            export_plx(
                binary,
                output,
                work / f"{side}-{profile}-project",
                use_symbols=profile == "debug",
            )
            exports[profile][side] = _snapshot(output)
        # Refer to debug labels even when comparing the separately analyzed stripped files.
        # PE addresses come from the local PDB loaded in the debug export.
        labels[side] = (
            exports["debug"][side].labels
            if target == "pe-x64"
            else read_label_rvas(debug, target)
        )
        assert CORPUS_FUNCTIONS <= labels[side].keys(), (case, target, side)
    assert labels["old"].keys() == labels["new"].keys()
    return exports, labels


def _paired_labels(
    snapshots: dict[str, Snapshot], labels: dict[str, dict[str, int]]
) -> set[str]:
    return {
        name
        for name in labels["old"]
        if all(labels[side][name] in snapshots[side].hashes for side in SIDES)
    }


@pytest.mark.parametrize("target", TARGETS)
def test_layout_changes_preserve_normalized_hashes(
    corpus: Path, target: str, tmp_path: Path
) -> None:
    exports, labels = _export_pairs(corpus, "function-layout", target, tmp_path)
    first, second = "patchlens_layout_first", "patchlens_layout_second"
    assert labels["old"][first] < labels["old"][second]
    assert labels["new"][first] > labels["new"][second]
    old_entry = labels["old"]["patchlens_case"]
    new_entry = labels["new"]["patchlens_case"]

    for profile, snapshots in exports.items():
        paired = _paired_labels(snapshots, labels)
        assert LAYOUT_FUNCTIONS <= paired, (target, profile)
        if profile == "debug":
            assert paired == labels["old"].keys()
        assert (
            snapshots["old"].encodings[old_entry]
            != snapshots["new"].encodings[new_entry]
        )
        for name in sorted(paired):
            old, new = labels["old"][name], labels["new"][name]
            assert snapshots["old"].hashes[old] == snapshots["new"].hashes[new], (
                target,
                profile,
                name,
            )
            if name not in COOKIE_HELPERS:
                assert old not in snapshots["old"].stack_cookie
                assert new not in snapshots["new"].stack_cookie


@pytest.mark.parametrize("target", TARGETS)
def test_stack_protection_changes_have_stack_cookie_tags(
    corpus: Path, target: str, tmp_path: Path
) -> None:
    exports, labels = _export_pairs(corpus, "stack-cookie", target, tmp_path)
    truth = json.loads((ROOT / "testdata/synth/truth.json").read_text(encoding="utf-8"))
    expected_changed = set(
        next(case for case in truth["cases"] if case["id"] == "stack-cookie")[
            "changed_functions"
        ]
    )
    assert expected_changed

    for profile, snapshots in exports.items():
        paired = _paired_labels(snapshots, labels)
        if profile == "debug":
            assert paired == labels["old"].keys()
        changed = {
            name
            for name in paired
            if snapshots["old"].hashes[labels["old"][name]]
            != snapshots["new"].hashes[labels["new"][name]]
        }
        assert changed == expected_changed, (target, profile, changed)
        for name in sorted(paired - COOKIE_HELPERS):
            old, new = labels["old"][name], labels["new"][name]
            assert old not in snapshots["old"].stack_cookie, (target, profile, name)
            assert (new in snapshots["new"].stack_cookie) == (name in changed), (
                target,
                profile,
                name,
            )
