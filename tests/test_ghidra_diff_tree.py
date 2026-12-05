import json
import os
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import patchlens
import pytest

pytestmark = pytest.mark.ghidra

_ROOT = Path(__file__).resolve().parents[1]
_TARGET = "elf-x86_64-gcc"
# Tree path -> synthetic case. The noise case sorts first, so a ranking by
# file order instead of by score would put its change on top.
_CHANGED = {
    "lib/a-telemetry.so": "telemetry",
    "lib/b-length.so": "added-length-check",
    "usr/lib/c-null.so": "null-check",
}


def _sample(corpus: Path, case: str, side: str) -> Path:
    path = corpus / case / _TARGET / side / "debug/sample.so"
    assert path.is_file(), "Build the synthetic inputs with `just synth`"
    return path


def _copy(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def test_synthetic_tree_ranks_fixes_across_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", _ROOT / "testdata/synth/out"))
    old, new = tmp_path / "v1", tmp_path / "v2"
    for name, case in _CHANGED.items():
        _copy(_sample(corpus, case, "old"), old / name)
        _copy(_sample(corpus, case, "new"), new / name)
    unchanged = _sample(corpus, "function-layout", "old")
    _copy(unchanged, old / "lib/same.so")
    _copy(unchanged, new / "lib/same.so")
    _copy(_sample(corpus, "signed-to-unsigned", "old"), old / "lib/removed.so")

    monkeypatch.delenv("PATCHLENS_CACHE_DIR", raising=False)
    config = {"cache_dir": str(tmp_path / "cache")}
    session = patchlens.diff_tree(
        old, new, out=tmp_path / "tree.pldb", config=config, jobs=3
    )
    with closing(sqlite3.connect(session.path)) as db:
        assert db.execute("SELECT path, status FROM pair ORDER BY id").fetchall() == [
            ("lib/a-telemetry.so", "changed"),
            ("lib/b-length.so", "changed"),
            ("lib/removed.so", "removed"),
            ("lib/same.so", "same"),
            ("usr/lib/c-null.so", "changed"),
        ]
        assert db.execute(
            "SELECT DISTINCT pair_id FROM side ORDER BY 1"
        ).fetchall() == [(1,), (2,), (5,)]

    ranked = session.triage()
    assert [candidate.rank for candidate in ranked] == list(range(1, len(ranked) + 1))
    assert all(
        earlier.score >= later.score
        for earlier, later in zip(ranked, ranked[1:], strict=False)
    )
    # Both fixes outrank every change in the noise case.
    assert {(item.file, item.new.name) for item in ranked[:2]} == {
        ("lib/b-length.so", "patchlens_case"),
        ("usr/lib/c-null.so", "patchlens_case"),
    }
    assert "lib/a-telemetry.so" in {item.file for item in ranked[2:]}

    # Pseudocode comes from the saved analysis project of the candidate's own pair.
    (fix,) = [item for item in ranked[:2] if item.file == "usr/lib/c-null.so"]
    unified = session.function_diff(fix).pseudocode.unified()
    assert any(line.startswith("+") for line in unified.splitlines()), unified
    with closing(sqlite3.connect(session.path)) as db:
        (projects,) = db.execute(
            "SELECT value FROM meta WHERE key = 'pseudocode_projects'"
        ).fetchone()
    assert set(json.loads(projects)) == {"1", "2", "5"}

    # A directory comparison scores each change as its own comparison does.
    for name in _CHANGED:
        single = patchlens.diff(
            old / name,
            new / name,
            out=tmp_path / f"{Path(name).stem}.pldb",
            config=config,
        )
        alone = {(item.old.rva, item.new.rva): item.score for item in single.triage()}
        found = {
            (item.old.rva, item.new.rva): item.score
            for item in ranked
            if item.file == name
        }
        assert found.keys() == alone.keys()
        for key, score in alone.items():
            assert found[key] == pytest.approx(score)
