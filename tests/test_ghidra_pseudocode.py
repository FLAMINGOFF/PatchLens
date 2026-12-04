import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import patchlens
import pytest
from patchlens.session._views import decode_function_view

pytestmark = pytest.mark.ghidra

ROOT = Path(__file__).resolve().parents[1]


def test_decompiles_changed_function_on_demand_and_saves_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    profile = corpus / "added-length-check" / "elf-x86_64-gcc"
    old = profile / "old/debug/sample.so"
    new = profile / "new/debug/sample.so"
    assert old.is_file() and new.is_file(), "Build the inputs with `just synth`"

    cache = tmp_path / "cache"
    monkeypatch.delenv("PATCHLENS_CACHE_DIR", raising=False)
    session = patchlens.diff(
        old,
        new,
        out=tmp_path / "session.pldb",
        config={"cache_dir": str(cache)},
    )
    with closing(sqlite3.connect(session.path)) as db:
        matches = db.execute(
            """SELECT fm.id, fv.view_zst
               FROM function_match AS fm
               JOIN function_view AS fv ON fv.match_id = fm.id
               WHERE fm.kind = 'matched' AND fm.changed = 1
                   AND fm.old_name = 'patchlens_case'
                   AND fm.new_name = 'patchlens_case'"""
        ).fetchall()
    assert len(matches) == 1
    match_id, view_zst = matches[0]
    initial_view = decode_function_view(view_zst)
    assert initial_view["old"]["pseudocode"] is None
    assert initial_view["new"]["pseudocode"] is None

    unified = session.function_diff(match_id).pseudocode.unified()
    # The decompiler renders the synthetic input > 32 guard as its inverse.
    assert re.search(
        r"^\+\s*if\s*\(\w+\s*<\s*(?:0x21|33)\s*\)", unified, re.MULTILINE
    ), unified

    cache.rename(tmp_path / "unavailable-cache")
    monkeypatch.delenv("GHIDRA_INSTALL_DIR")
    reopened = patchlens.open(session.path)
    assert reopened.function_diff(match_id).pseudocode.unified() == unified
