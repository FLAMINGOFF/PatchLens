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


def test_decompiles_changed_function_on_demand_and_saves_line_spans(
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

    pseudocode = session.function_diff(match_id).pseudocode
    unified = pseudocode.unified()
    # The decompiler renders the synthetic input > 32 guard as its inverse.
    assert re.search(
        r"^\+\s*if\s*\(\w+\s*<\s*(?:0x21|33)\s*\)", unified, re.MULTILINE
    ), unified
    assert pseudocode.old.lines
    assert pseudocode.new.text is not None
    guard_line = next(
        line
        for line, text in enumerate(pseudocode.new.text.splitlines(), 1)
        if re.search(r"\bif\s*\(\w+\s*<\s*(?:0x21|33)\s*\)", text)
    )
    guard_spans = [span for span in pseudocode.new.lines if span.line == guard_line]
    debug_blocks = initial_view["new"]["blocks"]
    assert guard_spans
    assert all(
        any(
            block["start_rva"] <= span.min_rva <= span.max_rva < block["end_rva"]
            for block in debug_blocks
        )
        for span in guard_spans
    )

    cache.rename(tmp_path / "unavailable-cache")
    monkeypatch.delenv("GHIDRA_INSTALL_DIR")
    reopened = patchlens.open(session.path)
    saved = reopened.function_diff(match_id).pseudocode
    assert saved.unified() == unified
    assert saved.old.lines == pseudocode.old.lines
    assert saved.new.lines == pseudocode.new.lines
