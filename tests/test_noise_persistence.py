import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.plx.tagger import tag_plx
from patchlens.session import open_session
from patchlens.session._views import decode_function_view

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"


def _build(path: Path, *, changed: bool, ir_change: bool = False) -> None:
    with create_plx(path) as db:
        db.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))
        db.execute("UPDATE function SET name_source = 'dwarf'")
        if not changed:
            return
        db.executescript(
            """BEGIN;
               UPDATE program SET sha256 = printf('%064d', 2);
               UPDATE function SET size = 9, n_insns = 3 WHERE id = 2;
               UPDATE function_chunk SET end_rva = 13 WHERE function_id = 2;
               UPDATE block SET end_rva = 13, n_insns = 3 WHERE id = 2;
               UPDATE insn SET bytes = X'B802000000', operands = 'eax, 2', norm = 'mov eax 0x2'
                 WHERE block_id = 2 AND idx = 0;
               UPDATE insn SET idx = 2, rva = 12 WHERE block_id = 2 AND idx = 1;
               INSERT INTO insn VALUES (2, 1, 9, X'0FAEE8', 'lfence', '', 'lfence');"""
        )
        tag_plx(db)
        db.executemany(
            "INSERT INTO tag VALUES (2, 2, ?, ?)",
            [
                ("cfg_check", "coarse block annotation"),
                ("noise_site", json.dumps({"tag": "cfg_check", "rva": 4})),
                ("noise_site", json.dumps({"tag": "feature_flag", "rva": 4})),
            ],
        )
        if ir_change:
            db.execute("INSERT INTO ir_summary VALUES (2, 'pcode', '{\"COPY\":2}')")


@pytest.mark.parametrize("ir_change", [False, True])
def test_noise_coverage_preserves_real_edits_in_the_same_block(
    tmp_path: Path, ir_change: bool
) -> None:
    old, new = tmp_path / "old.plx", tmp_path / "new.plx"
    _build(old, changed=False)
    _build(new, changed=True, ir_change=ir_change)
    path = tmp_path / "comparison.pldb"
    _core.match_and_diff(str(old), str(new), str(path), "{}")
    with closing(sqlite3.connect(path)) as db:
        ratio, tags, payload = db.execute(
            """SELECT d.noise_ratio, d.noise_tags, v.view_zst
               FROM function_match AS f JOIN diff_summary AS d ON d.match_id = f.id
               JOIN function_view AS v ON v.match_id = f.id
               WHERE f.old_fid = 2 AND f.new_fid = 2"""
        ).fetchone()
        counts = dict(db.execute("SELECT key, value FROM meta"))
    total = 4 if ir_change else 3
    assert ratio == pytest.approx(1 / total)
    assert json.loads(tags) == ["spectre_fence"]
    assert counts["noise_version"] == "1"
    assert json.loads(counts["noise_summary"]) == {
        "covered": 1,
        "total": total,
        "tags": ["spectre_fence"],
    }
    edits = decode_function_view(payload)["diff"]["insns"]
    assert len(edits) == 2
    assert any(
        edit["old"]
        and edit["old"]["normalized"] == "mov eax 1"
        and edit["new"]["normalized"] == "mov eax 0x2"
        for edit in edits
    )
    assert any(edit["new"]["normalized"] == "lfence" for edit in edits)
    (candidate,) = open_session(path).triage(rules=())
    assert candidate.noise_ratio == pytest.approx(ratio)
    assert candidate.breakdown["noise"] == pytest.approx(-0.3 / total)
