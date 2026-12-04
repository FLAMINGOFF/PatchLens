import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import zstandard
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.plx import create_plx

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "testdata/fixtures/plx/minimal.sql"
SESSION_SQL = ROOT / "schemas/pldb-v1.sql"
SESSION_JSON = ROOT / "schemas/pldb-v1.schema.json"
CONFIG = {
    "features": {"ngram_size": 2},
    "matcher": {"min_similarity": 0.56},
    "differ": {"top_k": 8},
}
PSEUDOCODE = {
    "old": "unsigned patchlens_case(void) {\n    return return_one();\n}\n",
    "new": "unsigned patchlens_case(unsigned value) {\n    if (!value) return 2;\n    return return_zero();\n}\n",
}

BRANCHED_CASE = """
DELETE FROM edge WHERE src_block = 3;
DELETE FROM call WHERE caller_id = 3;
DELETE FROM insn WHERE block_id IN (3, 4);
UPDATE function SET size = 16, n_blocks = 3, n_insns = 6 WHERE id = 3;
UPDATE function_chunk SET end_rva = 32 WHERE function_id = 3;
UPDATE block SET end_rva = 20, n_insns = 2 WHERE id = 3;
UPDATE block SET start_rva = 20, end_rva = 26, n_insns = 2 WHERE id = 4;
INSERT INTO block VALUES (5, 3, 26, 32, 2, 2);
INSERT INTO insn VALUES
    (3, 0, 16, X'85ff', 'test', 'edi, edi', 'test edi edi'),
    (3, 1, 18, X'7406', 'jz', '0x40001a', 'jz bb:2'),
    (4, 0, 20, X'e8e7ffffff', 'call', '0x400000', 'call fn:1'),
    (4, 1, 25, X'c3', 'ret', '', 'ret'),
    (5, 0, 26, X'b802000000', 'mov', 'eax, 2', 'mov eax 0x2'),
    (5, 1, 31, X'c3', 'ret', '', 'ret');
INSERT INTO edge (src_block, dst_block, kind) VALUES (3, 4, 'false'), (3, 5, 'true');
INSERT INTO call (caller_id, site_index, site_rva, callee_id, kind) VALUES (3, 0, 20, 1, 'direct');
INSERT INTO ref VALUES (3, 5, 26, 'const', '0x2');
"""


def _build_plx(path: Path, side: str) -> None:
    new = side == "new"
    with create_plx(path) as db:
        script = "BEGIN;\n" + FIXTURE.read_text(encoding="utf-8")
        db.executescript(script + (BRANCHED_CASE if new else ""))
        db.execute(
            "UPDATE program SET sha256 = ?, file_name = ?, file_size = 46, symbol_source = 'dwarf'",
            (("b" if new else "a") * 64, f"{side}.bin"),
        )
        db.execute("UPDATE function SET name_source = 'dwarf'")
        db.execute("UPDATE function SET name = 'patchlens_case' WHERE id = 3")
        db.execute(
            """INSERT INTO function (id, entry_rva, name, name_source, size, n_blocks, n_insns)
            VALUES (4, 40, ?, 'dwarf', 6, 1, 2)""",
            ("added_constant" if new else "retired_constant",),
        )
        db.execute("INSERT INTO function_chunk VALUES (4, 40, 46)")
        db.execute("INSERT INTO block VALUES (6, 4, 40, 46, 2, 3)")
        value = 4 if new else 3
        db.execute(
            """INSERT INTO insn VALUES
            (6, 0, 40, ?, 'mov', ?, ?),
            (6, 1, 45, X'c3', 'ret', '', 'ret')""",
            (bytes([0xB8, value, 0, 0, 0]), f"eax, {value}", f"mov eax 0x{value:x}"),
        )
        pseudocode = zstandard.ZstdCompressor().compress(PSEUDOCODE[side].encode())
        db.execute("INSERT INTO pseudocode VALUES (3, 'ok', ?)", (pseudocode,))
    assert _core.validate_plx(str(path)) == []


def _catalog(db: sqlite3.Connection) -> list[tuple[str, str, str, str]]:
    return db.execute(
        """SELECT type, name, tbl_name, sql FROM sqlite_schema
           WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"""
    ).fetchall()


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _snapshot(db: sqlite3.Connection) -> dict[str, list[tuple[object, ...]]]:
    rows = {}
    for kind, table, _, _ in _catalog(db):
        if kind != "table":
            continue
        columns = db.execute(
            "SELECT name, pk FROM pragma_table_info(?) ORDER BY cid", (table,)
        ).fetchall()
        primary_key = sorted((pk, name) for name, pk in columns if pk > 0)
        ordering = [name for _, name in primary_key] or [name for name, _ in columns]
        order = ", ".join(_quote(name) for name in ordering)
        exclude_timestamp = " WHERE key != 'created_at'" if table == "meta" else ""
        rows[table] = db.execute(
            f"SELECT * FROM {_quote(table)}{exclude_timestamp} ORDER BY {order}"
        ).fetchall()
    return rows


def _validate_definition(
    schema: dict[str, object], definition: str, value: object
) -> None:
    Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": f"#/$defs/{definition}"}
    ).validate(value)


def _assert_contents(db: sqlite3.Connection) -> None:
    with closing(sqlite3.connect(":memory:")) as schema:
        schema.executescript(SESSION_SQL.read_text(encoding="utf-8"))
        assert _catalog(db) == _catalog(schema)
    assert db.execute("PRAGMA user_version").fetchone() == (1,)
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("SELECT id, status FROM pair").fetchall() == [(1, "changed")]

    schema_json = json.loads(SESSION_JSON.read_text(encoding="utf-8"))
    meta = dict(db.execute("SELECT key, value FROM meta"))
    assert meta["schema_version"] == "1"
    assert meta["created_at"]
    config = json.loads(meta["config_json"])
    _validate_definition(schema_json, "Config", config)
    assert config == CONFIG

    sides = db.execute(
        "SELECT side, sha256, file_name, plx_path, program_json FROM side ORDER BY side"
    ).fetchall()
    assert [side[:4] for side in sides] == [
        ("new", "b" * 64, "new.bin", None),
        ("old", "a" * 64, "old.bin", None),
    ]
    for _, digest, file_name, _, raw_program in sides:
        program = json.loads(raw_program)
        _validate_definition(schema_json, "Program", program)
        assert (program["sha256"], program["file_name"], program["image_base"]) == (
            digest,
            file_name,
            0x400000,
        )

    matches = db.execute(
        """SELECT old_fid, new_fid, old_rva, new_rva, kind, old_name, new_name
           FROM function_match"""
    ).fetchall()
    assert set(matches) == {
        (1, 1, 0, 0, "matched", "return_zero", "return_zero"),
        (2, 2, 4, 4, "matched", "return_one", "return_one"),
        (3, 3, 16, 16, "matched", "patchlens_case", "patchlens_case"),
        (4, None, 40, None, "removed", "retired_constant", None),
        (None, 4, None, 40, "added", None, "added_constant"),
    }
    for (raw_evidence,) in db.execute("SELECT evidence FROM function_match"):
        _validate_definition(schema_json, "Evidence", json.loads(raw_evidence))
    match_id, changed, stage, raw_evidence = db.execute(
        "SELECT id, changed, stage, evidence FROM function_match WHERE old_fid = 3 AND new_fid = 3"
    ).fetchone()
    assert changed == 1 and stage == "anchor_name"
    assert json.loads(raw_evidence) == [
        {"kind": "name", "name": "patchlens_case"},
        {"kind": "confidence_inputs", "margin": 0.0, "neighbor_agreement": 0.0},
    ]
    assert db.execute(
        """SELECT old_fid, changed FROM function_match
           WHERE kind = 'matched' AND old_fid IN (1, 2) ORDER BY old_fid"""
    ).fetchall() == [(1, 0), (2, 0)]

    blocks = db.execute(
        "SELECT old_block, new_block, status FROM block_match WHERE match_id = ?",
        (match_id,),
    ).fetchall()
    assert (3, 3, "modified") in blocks
    altered_edges = db.execute(
        "SELECT side, src_block, dst_block FROM edge_change WHERE match_id = ?",
        (match_id,),
    ).fetchall()
    assert ("old", 3, 4) in altered_edges
    assert ("new", 3, 5) in altered_edges
    edits = db.execute(
        "SELECT old_text, new_text FROM insn_edit WHERE match_id = ?", (match_id,)
    ).fetchall()
    assert any(new and new.startswith("jz ") for _, new in edits)
    assert any(old == "call 0x400004" for old, _ in edits)

    summary = db.execute(
        """SELECT insns_changed, edges_changed, calls_added, calls_removed, noise_tags
           FROM diff_summary WHERE match_id = ?""",
        (match_id,),
    ).fetchone()
    assert summary[0] == len(edits)
    assert 0 < summary[1] <= len(altered_edges)
    for raw in summary[2:4]:
        _validate_definition(schema_json, "NameList", json.loads(raw))
    _validate_definition(schema_json, "NoiseTags", json.loads(summary[4]))
    assert json.loads(summary[2]) == ["return_zero"]
    assert json.loads(summary[3]) == ["return_one"]

    views = {}
    for kind, view_id, view_zst in db.execute(
        "SELECT kind, match_id, view_zst FROM function_view JOIN function_match ON id = match_id"
    ):
        payload = json.loads(
            zstandard.ZstdDecompressor().decompress(view_zst, max_output_size=1_000_000)
        )
        _validate_definition(schema_json, "FunctionView", payload)
        assert kind not in views
        views[kind] = (view_id, payload)
    assert set(views) == {"matched", "added", "removed"}
    view_id, view = views["matched"]
    assert view_id == match_id
    for side, expected_blocks, expected_edges, expected_insns in (
        ("old", [3, 4], [(3, 4, "fallthrough")], 2),
        ("new", [3, 4, 5], [(3, 4, "false"), (3, 5, "true")], 6),
    ):
        branch = view[side]
        assert branch["function"]["name"] == "patchlens_case"
        assert [row["id"] for row in branch["blocks"]] == expected_blocks
        assert [
            (row["src_block"], row["dst_block"], row["kind"]) for row in branch["edges"]
        ] == expected_edges
        assert len(branch["instructions"]) == expected_insns
        assert branch["pseudocode"] == {"status": "ok", "text": PSEUDOCODE[side]}
    assert view["new"]["instructions"][0]["bytes"] == "85ff"
    assert view["diff"]["changed"] is True
    assert len(view["diff"]["insns"]) == len(edits)
    for kind, present, absent, name in (
        ("added", "new", "old", "added_constant"),
        ("removed", "old", "new", "retired_constant"),
    ):
        view_id, view = views[kind]
        assert view[absent] is None and view["diff"] is None
        assert view[present]["function"]["name"] == name
        assert view[present]["pseudocode"] is None
        assert db.execute(
            "SELECT old_block, new_block, status FROM block_match WHERE match_id = ?",
            (view_id,),
        ).fetchall() == [
            (None, 6, "added") if kind == "added" else (6, None, "removed")
        ]
        assert db.execute(
            "SELECT insns_changed FROM diff_summary WHERE match_id = ?", (view_id,)
        ).fetchone() == (2,)
    for deferred in (
        "ast_edit",
        "advisory",
        "finding",
        "rule_hit",
        "hypothesis",
        "annotation",
    ):
        assert db.execute(f"SELECT COUNT(*) FROM {_quote(deferred)}").fetchone() == (0,)


def test_match_and_diff_writes_a_complete_deterministic_session(tmp_path: Path) -> None:
    old = tmp_path / "old.plx"
    new = tmp_path / "new.plx"
    first = tmp_path / "first output.pldb"
    second = tmp_path / "second output.pldb"
    _build_plx(old, "old")
    _build_plx(new, "new")
    summaries = [
        _core.match_and_diff(str(old), str(new), str(out), json.dumps(CONFIG))
        for out in (first, second)
    ]
    for summary in summaries:
        assert summary["old_functions"] == summary["new_functions"] == 4
        assert summary["anchors"] == 3
        assert summary["removed"] == summary["added"] == 1
        elapsed = summary["elapsed_seconds"]
        assert isinstance(elapsed, dict)
        assert set(elapsed) == {"features", "matching", "diff", "write"}
        assert all(
            isinstance(value, float) and value >= 0 for value in elapsed.values()
        )
    assert {
        key: value for key, value in summaries[0].items() if key != "elapsed_seconds"
    } == {key: value for key, value in summaries[1].items() if key != "elapsed_seconds"}

    # Read the session without access to either source PLX.
    old.unlink()
    new.unlink()
    with (
        closing(sqlite3.connect(first)) as first_db,
        closing(sqlite3.connect(second)) as second_db,
    ):
        _assert_contents(first_db)
        assert _catalog(first_db) == _catalog(second_db)
        assert _snapshot(first_db) == _snapshot(second_db)


def test_match_and_diff_bad_config_preserves_the_existing_output(
    tmp_path: Path,
) -> None:
    old = tmp_path / "old.plx"
    new = tmp_path / "new.plx"
    out = tmp_path / "session.pldb"
    _build_plx(old, "old")
    _build_plx(new, "new")
    _core.match_and_diff(str(old), str(new), str(out), "{}")
    original = out.read_bytes()
    with pytest.raises(ValueError, match="(?i)config|n-?gram"):
        _core.match_and_diff(
            str(old), str(new), str(out), '{"features":{"ngram_size":0}}'
        )
    assert out.read_bytes() == original


def test_match_and_diff_failed_view_write_preserves_the_existing_output(
    tmp_path: Path,
) -> None:
    old = tmp_path / "old.plx"
    new = tmp_path / "new.plx"
    out = tmp_path / "session.pldb"
    _build_plx(old, "old")
    _build_plx(new, "new")
    _core.match_and_diff(str(old), str(new), str(out), "{}")
    original = out.read_bytes()

    # PLX validation accepts the row; the staged view writer decodes its payload.
    with closing(sqlite3.connect(new)) as db, db:
        db.execute(
            "UPDATE pseudocode SET text_zst = ? WHERE function_id = 3",
            (b"not a zstd frame",),
        )
    assert _core.validate_plx(str(new)) == []

    with pytest.raises(OSError, match="Unknown frame descriptor"):
        _core.match_and_diff(str(old), str(new), str(out), "{}")
    assert out.read_bytes() == original
    assert set(tmp_path.iterdir()) == {old, new, out}
