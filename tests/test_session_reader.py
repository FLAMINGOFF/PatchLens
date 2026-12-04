import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import zstandard
from patchlens.errors import PatchLensError
from patchlens.session import open_session

_DDL = Path(__file__).resolve().parents[1] / "schemas/pldb-v1.sql"


def _create_session(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(_DDL.read_text(encoding="utf-8"))
        db.executemany(
            "INSERT INTO meta VALUES (?, ?)",
            [
                ("schema_version", "1"),
                ("patchlens_version", "0.1.0"),
                ("matcher_version", "0.1.0"),
                ("created_at", "2026-12-04T00:00:00Z"),
                ("config_json", "{}"),
            ],
        )
        db.execute("INSERT INTO pair VALUES (1, NULL, 'changed')")
        for side in ("old", "new"):
            digest = ("a" if side == "old" else "b") * 64
            program = {
                "sha256": digest,
                "file_name": f"{side}.bin",
                "file_size": 0,
                "format": "raw",
                "arch": "x86_64",
                "bits": 64,
                "endian": "le",
                "image_base": 0,
                "compiler": None,
                "symbol_source": "none",
                "debug_id": None,
                "version_info": None,
            }
            db.execute(
                "INSERT INTO side VALUES (1, ?, ?, ?, NULL, ?)",
                (side, digest, program["file_name"], json.dumps(program)),
            )
        db.executemany(
            """INSERT INTO function_match
               (id, pair_id, old_fid, new_fid, kind, changed, evidence)
               VALUES (?, 1, ?, ?, ?, ?, '[]')""",
            [
                (1, 1, 1, "matched", 0),
                (2, 2, 2, "matched", 1),
                (3, 3, None, "removed", 1),
            ],
        )
        view: dict[str, object] = {
            "schema": "patchlens.function_view/v1",
            "old": {
                "function": {
                    "id": 3,
                    "entry_rva": 0,
                    "name": None,
                    "name_source": "inferred",
                    "demangled": None,
                    "size": 0,
                    "n_blocks": 0,
                    "n_insns": 0,
                    "flags": 0,
                },
                "chunks": [],
                "blocks": [],
                "edges": [],
                "instructions": [],
                "calls": [],
                "references": [],
                "tags": [],
                "ir_summary": None,
                "pseudocode": None,
            },
            "new": None,
            "diff": None,
        }
        payload = zstandard.ZstdCompressor().compress(json.dumps(view).encode())
        db.execute("INSERT INTO function_view VALUES (3, ?)", (payload,))


def test_reads_counts_from_an_escaped_local_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "会话 #&%26.pldb"
    _create_session(path)
    original = path.read_bytes()
    monkeypatch.chdir(tmp_path)
    session = open_session(path.name)

    assert session.path == path.resolve()
    assert session.summary() == {
        "schema_version": 1,
        "pairs": 1,
        "function_matches": 3,
        "changed": 2,
        "by_kind": {
            "matched": 2,
            "added": 0,
            "removed": 1,
            "inlined": 0,
            "extracted": 0,
            "merged": 0,
        },
        "function_views": 1,
    }
    assert path.read_bytes() == original

    # The retained Session releases its read transaction and observes future data.
    with closing(sqlite3.connect(path)) as writer, writer:
        writer.execute("BEGIN EXCLUSIVE")
        writer.execute(
            """INSERT INTO function_match (id, pair_id, new_fid, kind, changed, evidence)
               VALUES (4, 1, 3, 'added', 1, '[]')"""
        )
    assert session.summary()["by_kind"]["added"] == 1


def test_rejects_missing_non_sqlite_and_unsupported_inputs(tmp_path: Path) -> None:
    missing = tmp_path / "missing.pldb"
    text = tmp_path / "text.pldb"
    text.write_text("synthetic text", encoding="utf-8")
    unknown = tmp_path / "unknown.pldb"
    _create_session(unknown)
    with closing(sqlite3.connect(unknown)) as writer, writer:
        writer.execute("PRAGMA user_version = 2")

    for path in (missing, tmp_path, text, unknown):
        with pytest.raises(PatchLensError) as caught:
            open_session(path)
        assert caught.value.exit_code == 2
    assert not missing.exists()


@pytest.mark.parametrize(
    ("sql", "detail"),
    [
        ("DROP TABLE function_view", "missing tables"),
        ("ALTER TABLE side RENAME COLUMN sha256 TO digest", "invalid columns"),
        (
            "DROP TABLE function_view; "
            "CREATE TABLE function_view (match_id INTEGER PRIMARY KEY, view_zst BLOB NOT NULL)",
            "foreign key declarations",
        ),
        ("DELETE FROM meta WHERE key = 'created_at'", "required metadata"),
        (
            "UPDATE meta SET value = '2' WHERE key = 'schema_version'",
            "schema version disagrees",
        ),
        (
            "UPDATE meta SET value = '[' WHERE key = 'config_json'",
            "invalid config_json",
        ),
        (
            "UPDATE meta SET value = '[]' WHERE key = 'config_json'",
            "must be a JSON object",
        ),
        ("UPDATE function_view SET match_id = 999", "foreign key check failed"),
    ],
)
def test_rejects_a_malformed_v1_session(tmp_path: Path, sql: str, detail: str) -> None:
    path = tmp_path / "malformed.pldb"
    _create_session(path)
    with closing(sqlite3.connect(path)) as writer, writer:
        writer.execute("PRAGMA foreign_keys = OFF")
        writer.executescript(sql)

    with pytest.raises(PatchLensError, match=detail) as caught:
        open_session(path)
    assert caught.value.exit_code == 5
