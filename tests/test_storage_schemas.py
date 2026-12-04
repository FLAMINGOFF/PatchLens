import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

PLDB_SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "pldb-v1.sql"


def test_pldb_v1_pair_sides() -> None:
    with closing(sqlite3.connect(":memory:")) as session:
        session.execute("PRAGMA foreign_keys = ON")
        session.executescript(PLDB_SCHEMA.read_text(encoding="utf-8"))
        assert session.execute("PRAGMA user_version").fetchone() == (1,)

        session.execute("INSERT INTO pair (id, status) VALUES (1, 'changed')")
        insert_side = """
            INSERT INTO side (pair_id, side, sha256, file_name, program_json)
            VALUES (?, ?, ?, 'minimal.bin', '{}')
        """
        session.executemany(insert_side, [(1, "old", "a" * 64), (1, "new", "b" * 64)])
        assert session.execute(
            "SELECT side, sha256 FROM side ORDER BY side"
        ).fetchall() == [
            ("new", "b" * 64),
            ("old", "a" * 64),
        ]

        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE constraint failed"):
            session.execute(insert_side, (1, "old", "c" * 64))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            session.execute(insert_side, (1, "other", "c" * 64))
        with pytest.raises(
            sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"
        ):
            session.execute(insert_side, (2, "old", "c" * 64))
