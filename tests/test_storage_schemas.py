import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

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


def test_optional_pseudocode_lines_schema() -> None:
    schema_path = PLDB_SCHEMA.with_suffix(".schema.json")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/Pseudocode"}
    )
    code = {"status": "ok", "text": "void fixture(void) {}\n"}
    first = {"line": 1, "min_rva": 16, "max_rva": 18}
    second = {"line": 1, "min_rva": 128, "max_rva": 128}
    validator.validate(code)
    validator.validate({**code, "lines": [first, second]})
    assert not validator.is_valid({**code, "lines": [{**first, "line": 0}]})
    assert not validator.is_valid({**code, "text": None, "lines": [first]})
    assert not validator.is_valid({"status": "timeout", "text": None, "lines": [first]})
