import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from patchlens import _core
from patchlens.plx import create_plx

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"
_OLD_AST = (
    (0, None, "function", None, 1),
    (1, 0, "return", None, 2),
    (2, 1, "const", "1", 2),
)
_NEW_AST = (
    (0, None, "function", None, 1),
    (1, 0, "if", None, 2),
    (2, 1, "var", "value", 2),
    (3, 0, "return", None, 3),
    (4, 3, "const", "1", 3),
)


@dataclass(frozen=True)
class _Comparison:
    old: Path
    new: Path
    session: Path
    edited: tuple[int, int]
    without_tree: int
    one_sided: int

    def compare(self, ids: list[int], *, swap: bool = False) -> int:
        old, new = (self.new, self.old) if swap else (self.old, self.new)
        return _core.diff_pseudocode(str(old), str(new), str(self.session), ids)

    def rows(self) -> list[tuple[Any, ...]]:
        with closing(sqlite3.connect(self.session)) as db:
            return db.execute(
                """SELECT match_id, op, old_node, new_node, old_line, new_line, detail
                   FROM ast_edit ORDER BY rowid"""
            ).fetchall()


@pytest.fixture
def comparison(tmp_path: Path) -> _Comparison:
    old, new = (tmp_path / f"{name}.plx" for name in ("old", "new"))
    for name, path, tree in (("old", old, _OLD_AST), ("new", new, _NEW_AST)):
        with create_plx(path) as db:
            db.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))
            digest = hashlib.sha256(f"ast-diff-fixture-{name}".encode()).hexdigest()
            db.execute("UPDATE program SET sha256 = ?", (digest,))
            db.executemany(
                """INSERT INTO ast_node (function_id, id, parent, kind, label, line)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                ((function_id, *row) for function_id in (1, 2) for row in tree),
            )
    session = tmp_path / "fixture.pldb"
    _core.match_and_diff(str(old), str(new), str(session), "{}")
    with closing(sqlite3.connect(session)) as db, db:
        match_ids: dict[int, int] = dict(
            db.execute("SELECT old_fid, id FROM function_match WHERE kind = 'matched'")
        )
        (one_sided,) = db.execute(
            """INSERT INTO function_match (pair_id, new_fid, new_rva, kind, changed, evidence)
               VALUES (1, 3, 16, 'added', 1, '[]') RETURNING id"""
        ).fetchone()
        db.executemany(
            "INSERT INTO ast_edit (match_id, op, detail) VALUES (?, 'update', 'previous')",
            (
                (match_id,)
                for match_id in (match_ids[1], match_ids[2], match_ids[3], one_sided)
            ),
        )
        db.execute(
            "INSERT INTO annotation (target, kind, value, created_at) VALUES (?, 'note', 'fixture', '2026-01-01T00:00:00Z')",
            (f"match:{match_ids[1]}",),
        )
    return _Comparison(
        old, new, session, (match_ids[1], match_ids[2]), match_ids[3], one_sided
    )


def test_diff_pseudocode_is_deterministic_and_updates_only_selected_trees(
    comparison: _Comparison,
) -> None:
    first, second = comparison.edited
    before = {path: path.read_bytes() for path in (comparison.old, comparison.new)}
    assert (
        comparison.compare(
            [second, comparison.one_sided, first, comparison.without_tree, second]
        )
        == 2
    )
    saved = comparison.rows()
    previous = {row[0] for row in saved if row[-1] == "previous"}
    assert previous == {comparison.one_sided, comparison.without_tree}
    for match_id in comparison.edited:
        changes = [row for row in saved if row[0] == match_id]
        assert changes
        assert any(
            op in ("insert", "update") and json.loads(detail)["new"]["kind"] == "if"
            for _, op, _, _, _, _, detail in changes
        )
        assert not any(
            (side is not None and side["kind"] in ("return", "const"))
            for row in changes
            for side in json.loads(row[-1]).values()
        )
    assert comparison.compare([first, second]) == 2
    assert comparison.rows() == saved
    assert {path: path.read_bytes() for path in before} == before
    with closing(sqlite3.connect(comparison.session)) as db:
        assert db.execute("SELECT value FROM annotation").fetchone() == ("fixture",)


def test_diff_pseudocode_rejects_bad_selection_and_mismatched_inputs(
    comparison: _Comparison,
) -> None:
    first, second = comparison.edited
    before = comparison.rows()
    assert comparison.compare([]) == 0
    with pytest.raises(ValueError, match="positive"):
        comparison.compare([first, 0])
    with pytest.raises(ValueError, match="Unknown function match ID"):
        comparison.compare([first, 9999])
    with pytest.raises(ValueError, match="PLX inputs do not match"):
        comparison.compare([first], swap=True)
    with closing(sqlite3.connect(comparison.session)) as db, db:
        db.execute(
            "UPDATE function_match SET new_rva = new_rva + 1 WHERE id = ?", (second,)
        )
    with pytest.raises(ValueError, match="PLX inputs do not match"):
        comparison.compare([first, second])
    assert comparison.rows() == before


def test_diff_pseudocode_rollback_covers_sqlite_write_errors(
    comparison: _Comparison,
) -> None:
    first, second = comparison.edited
    before = comparison.rows()
    with closing(sqlite3.connect(comparison.session)) as db, db:
        db.executescript(
            f"""ALTER TABLE ast_edit RENAME TO saved_edits;
                CREATE TABLE ast_edit (
                    match_id INTEGER NOT NULL REFERENCES function_match(id),
                    op TEXT NOT NULL, old_node INTEGER, new_node INTEGER,
                    old_line INTEGER, new_line INTEGER, detail TEXT,
                    CHECK (match_id <> {second} OR detail = 'previous')
                );
                INSERT INTO ast_edit SELECT * FROM saved_edits;
                DROP TABLE saved_edits;"""
        )
    with pytest.raises(OSError, match="CHECK constraint failed"):
        comparison.compare([first, second])
    assert comparison.rows() == before


def test_diff_pseudocode_rejects_invalid_preorder_without_writes(
    comparison: _Comparison,
) -> None:
    before = comparison.rows()
    with closing(sqlite3.connect(comparison.new)) as db, db:
        db.execute("UPDATE ast_node SET parent = 1 WHERE function_id = 1 AND id = 4")
    with pytest.raises(ValueError, match="invalid PLX AST.*preorder"):
        comparison.compare(list(comparison.edited))
    assert comparison.rows() == before


def test_diff_pseudocode_preserves_tables_with_foreign_key_actions(
    comparison: _Comparison,
) -> None:
    before = comparison.rows()
    first, _ = comparison.edited
    with closing(sqlite3.connect(comparison.session)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(
            """CREATE UNIQUE INDEX fixture_edits ON ast_edit(match_id);
               CREATE TABLE edit_note (
                   match_id INTEGER REFERENCES ast_edit(match_id) ON DELETE CASCADE,
                   note TEXT NOT NULL
               );"""
        )
        db.execute("INSERT INTO edit_note VALUES (?, 'keep this note')", (first,))
    with pytest.raises(OSError, match="not authorized"):
        comparison.compare([first])
    assert comparison.rows() == before
    with closing(sqlite3.connect(comparison.session)) as db:
        assert db.execute("SELECT note FROM edit_note").fetchone() == (
            "keep this note",
        )


def test_diff_pseudocode_preserves_unselected_edits_with_self_cascade(
    comparison: _Comparison,
) -> None:
    before = comparison.rows()
    first, _ = comparison.edited
    with closing(sqlite3.connect(comparison.session)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript(
            """CREATE UNIQUE INDEX fixture_edits ON ast_edit(match_id);
               ALTER TABLE ast_edit ADD COLUMN linked_match INTEGER
                   REFERENCES ast_edit(match_id) ON DELETE CASCADE;"""
        )
        db.execute(
            "UPDATE ast_edit SET linked_match = ? WHERE match_id = ?",
            (first, comparison.without_tree),
        )
        # Keep one inserted row at most so the fixture's unique index remains valid.
        with closing(sqlite3.connect(comparison.new)) as plx, plx:
            plx.execute("DELETE FROM ast_node WHERE function_id = 1 AND id = 2")
            plx.execute("UPDATE ast_node SET id = 2 WHERE function_id = 1 AND id = 3")
            plx.execute(
                "UPDATE ast_node SET id = 3, parent = 2 WHERE function_id = 1 AND id = 4"
            )
    with pytest.raises(ValueError, match="would also change unrelated rows"):
        comparison.compare([first])
    assert comparison.rows() == before
