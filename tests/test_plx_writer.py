import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from patchlens import _core
from patchlens.plx import create_plx

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"


def _load_fixture(connection: sqlite3.Connection) -> None:
    connection.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))


def test_create_plx_round_trips_three_functions(tmp_path: Path) -> None:
    destination = tmp_path / "roundtrip.plx"

    with create_plx(destination) as connection:
        assert connection.in_transaction
        assert connection.execute("PRAGMA foreign_keys").fetchone() == (1,)
        _load_fixture(connection)
        assert not destination.exists()

    with closing(sqlite3.connect(destination)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (1,)
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        assert connection.execute(
            "SELECT id, name, entry_rva, n_blocks, n_insns FROM function ORDER BY id"
        ).fetchall() == [
            (1, "return_zero", 0, 1, 2),
            (2, "return_one", 4, 1, 2),
            (3, "call_return_one", 16, 2, 2),
        ]
        assert connection.execute(
            "SELECT src_block, dst_block, kind FROM edge"
        ).fetchall() == [(3, 4, "fallthrough")]
        assert connection.execute(
            "SELECT caller_id, callee_id, site_rva FROM call"
        ).fetchall() == [(3, 2, 16)]
    assert list(tmp_path.iterdir()) == [destination]


def test_create_plx_rejects_a_dangling_foreign_key(tmp_path: Path) -> None:
    destination = tmp_path / "missing.plx"

    with (
        pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"),
        create_plx(destination) as connection,
    ):
        _load_fixture(connection)
        connection.execute(
            "INSERT INTO block (id, function_id, start_rva, end_rva, n_insns) "
            "VALUES (5, 999, 0, 1, 0)"
        )

    assert list(tmp_path.iterdir()) == []


def test_create_plx_preserves_previous_database_on_failure(tmp_path: Path) -> None:
    destination = tmp_path / "previous.plx"
    with create_plx(destination) as connection:
        _load_fixture(connection)
    original = destination.read_bytes()

    with (
        pytest.raises(RuntimeError, match="abort write"),
        create_plx(destination) as connection,
    ):
        _load_fixture(connection)
        connection.execute("UPDATE function SET name = 'changed' WHERE id = 1")
        assert destination.read_bytes() == original
        raise RuntimeError("abort write")

    assert list(tmp_path.iterdir()) == [destination]
    assert destination.read_bytes() == original


def test_native_validate_plx_reports_structural_issues(tmp_path: Path) -> None:
    destination = tmp_path / "validate.plx"
    with create_plx(destination) as connection:
        _load_fixture(connection)

    assert _core.validate_plx(str(destination)) == []

    with closing(sqlite3.connect(destination)) as connection, connection:
        connection.execute("UPDATE function SET n_blocks = 2 WHERE id = 1")
    assert _core.validate_plx(str(destination)) == [
        "function 1 declares n_blocks=2, actual n_blocks=1"
    ]


def test_native_validate_plx_rejects_unknown_version(tmp_path: Path) -> None:
    destination = tmp_path / "unknown-version.plx"
    with create_plx(destination) as connection:
        _load_fixture(connection)
        connection.execute("PRAGMA user_version = 2")

    with pytest.raises(ValueError, match="unsupported PLX schema version 2"):
        _core.validate_plx(str(destination))


def test_native_validate_plx_cannot_open_missing_file(tmp_path: Path) -> None:
    destination = tmp_path / "missing.plx"
    with pytest.raises(OSError, match="could not open PLX database"):
        _core.validate_plx(str(destination))
    assert not destination.exists()
