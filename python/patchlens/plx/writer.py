"""Create standalone PLX v1 databases."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from patchlens._core import _PLX_V1_SQL


@contextmanager
def create_plx(path: str | Path) -> Iterator[sqlite3.Connection]:
    """Yield a transaction on a new PLX database with foreign keys enabled.

    The parent directory must exist. On success, the staged database replaces
    the destination atomically. On failure, the staged database is discarded.
    """
    destination = Path(path)
    with TemporaryDirectory(
        dir=destination.parent, prefix=".patchlens-plx-"
    ) as directory:
        staged = Path(directory) / "database.plx"
        with closing(sqlite3.connect(staged)) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.executescript(_PLX_V1_SQL)
            with connection:
                connection.execute("BEGIN")
                yield connection
        staged.replace(destination)
