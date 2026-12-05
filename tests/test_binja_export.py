"""Analyze the synthetic samples with Binary Ninja, on a machine with a license.

Run with ``uv run --locked --no-sync pytest -m binja tests/test_binja_export.py``.
The headless ``binaryninja`` Python API must be importable, which needs a
Binary Ninja Commercial or Ultimate license.
"""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from patchlens import _core, diff
from patchlens.backends.binja import BinjaBackend
from patchlens.session import _read_database

from tests.test_binexport_import import FIXTURES, _fixture_plx, _match_f1

pytestmark = pytest.mark.binja


@pytest.fixture(autouse=True)
def _binaryninja(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("PATCHLENS_CACHE_DIR", "PATCHLENS_BACKEND", "PATCHLENS_SYMBOLS"):
        monkeypatch.delenv(name, raising=False)
    if not BinjaBackend(tmp_path / "cache").available():
        pytest.fail("Binary Ninja is not available; install its headless Python API")


@pytest.mark.parametrize("stem", sorted(path.stem for path in FIXTURES.glob("*.json")))
def test_binja_matches_like_the_ghidra_backend(tmp_path: Path, stem: str) -> None:
    truth = json.loads((FIXTURES / f"{stem}.json").read_text(encoding="utf-8"))
    binaries = {
        side: next(
            path
            for path in FIXTURES.glob(f"{stem}-{side}.*")
            if path.suffix in (".so", ".dll")
        )
        for side in ("old", "new")
    }
    cache = tmp_path / "cache"
    ghidra = diff(
        _fixture_plx(tmp_path / "old.plx", FIXTURES / f"{stem}-old-ghidra.sql"),
        _fixture_plx(tmp_path / "new.plx", FIXTURES / f"{stem}-new-ghidra.sql"),
        out=tmp_path / "ghidra.pldb",
        config={"cache_dir": str(cache)},
    )
    session = diff(
        binaries["old"],
        binaries["new"],
        out=tmp_path / "binja.pldb",
        config={"cache_dir": str(cache), "backend": "binja"},
    )
    ghidra_f1 = _match_f1(ghidra.path, truth)
    binja_f1 = _match_f1(session.path, truth)
    assert abs(binja_f1 - ghidra_f1) <= 0.02, (ghidra_f1, binja_f1)

    with _read_database(session.path) as db:
        sides = dict(db.execute("SELECT side, plx_path FROM side WHERE pair_id = 1"))
    for side in ("old", "new"):
        assert _core.validate_plx(sides[side]) == []
        with closing(sqlite3.connect(sides[side])) as plx:
            kinds = {kind for (kind,) in plx.execute("SELECT ir_kind FROM ir_summary")}
            (backend,) = plx.execute(
                "SELECT value FROM meta WHERE key = 'backend'"
            ).fetchone()
        assert (kinds, backend) == ({"mlil"}, "binja")
    assert session.triage()
