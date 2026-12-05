"""Analyze the synthetic samples with IDA Pro, on a machine with a license.

Run with ``uv run pytest -m ida tests/test_ida_export.py``. idalib must be
importable (``import idapro``). Set ``PATCHLENS_IDA_HEXRAYS=1`` when IDA has a
Hex-Rays decompiler for x86-64, to check pseudocode as well.
"""

import json
import os
import re
from pathlib import Path

import pytest
from patchlens import _core, diff
from patchlens import open as open_session
from patchlens.backends.ida import IdaBackend
from patchlens.session import _pseudocode_projects as projects
from patchlens.session import _read_database
from patchlens.session._views import decode_function_view

from tests.test_binexport_import import FIXTURES, _fixture_plx, _match_f1

pytestmark = pytest.mark.ida

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _idalib(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("PATCHLENS_CACHE_DIR", "PATCHLENS_BACKEND", "PATCHLENS_SYMBOLS"):
        monkeypatch.delenv(name, raising=False)
    if not IdaBackend(tmp_path / "cache").available():
        pytest.fail("idalib is not available; install IDA Pro 9 and its idapro package")


@pytest.mark.parametrize("stem", sorted(path.stem for path in FIXTURES.glob("*.json")))
def test_ida_matches_like_the_ghidra_backend(tmp_path: Path, stem: str) -> None:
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
        out=tmp_path / "ida.pldb",
        config={"cache_dir": str(cache), "backend": "ida"},
    )
    ghidra_f1 = _match_f1(ghidra.path, truth)
    ida_f1 = _match_f1(session.path, truth)
    assert abs(ida_f1 - ghidra_f1) <= 0.02, (ghidra_f1, ida_f1)

    with _read_database(session.path) as db:
        sides = dict(db.execute("SELECT side, plx_path FROM side WHERE pair_id = 1"))
        (references,) = db.execute(
            "SELECT value FROM meta WHERE key = ?", (projects.PROJECTS_KEY,)
        ).fetchone()
    for side in ("old", "new"):
        assert _core.validate_plx(sides[side]) == []
        assert json.loads(references)["1"][side]["backend"] == "ida"
    assert session.triage()


def test_hex_rays_pseudocode_maps_lines_to_blocks(tmp_path: Path) -> None:
    if os.environ.get("PATCHLENS_IDA_HEXRAYS") != "1":
        pytest.skip("set PATCHLENS_IDA_HEXRAYS=1 when IDA has a Hex-Rays license")
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    profile = corpus / "added-length-check" / "elf-x86_64-gcc"
    old = profile / "old/debug/sample.so"
    new = profile / "new/debug/sample.so"
    assert old.is_file() and new.is_file(), "Build the inputs with `just synth`"

    cache = tmp_path / "cache"
    session = diff(
        old,
        new,
        out=tmp_path / "session.pldb",
        config={"cache_dir": str(cache), "backend": "ida"},
    )
    with _read_database(session.path) as db:
        match_id, view_zst = db.execute(
            """SELECT fm.id, fv.view_zst
               FROM function_match AS fm
               JOIN function_view AS fv ON fv.match_id = fm.id
               WHERE fm.kind = 'matched' AND fm.changed = 1
                   AND fm.old_name = 'patchlens_case'
                   AND fm.new_name = 'patchlens_case'"""
        ).fetchone()
    pseudocode = session.function_diff(match_id).pseudocode
    assert (pseudocode.old.status, pseudocode.new.status) == ("ok", "ok")
    unified = pseudocode.unified()
    assert re.search(r"^\+.*\bif\s*\(.*\b(?:32|33|0x20|0x21)\b", unified, re.M), unified
    assert pseudocode.old.lines and pseudocode.new.lines
    blocks = [
        (block["start_rva"], block["end_rva"])
        for block in decode_function_view(view_zst)["new"]["blocks"]
    ]
    assert all(
        any(start <= span.min_rva <= span.max_rva < end for start, end in blocks)
        for span in pseudocode.new.lines
    )

    cache.rename(tmp_path / "unavailable-cache")
    saved = open_session(session.path).function_diff(match_id).pseudocode
    assert saved.unified() == unified
