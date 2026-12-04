import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from patchlens.backends.ghidra import GhidraBackend

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.ghidra
def test_export_preserves_global_symbol_identity(tmp_path: Path) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    binary = corpus / "null-check/elf-x86_64-gcc/new/debug/sample.so"
    assert binary.is_file(), "Build the inputs with `just synth`"

    backend = GhidraBackend(tmp_path / "cache")
    plx = backend.export_cached(binary)
    with closing(sqlite3.connect(plx)) as db:
        function_id, rva = db.execute(
            "SELECT id, entry_rva FROM function WHERE name = 'SelectSample'"
        ).fetchone()
    backend.decompile(binary, plx, [rva], timeout_s=30)

    with closing(sqlite3.connect(plx)) as db:
        tokens = db.execute(
            """SELECT kind, label FROM ast_node
               WHERE function_id = ? AND kind IN ('global', 'var') ORDER BY id""",
            (function_id,),
        ).fetchall()
    assert ("global", "sample") in tokens
    assert any(kind == "var" and label for kind, label in tokens)
    assert ("var", "sample") not in tokens
