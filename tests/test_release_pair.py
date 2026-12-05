import hashlib
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "testdata/synth/release_pair.py"


def test_release_pair_generation_needs_only_stdlib_and_repeats(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    for directory in (first, second):
        subprocess.run(
            [sys.executable, "-I", "-S", str(SCRIPT), "--out", str(directory)],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
    for side, literal in (("old", 1), ("new", 2)):
        path = first / f"{side}.plx"
        assert path.read_bytes() == (second / path.name).read_bytes()
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            assert db.execute("SELECT count(*) FROM function").fetchone() == (3,)
            assert db.execute("SELECT * FROM edge").fetchall() == [
                (3, 4, "fallthrough", -1)
            ]
            assert db.execute(
                "SELECT bytes, operands, norm FROM insn WHERE block_id = 2 AND idx = 0"
            ).fetchone() == (
                b"\xb8" + literal.to_bytes(4, "little"),
                f"eax, {literal}",
                f"mov eax {literal}",
            )
            expected, size = db.execute(
                "SELECT sha256, file_size FROM program"
            ).fetchone()
            image = bytearray(size)
            for rva, code in db.execute("SELECT rva, bytes FROM insn"):
                image[rva : rva + len(code)] = code
            assert hashlib.sha256(image).hexdigest() == expected


def test_release_pair_preserves_existing_new_archive(tmp_path: Path) -> None:
    existing = tmp_path / "new.plx"
    existing.write_bytes(b"existing archive")
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(SCRIPT), "--out", str(tmp_path)],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert list(tmp_path.iterdir()) == [existing]
    assert existing.read_bytes() == b"existing archive"


def test_release_smoke_invokes_the_current_installed_entry_point(
    tmp_path: Path,
) -> None:
    shadow = tmp_path / "patchlens"
    shadow.mkdir()
    (shadow / "__init__.py").write_text(
        'raise RuntimeError("wrong import")', encoding="utf-8"
    )
    result = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "--smoke"],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": str(tmp_path),
            "PYTHONPATH": str(tmp_path),
            "PATCHLENS_CONFIG": str(tmp_path / "missing.toml"),
        },
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert b"3 matched, 1 changed, 0 rule hits" in result.stdout
    assert list(tmp_path.iterdir()) == [shadow]
