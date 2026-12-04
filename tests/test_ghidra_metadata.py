import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import patchlens
from patchlens import _core
from patchlens.backends.ghidra._structure import _pe_version_info
from patchlens.plx import create_plx

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"


def test_pe_version_info_serializes_known_nonempty_resource_fields() -> None:
    resource = {
        "ProductVersion": "1.2.3.4 ",
        "FileVersion": " 1.2.3\x00",
        "CompanyName": "Synthetic Assets",
    }
    text = _pe_version_info(resource.get)
    assert text is not None
    assert json.loads(text) == {
        "format": "pe_resource_versions/v1",
        "fields": {"FileVersion": "1.2.3", "ProductVersion": "1.2.3.4"},
    }
    assert text.index("FileVersion") < text.index("ProductVersion")


def test_pe_version_info_skips_missing_and_oversized_fields() -> None:
    resource = {"ProductVersion": " ", "FileVersion": "1" * 257}
    assert _pe_version_info(resource.get) is None


def test_resource_only_change_contributes_to_session_noise(tmp_path: Path) -> None:
    fixture = _FIXTURE.read_text(encoding="utf-8")
    old, new = tmp_path / "old.plx", tmp_path / "new.plx"
    for path, version in [(old, "1.2.3.4"), (new, "1.2.3.5")]:
        resource = {"FileVersion": version}
        with create_plx(path) as db:
            db.executescript("BEGIN;\n" + fixture)
            db.execute(
                "UPDATE program SET format = 'pe', sha256 = ?, version_info = ?",
                (
                    hashlib.sha256(version.encode()).hexdigest(),
                    _pe_version_info(resource.get),
                ),
            )

    path = tmp_path / "resource.pldb"
    _core.match_and_diff(str(old), str(new), str(path), "{}")
    session = patchlens.open(path)
    assert session.summary()["noise_ratio"] == 1.0
    assert session.candidates() == []
    with closing(sqlite3.connect(path)) as db:
        (data,) = db.execute(
            "SELECT value FROM meta WHERE key = 'noise_summary'"
        ).fetchone()
    assert json.loads(data) == {
        "covered": 1,
        "total": 1,
        "tags": ["version_metadata"],
    }
