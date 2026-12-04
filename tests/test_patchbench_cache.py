import hashlib
from pathlib import Path

from scripts.patchbench_cache import verify_cache


def _manifest(old: str, new: str) -> dict[str, object]:
    return {
        "schema_version": 0,
        "samples": [
            {
                "id": "control-synthetic-cache",
                "platform": "linux",
                "component": "synthetic-sample",
                "arch": "x86_64",
                "old": {"version": "1", "sha256": old},
                "new": {"version": "2", "sha256": new},
                "negative": True,
            }
        ],
    }


def _object_path(directory: Path, digest: str) -> Path:
    return directory / "sha256" / digest[:2] / digest


def _store(directory: Path, contents: bytes) -> str:
    digest = hashlib.sha256(contents).hexdigest()
    path = _object_path(directory, digest)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(contents)
    return digest


def test_verifies_uppercase_manifest_digests(tmp_path: Path) -> None:
    old = _store(tmp_path, b"old sample")
    new = _store(tmp_path, b"new sample")

    assert verify_cache(_manifest(old.upper(), new), tmp_path) == []


def test_reports_missing_and_mismatched_cache_objects(tmp_path: Path) -> None:
    old = hashlib.sha256(b"missing sample").hexdigest()
    new = _store(tmp_path, b"new sample")
    wrong = b"different contents"
    wrong_digest = hashlib.sha256(wrong).hexdigest()
    missing = _object_path(tmp_path, old)
    mismatched = _object_path(tmp_path, new)
    mismatched.write_bytes(wrong)

    assert verify_cache(_manifest(old, new), tmp_path) == [
        f"control-synthetic-cache old: missing cache object: {missing}",
        f"control-synthetic-cache new: SHA-256 mismatch for {mismatched} "
        f"(expected {new}, found {wrong_digest})",
    ]
    assert not missing.exists()
    assert mismatched.read_bytes() == wrong


def test_reports_a_directory_at_the_cache_object_path(tmp_path: Path) -> None:
    old = hashlib.sha256(b"directory placeholder").hexdigest()
    path = _object_path(tmp_path, old)
    path.mkdir(parents=True)
    new = _store(tmp_path, b"new sample")

    assert verify_cache(_manifest(old, new), tmp_path) == [
        f"control-synthetic-cache old: cache object is not a regular file: {path}"
    ]
