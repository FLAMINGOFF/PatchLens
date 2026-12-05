import json
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _ROOT / "scripts/patchbench_review.py"
_PLATFORMS = ("windows", "linux", "firmware")


def _counts(patches: int, controls: int) -> dict[str, int]:
    return {"reviewed_patches": patches, "reviewed_controls": controls}


def _run(path: Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(_SCRIPT), str(path)],
        capture_output=True,
        timeout=5,
        check=False,
    )


def test_template_shows_all_missing_requirements() -> None:
    platforms = dict.fromkeys(_PLATFORMS, _counts(0, 0))
    result = _run(_ROOT / "bench/review/patchbench-v1-template.json")
    assert result.returncode == 1
    assert result.stderr == b""
    assert json.loads(result.stdout) == {
        "platforms": platforms,
        "reviewed_patches": 0,
        "reviewed_controls": 0,
        "missing": ["reviewed_patches", "reviewed_controls", *_PLATFORMS],
    }


def test_exact_thresholds_and_output_order(tmp_path: Path) -> None:
    path = tmp_path / "summary.json"
    platforms = {
        "windows": _counts(142, 8),
        "linux": _counts(7, 2),
        "firmware": _counts(1, 0),
    }
    path.write_text(json.dumps(platforms), encoding="utf-8")
    first = _run(path)
    path.write_text(json.dumps(platforms, sort_keys=True), encoding="utf-8")
    second = _run(path)
    assert first.returncode == second.returncode == 0
    assert first.stderr == second.stderr == b""
    assert first.stdout == second.stdout
    assert json.loads(first.stdout) == {
        "platforms": platforms,
        "reviewed_patches": 150,
        "reviewed_controls": 10,
        "missing": [],
    }


@pytest.mark.parametrize(
    ("counts", "missing"),
    [
        (((149, 0), (1, 0), (0, 10)), ["firmware"]),
        (((100, 10), (48, 0), (1, 0)), ["reviewed_patches"]),
        (((100, 7), (49, 2), (1, 0)), ["reviewed_controls"]),
    ],
)
def test_missing_platform_or_total_is_reported(
    tmp_path: Path, counts: tuple[tuple[int, int], ...], missing: list[str]
) -> None:
    path = tmp_path / "summary.json"
    platforms = {
        name: _counts(*values) for name, values in zip(_PLATFORMS, counts, strict=True)
    }
    path.write_text(json.dumps(platforms), encoding="utf-8")
    result = _run(path)
    assert result.returncode == 1
    assert result.stderr == b""
    assert json.loads(result.stdout)["missing"] == missing


@pytest.mark.parametrize(
    "content",
    [
        b"{",
        b"[]",
        b"{}",
        b"\xff",
        b'{"windows":{}}',
        b'{"windows":{"reviewed_patches":0,"reviewed_controls":0},'
        b'"linux":{"reviewed_patches":0,"reviewed_controls":0},'
        b'"firmware":{"reviewed_patches":0,"reviewed_controls":0},"extra":{}}',
    ],
)
def test_malformed_summary_has_no_output(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "summary.json"
    path.write_bytes(content)
    result = _run(path)
    assert result.returncode == 2
    assert result.stdout == b""


@pytest.mark.parametrize(
    "windows",
    [
        '{"reviewed_patches":true,"reviewed_controls":0}',
        '{"reviewed_patches":1.0,"reviewed_controls":0}',
        '{"reviewed_patches":1,"reviewed_controls":-1}',
        '{"reviewed_patches":1,"reviewed_controls":"0"}',
        '{"reviewed_patches":1}',
        '{"reviewed_patches":1,"reviewed_controls":0,"extra":0}',
        '{"reviewed_patches":1,"reviewed_controls":0,"reviewed_patches":2}',
        "null",
    ],
)
def test_invalid_platform_counts_return_input_error(
    tmp_path: Path, windows: str
) -> None:
    path = tmp_path / "summary.json"
    others = json.dumps({"linux": _counts(0, 0), "firmware": _counts(0, 0)})
    path.write_text('{"windows":' + windows + "," + others[1:], encoding="utf-8")
    result = _run(path)
    assert result.returncode == 2
    assert result.stdout == b""


def test_duplicate_platform_and_missing_input_return_input_error(
    tmp_path: Path,
) -> None:
    path = tmp_path / "summary.json"
    absent = _run(path)
    assert absent.returncode == 2
    assert absent.stdout == b""

    complete = json.dumps(dict.fromkeys(_PLATFORMS, _counts(0, 0)))
    path.write_text(
        '{"linux":' + json.dumps(_counts(1, 1)) + "," + complete[1:], encoding="utf-8"
    )
    duplicate = _run(path)
    assert duplicate.returncode == 2
    assert duplicate.stdout == b""
