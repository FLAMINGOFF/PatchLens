import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import patchlens
import pytest
from jsonschema import Draft202012Validator
from patchlens.session import Session

pytestmark = pytest.mark.ghidra

_ROOT = Path(__file__).resolve().parents[1]
_HIGH_SCORE = 0.50
_CLASSIFICATIONS = {
    "telemetry": "wil_telemetry",
    "stack-cookie": "stack_cookie",
    "version-metadata": "version_metadata",
    "inlining": "inlining",
}


def _noise_cases() -> list[str]:
    truth = json.loads(
        (_ROOT / "testdata/synth/truth.json").read_text(encoding="utf-8")
    )
    return [case["id"] for case in truth["cases"] if case["kind"] == "noise"]


def _stored_noise(session: Session, match_id: int) -> tuple[float, set[str]]:
    with closing(sqlite3.connect(session.path)) as db:
        ratio, tags = db.execute(
            "SELECT noise_ratio, noise_tags FROM diff_summary WHERE match_id = ?",
            (match_id,),
        ).fetchone()
    return ratio, set(json.loads(tags))


def _html_percentages(document: str, attribute: str) -> list[float]:
    return [
        float(value)
        for value in re.findall(
            rf"<[^>]*\s{attribute}(?:=\"[^\"]*\")?(?:\s[^>]*)?>"
            r"\s*([0-9]+(?:\.[0-9]+)?)%\s*</",
            document,
        )
    ]


def _check_report(
    session: Session, match_id: int, ratio: float, tmp_path: Path, *, html: bool
) -> None:
    with closing(sqlite3.connect(session.path)) as db:
        version = db.execute(
            "SELECT value FROM meta WHERE key = 'noise_version'"
        ).fetchone()
        (summary,) = db.execute(
            "SELECT value FROM meta WHERE key = 'noise_summary'"
        ).fetchone()
    assert version == ("1",)
    counts = json.loads(summary)
    assert 0 < counts["covered"] <= counts["total"]
    overall = counts["covered"] / counts["total"]
    path = patchlens.report(session, fmt="json", out=tmp_path / "noise.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads(
        (_ROOT / "schemas/triage-v1.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator(schema).validate(report)
    assert report["summary"]["noise_ratio"] == pytest.approx(overall)
    (candidate,) = (row for row in report["candidates"] if row["match_id"] == match_id)
    assert candidate["noise_ratio"] == pytest.approx(ratio)

    if html:
        path = patchlens.report(session, fmt="html", out=tmp_path / "noise.html")
        document = path.read_text(encoding="utf-8")
        assert any(
            abs(displayed - 100 * overall) <= 0.5
            for displayed in _html_percentages(document, "data-session-noise")
        )
        assert any(
            abs(displayed - 100 * ratio) <= 0.5
            for displayed in _html_percentages(document, "data-candidate-noise")
        )


@pytest.mark.parametrize("case", _noise_cases())
def test_generated_noise_controls_stay_below_high_score(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", _ROOT / "testdata/synth/out"))
    profile = corpus / case / "elf-x86_64-gcc"
    old = profile / "old/debug/sample.so"
    new = profile / "new/debug/sample.so"
    assert old.is_file() and new.is_file(), (
        "Build the synthetic inputs with `just synth`"
    )
    monkeypatch.delenv("PATCHLENS_CACHE_DIR", raising=False)
    session = patchlens.diff(
        old,
        new,
        out=tmp_path / "comparison.pldb",
        config={"cache_dir": str(tmp_path / "cache")},
    )
    candidates = session.triage()
    assert all(candidate.score <= _HIGH_SCORE for candidate in candidates)
    assert all(not candidate.rules for candidate in candidates)
    if case == "function-layout":
        summary = session.summary()
        assert summary["changed"] == 0
        assert summary["noise_ratio"] == pytest.approx(1.0)
        assert candidates == []

    if case in _CLASSIFICATIONS:
        (host,) = (
            candidate
            for candidate in candidates
            if candidate.old.name == candidate.new.name == "patchlens_case"
        )
        ratio, tags = _stored_noise(session, host.match_id)
        assert 0 < ratio <= 1
        assert _CLASSIFICATIONS[case] in tags
        assert host.breakdown["noise"] == pytest.approx(-0.30 * ratio)
        _check_report(session, host.match_id, ratio, tmp_path, html=case == "telemetry")

        if case == "inlining":
            assert ratio == pytest.approx(1.0)
            (helper,) = (
                candidate
                for candidate in candidates
                if candidate.old.name == "patchlens_inline_step"
                and candidate.new.name == "patchlens_case"
            )
            helper_ratio, helper_tags = _stored_noise(session, helper.match_id)
            assert helper_ratio == pytest.approx(1.0)
            assert "inlining" in helper_tags
