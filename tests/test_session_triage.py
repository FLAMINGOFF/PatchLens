import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import zstandard
from patchlens import _core
from patchlens import open as open_session
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.session import Session
from patchlens.session._views import decode_function_view

_FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"


def _session(tmp_path: Path, case: str, *, changed: bool = True) -> Session:
    tmp_path.mkdir(exist_ok=True)
    for side in ("old", "new"):
        fixture = _FIXTURES / f"{case}-{side if changed else 'old'}.sql"
        with create_plx(tmp_path / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
    output = tmp_path / "comparison.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(output), "{}"
    )
    return open_session(output)


def test_triage_persists_ranking_rule_evidence_and_one_sided_endpoints(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path, "integer-overflow-check")
    ranked = session.triage()
    first, added = ranked

    assert (first.rank, first.old.name, first.new.name) == (
        1,
        "patchlens_case",
        "patchlens_case",
    )
    assert first.new.rva is not None
    assert first.cwe == ("CWE-190",)
    assert [hit.rule_id for hit in first.rules] == ["generic.integer-overflow-check"]
    assert first.rules[0].evidence[0]["kind"] == "checked_call_added"
    assert first.breakdown["advisory"] == 0.0
    assert first.score == pytest.approx(sum(first.breakdown.values()))
    assert added.old.name is None and added.old.rva is None
    assert added.new.name == "RtlULongAdd" and added.new.rva is not None
    assert session.candidates(top=1) == [first]
    assert open_session(session.path).candidates(top=10) == ranked

    no_rules, _ = session.triage(rules=())
    assert not no_rules.rules
    assert not no_rules.cwe
    assert no_rules.breakdown["rules"] == 0.0
    with closing(sqlite3.connect(session.path)) as db:
        assert db.execute("SELECT count(*) FROM finding").fetchone() == (2,)
        assert db.execute("SELECT count(*) FROM rule_hit").fetchone() == (0,)


def test_advisory_match_scores_cwe_impact_name_and_file_then_is_reused(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path, "integer-overflow-check")
    advisory = tmp_path / "advisory.json"
    advisory.write_text(
        json.dumps(
            {
                "schema": "patchlens.advisory/v1",
                "id": "CVE-2099-0001",
                "source": "local",
                "title": "Example Integer Overflow Elevation of Privilege Vulnerability",
                "impact": "eop",
                "cwe": ["CWE-190"],
                "keywords": ["patchlens_case()"],
                "files": ["integer-overflow-check-new.so"],
            }
        ),
        encoding="utf-8",
    )
    first, added = session.triage(advisory=advisory)
    # CWE, impact, function name and file all agree: adv = 0.40 + 0.20 + 0.25 + 0.15.
    assert first.new.name == "patchlens_case"
    assert first.breakdown["advisory"] == pytest.approx(0.30 * 1.0)
    assert first.score == pytest.approx(sum(first.breakdown.values()))
    # The added helper only shares the file.
    assert added.new.name == "RtlULongAdd"
    assert added.breakdown["advisory"] == pytest.approx(0.30 * 0.15)
    with closing(sqlite3.connect(session.path)) as db:
        stored = db.execute("SELECT id, source, impact, cwe, raw_json FROM advisory")
        ((identifier, source, impact, cwe, raw),) = stored.fetchall()
    assert (identifier, source, impact, json.loads(cwe)) == (
        "CVE-2099-0001",
        "local",
        "eop",
        ["CWE-190"],
    )
    assert json.loads(raw)["keywords"] == ["patchlens_case()"]

    # A later run without an advisory reuses the stored one.
    without_rules, _ = session.triage(rules=())
    assert without_rules.breakdown["advisory"] == pytest.approx(0.30 * (0.25 + 0.15))
    assert open_session(session.path).candidates(top=1)[0].breakdown[
        "advisory"
    ] == pytest.approx(0.30 * (0.25 + 0.15))

    with pytest.raises(PatchLensError, match="Expected a CVE ID") as failure:
        session.triage(advisory="fixture-advisory")
    assert failure.value.exit_code == 1


def test_empty_candidate_ranking_is_written_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path, "added-length-check", changed=False)
    original = _core.score_session
    calls = 0

    def score(path: str, payload: str, weights: str) -> None:
        nonlocal calls
        calls += 1
        assert json.loads(payload)["candidates"] == []
        original(path, payload, weights)

    monkeypatch.setattr(_core, "score_session", score)
    assert session.candidates(top=0) == []
    assert calls == 0
    assert session.candidates() == []
    assert open_session(session.path).candidates() == []
    assert calls == 1
    with closing(sqlite3.connect(session.path)) as db:
        assert db.execute(
            "SELECT value FROM meta WHERE key = 'scoring_version'"
        ).fetchone() == ("1",)


def test_triage_scores_a_legacy_session_with_no_function_view(tmp_path: Path) -> None:
    session = _session(tmp_path, "added-length-check")
    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute("DELETE FROM function_view")
    candidate = next(
        row for row in session.triage() if row.new.name == "patchlens_case"
    )
    assert candidate.breakdown["magnitude"] > 0.0
    assert candidate.breakdown["rules"] == candidate.breakdown["noise"] == 0.0
    assert not candidate.rules


def test_new_export_distance_and_local_noise_cover_only_scored_edits(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path, "added-length-check")
    with closing(sqlite3.connect(session.path)) as db, db:
        # Exercise the compatibility fallback for a session written before exact-site analysis.
        db.execute("DELETE FROM meta WHERE key IN ('noise_version', 'noise_summary')")
        for side, metadata in db.execute(
            "SELECT side, program_json FROM side"
        ).fetchall():
            program = json.loads(metadata)
            program.pop("entry_distances", None)
            program.pop("export_distances", None)
            db.execute(
                "UPDATE side SET program_json = ? WHERE side = ?",
                (json.dumps(program), side),
            )
        match_id, fid, payload = db.execute(
            """SELECT fm.id, fm.new_fid, fv.view_zst FROM function_match AS fm
               JOIN function_view AS fv ON fv.match_id = fm.id
               WHERE fm.new_name = 'patchlens_case'"""
        ).fetchone()
    baseline = next(row for row in session.triage(rules=()) if row.match_id == match_id)
    assert baseline.breakdown["reach"] > 0.0
    assert baseline.breakdown["noise"] == 0.0

    view = decode_function_view(payload)
    first_edited = next(
        edit["new"] for edit in view["diff"]["insns"] if edit["new"] is not None
    )
    edited_block = first_edited["block"]
    view["new"]["tags"] = [
        {"function_id": fid, "block_id": None, "tag": "stack_cookie", "detail": None},
        {
            "function_id": fid,
            "block_id": edited_block,
            "tag": "feature_flag",
            "detail": None,
        },
    ]

    def store_view() -> None:
        updated = zstandard.ZstdCompressor().compress(json.dumps(view).encode())
        with closing(sqlite3.connect(session.path)) as db, db:
            db.execute(
                "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
                (updated, match_id),
            )

    store_view()
    with closing(sqlite3.connect(session.path)) as db, db:
        (metadata,) = db.execute(
            "SELECT program_json FROM side WHERE side = 'new'"
        ).fetchone()
        program = json.loads(metadata)
        program["export_distances"] = {str(fid): 2}
        db.execute(
            "UPDATE side SET program_json = ? WHERE side = 'new'",
            (json.dumps(program),),
        )
    distant = next(row for row in session.triage(rules=()) if row.match_id == match_id)
    assert 0.0 < distant.breakdown["reach"] < baseline.breakdown["reach"]
    # Entry distances take precedence over the export distances of older sessions.
    with closing(sqlite3.connect(session.path)) as db, db:
        program["entry_distances"] = {str(fid): 4}
        db.execute(
            "UPDATE side SET program_json = ? WHERE side = 'new'",
            (json.dumps(program),),
        )
    farther = next(row for row in session.triage(rules=()) if row.match_id == match_id)
    assert 0.0 < farther.breakdown["reach"] < distant.breakdown["reach"]
    assert distant.breakdown["noise"] == 0.0

    view["new"]["tags"].append(
        {
            "function_id": fid,
            "block_id": edited_block,
            "tag": "cfg_check",
            "detail": None,
        }
    )
    store_view()
    scoped = next(row for row in session.triage(rules=()) if row.match_id == match_id)
    assert scoped.breakdown["noise"] < 0.0
    assert scoped.breakdown["rules"] == distant.breakdown["rules"]
    assert scoped.score == pytest.approx(sum(scoped.breakdown.values()))
    with closing(sqlite3.connect(session.path)) as db:
        assert db.execute(
            "SELECT noise_ratio FROM diff_summary WHERE match_id = ?", (match_id,)
        ).fetchone() == (0.0,)


def test_triage_cannot_read_another_sessions_scores_after_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = _session(tmp_path / "original", "added-length-check")
    replacement = _session(tmp_path / "replacement", "safer-api")
    assert replacement.triage()
    original = _core.score_session

    def replace_after_write(path: str, payload: str, weights: str) -> None:
        original(path, payload, weights)
        replacement.path.replace(path)

    monkeypatch.setattr(_core, "score_session", replace_after_write)
    with pytest.raises(PatchLensError, match="session was replaced") as caught:
        session.triage()
    assert caught.value.exit_code == 5


def test_triage_rejects_unavailable_llm_and_negative_limit(tmp_path: Path) -> None:
    session = _session(tmp_path, "added-length-check")
    with pytest.raises(PatchLensError, match="LLM") as llm:
        session.triage(llm=True)
    with pytest.raises(PatchLensError, match="nonnegative") as limit:
        session.candidates(top=-1)
    assert llm.value.exit_code == limit.value.exit_code == 1
