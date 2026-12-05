import base64
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import patchlens
import pytest
import zstandard
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from patchlens import _core
from patchlens.cli import app
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.reports import _html, triage_payload
from patchlens.server import create_app
from patchlens.session import Session
from patchlens.session._function_views import read_report_diffs
from patchlens.session._views import decode_function_view
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata/fixtures/rules"
_OLD_TEXT = '<fixture-old> & "old code"'
_NEW_TEXT = '<fixture-new> & "new code"'


class _ReportContents(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)

    def handle_data(self, data: str) -> None:
        self.text.append(data)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    for side, marker in (("old", _OLD_TEXT), ("new", _NEW_TEXT)):
        fixture = FIXTURES / f"added-length-check-{side}.sql"
        with create_plx(tmp_path / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            (function_id,) = db.execute(
                "SELECT id FROM function WHERE name = 'patchlens_case'"
            ).fetchone()
            code = f"unsigned patchlens_case(unsigned v) {{\n    /* {marker} */\n    return v;\n}}\n"
            db.execute(
                "INSERT INTO pseudocode VALUES (?, 'ok', ?)",
                (function_id, zstandard.compress(code.encode("utf-8"))),
            )
    output = tmp_path / "comparison.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(output), "{}"
    )
    return patchlens.open(output)


def _validate_json(raw: str, name: str) -> dict[str, Any]:
    schema = json.loads(
        (ROOT / "schemas" / f"{name}-v1.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    payload: dict[str, Any] = json.loads(raw)
    Draft202012Validator(schema).validate(payload)
    return payload


def _assert_safe_code_display(path: Path) -> None:
    parser = _ReportContents()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.close()
    assert "html" in parser.tags
    assert "fixture-old" not in parser.tags and "fixture-new" not in parser.tags
    text = "".join(parser.text)
    assert _OLD_TEXT in text and _NEW_TEXT in text


def test_html_cfg_uses_the_same_serialized_graph_as_the_api(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    script = "document.documentElement.dataset.cfgBundle = 'ready';\n"
    (bundle / "cfg.js").write_text(script, encoding="utf-8")
    (bundle / "cfg.css").write_text(
        "[data-report-cfg] { display: block; }", encoding="utf-8"
    )
    monkeypatch.setattr(_html, "_CFG_BUNDLE", bundle)
    candidate = session.candidates(top=1)[0]
    destination = session.function_diff(candidate).to_html(tmp_path / "cfg.html")
    output = destination.read_text(encoding="utf-8")

    application = create_app(session)
    with TestClient(application, base_url="http://127.0.0.1") as client:
        response = client.get(
            f"/api/functions/{candidate.match_id}/cfg",
            headers={"Authorization": f"Bearer {application.state.access_token}"},
        )
    assert response.status_code == 200
    data = re.search(r'<script type="application/json">(.*?)</script>', output, re.S)
    assert data is not None
    assert json.loads(data[1]) == response.json()
    assert isinstance(response.json()["old"]["blocks"][0]["id"], str)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in output
    assert f"<script>{script}</script>" in output


def test_report_json_has_structural_counts_and_repeats_exactly(
    session: Session, tmp_path: Path
) -> None:
    output = tmp_path / "triage.json"
    assert patchlens.report(session, fmt="json", out=output) == output
    first = output.read_bytes()
    payload = _validate_json(first.decode("utf-8"), "triage")
    assert payload["schema"] == "patchlens.triage/v1"
    assert payload["session"] == session.path.name
    assert payload["summary"] == session.summary()
    candidate = session.candidates(top=1)[0]
    top = payload["candidates"][0]
    assert top["match_id"] == candidate.match_id
    assert top["new"]["name"] == "patchlens_case"
    changes = session.function_diff(candidate).blocks
    assert top["blocks"] == {
        "added": len(changes.added),
        "removed": len(changes.removed),
        "modified": len(changes.modified),
    }
    candidates = session.candidates(top=session.summary()["changed"])
    batched = triage_payload(
        session,
        candidates,
        diffs=read_report_diffs(session, candidates, pseudocode=False),
    )
    batched["summary"] = session.summary()
    assert first == (
        json.dumps(batched, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")
    reopened = patchlens.open(session.path)
    assert patchlens.report(reopened, fmt="json", out=output) == output
    assert output.read_bytes() == first


@pytest.mark.parametrize("malformed", ["structure", "provenance"])
def test_json_report_failure_leaves_destination_and_closes_snapshot(
    session: Session, tmp_path: Path, malformed: str
) -> None:
    output = patchlens.report(session, fmt="json", out=tmp_path / "report.json")
    first = output.read_bytes()
    candidates = session.candidates(top=session.summary()["changed"])
    assert len(candidates) > 1
    match_id = candidates[-1].match_id
    with closing(sqlite3.connect(session.path)) as db, db:
        (payload,) = db.execute(
            "SELECT view_zst FROM function_view WHERE match_id = ?", (match_id,)
        ).fetchone()
        view = decode_function_view(payload)
        if malformed == "structure":
            view["diff"]["edges"].append({"kind": "invalid"})
            detail = "invalid edge change"
        else:
            view["old"]["function"]["name"] = "different_fixture_function"
            detail = "does not match relation"
        db.execute(
            "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
            (zstandard.compress(json.dumps(view).encode("utf-8")), match_id),
        )

    with pytest.raises(PatchLensError, match=detail) as caught:
        patchlens.report(session, fmt="json", out=output)
    assert caught.value.exit_code == 5
    assert output.read_bytes() == first
    # A leaked read snapshot in rollback-journal mode would block this lock.
    with closing(sqlite3.connect(session.path, timeout=0)) as db:
        db.execute("BEGIN EXCLUSIVE")


def test_measured_noise_is_shared_by_reports_and_the_web_api(
    session: Session, tmp_path: Path
) -> None:
    candidate = session.triage()[0]
    with closing(sqlite3.connect(session.path)) as db, db:
        db.executemany(
            "INSERT OR REPLACE INTO meta VALUES (?, ?)",
            [
                ("noise_version", "1"),
                ("noise_summary", '{"covered":6,"total":16,"tags":["wil_telemetry"]}'),
            ],
        )
        db.execute(
            "UPDATE diff_summary SET noise_ratio = ? WHERE match_id = ?",
            (0.625, candidate.match_id),
        )

    def check_json(*, measured: bool) -> None:
        exported = patchlens.report(session, fmt="json", out=tmp_path / "noise.json")
        report = _validate_json(exported.read_text(encoding="utf-8"), "triage")
        report_row = next(
            row for row in report["candidates"] if row["match_id"] == candidate.match_id
        )
        application = create_app(session)
        with TestClient(
            application,
            base_url="http://127.0.0.1",
            headers={"Authorization": f"Bearer {application.state.access_token}"},
        ) as client:
            summary = client.get("/api/session").json()["summary"]
            items = client.get("/api/candidates").json()["items"]
            live_row = next(
                row for row in items if row["match_id"] == candidate.match_id
            )
        assert report["summary"] == summary
        if measured:
            assert summary["noise_ratio"] == 0.375
            assert report_row["noise_ratio"] == live_row["noise_ratio"] == 0.625
        else:
            for row in (summary, report_row, live_row):
                assert "noise_ratio" not in row

    check_json(measured=True)
    for lang, label in (("en", "Change noise"), ("zh-CN", "变更噪声比例")):
        output = patchlens.report(
            session, out=tmp_path / f"noise-{lang}.html", lang=lang
        )
        text = output.read_text(encoding="utf-8")
        assert label in text
        assert re.search(r"<dd data-session-noise[^>]*>37\.5%</dd>", text)
        assert "data-candidate-noise>62.5%</td>" in text

    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute("DELETE FROM meta WHERE key IN ('noise_version', 'noise_summary')")
    check_json(measured=False)
    legacy = patchlens.report(session, out=tmp_path / "legacy.html").read_text(
        encoding="utf-8"
    )
    assert "data-session-noise" not in legacy and "data-candidate-noise" not in legacy


def test_full_and_single_function_html_escape_both_pseudocode_sides(
    session: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_html, "_CFG_BUNDLE", tmp_path / "unbuilt")
    output = tmp_path / "full.html"
    assert patchlens.report(session, out=output, lang="en") == output
    _assert_safe_code_display(output)
    assert "data-report-cfg" not in output.read_text(encoding="utf-8")
    first = output.read_bytes()
    assert patchlens.report(session, out=output, lang="en") == output
    assert output.read_bytes() == first

    candidate = session.candidates(top=1)[0]
    target = tmp_path / "one.html"
    assert session.function_diff(candidate).to_html(target, lang="zh-CN") == target
    _assert_safe_code_display(target)


def test_report_cli_json_file_and_status_follow_distinct_schemas(
    session: Session, tmp_path: Path
) -> None:
    output = tmp_path / "report.json"
    runner = CliRunner()
    result = runner.invoke(
        app, ["--json", "report", str(session.path), "-f", "json", "-o", str(output)]
    )
    assert result.exit_code == 0, result.output
    status = _validate_json(result.stdout, "report")
    assert status["schema"] == "patchlens.report/v1"
    assert status["format"] == "json"
    assert Path(status["report"]) == output
    file_report = _validate_json(output.read_text(encoding="utf-8"), "triage")
    assert file_report["candidates"]

    html = tmp_path / "report.html"
    html_result = runner.invoke(
        app, ["report", str(session.path), "-f", "html", "-o", str(html)]
    )
    assert html_result.exit_code == 0, html_result.output
    _assert_safe_code_display(html)

    existing = runner.invoke(app, ["--json", "triage", str(session.path), "--top", "1"])
    assert existing.exit_code == 0, existing.output
    triage = _validate_json(existing.stdout, "triage")
    assert Path(triage["session"]) == session.path
    assert len(triage["candidates"]) == 1


def test_report_cannot_overwrite_its_input_session(session: Session) -> None:
    session.triage()
    before = session.path.read_bytes()
    with pytest.raises(PatchLensError):
        patchlens.report(session, out=session.path)
    candidate = session.candidates(top=1)[0]
    with pytest.raises(PatchLensError):
        session.function_diff(candidate).to_html(session.path)
    assert session.path.read_bytes() == before
