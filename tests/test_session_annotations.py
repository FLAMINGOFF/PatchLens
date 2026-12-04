import sqlite3
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.server import create_app
from patchlens.session import Session, open_session

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"
_ANNOTATIONS = "/api/functions/1/annotations"


@pytest.fixture
def session(tmp_path: Path) -> Session:
    sample = tmp_path / "generated.plx"
    with create_plx(sample) as db:
        db.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))
    path = tmp_path / "fixture 会话 #&.pldb"
    _core.match_and_diff(str(sample), str(sample), str(path), "{}")
    return open_session(path)


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    app = create_app(session)
    with TestClient(
        app,
        base_url="http://127.0.0.1",
        headers={"Authorization": f"Bearer {app.state.access_token}"},
    ) as client:
        yield client


def test_annotation_http_round_trip_and_legacy_records(
    client: TestClient, session: Session
) -> None:
    assert client.get(_ANNOTATIONS).json() == []
    with closing(sqlite3.connect(session.path)) as db, db:
        db.executemany(
            "INSERT INTO annotation VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    10,
                    "match:1",
                    "rename",
                    "legacy name",
                    "reviewer",
                    "2026-01-01T00:00:00Z",
                ),
                (
                    11,
                    "match:2",
                    "note",
                    "kept separately",
                    None,
                    "2026-01-01T00:00:00Z",
                ),
            ],
        )
    note_value = "Reviewer's note / 审阅备注\nSecond line"
    first = client.post(
        _ANNOTATIONS, json={"kind": "note", "value": note_value, "author": "Alice"}
    )
    second = client.post(_ANNOTATIONS, json={"kind": "verdict", "value": "undecided"})
    assert first.status_code == second.status_code == 201
    note, verdict = first.json(), second.json()
    assert note == {
        "id": 12,
        "target": "match:1",
        "kind": "note",
        "value": note_value,
        "author": "Alice",
        "created_at": note["created_at"],
    }
    assert datetime.fromisoformat(note["created_at"]).utcoffset() == timedelta(0)
    assert (verdict["id"], verdict["kind"], verdict["value"], verdict["author"]) == (
        13,
        "verdict",
        "undecided",
        None,
    )
    response = client.get(_ANNOTATIONS)
    assert response.status_code == 200
    assert response.json() == [
        {
            "id": 10,
            "target": "match:1",
            "kind": "rename",
            "value": "legacy name",
            "author": "reviewer",
            "created_at": "2026-01-01T00:00:00Z",
        },
        note,
        verdict,
    ]
    reopened = open_session(session.path)
    assert [record.value for record in reopened.annotations(1)] == [
        "legacy name",
        note_value,
        "undecided",
    ]
    assert [record.value for record in reopened.annotations(2)] == ["kept separately"]


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "verdict", "value": "pending"},
        {"kind": "note", "value": " \n "},
        {"kind": "rename", "value": "unused"},
        {"kind": "note", "value": "valid", "author": ""},
        {"kind": "note", "value": "valid", "target": "match:2"},
    ],
)
def test_annotation_route_rejects_invalid_body(
    client: TestClient, body: object
) -> None:
    assert client.post(_ANNOTATIONS, json=body).status_code == 422
    assert client.get(_ANNOTATIONS).json() == []


def test_annotation_routes_validate_match_id(client: TestClient) -> None:
    body = {"kind": "note", "value": "fixture note"}
    for match_id, code in ((0, 422), (2**63, 422), (9999, 404)):
        route = f"/api/functions/{match_id}/annotations"
        assert client.get(route).status_code == code
        assert client.post(route, json=body).status_code == code
    assert client.get(_ANNOTATIONS).json() == []


def test_session_annotations_append_atomically(session: Session) -> None:
    def save(index: int) -> int:
        return session.annotate("match:1", "note", f"note {index}").id

    with ThreadPoolExecutor(max_workers=4) as pool:
        assigned = list(pool.map(save, range(8)))
    saved = session.annotations(1)
    assert [record.id for record in saved] == sorted(set(assigned))
    assert {record.value for record in saved} == {f"note {i}" for i in range(8)}

    with pytest.raises(PatchLensError) as error:
        session.annotate("match:9999", "verdict", "rejected")
    assert error.value.exit_code == 2
    assert session.annotations(1) == saved
