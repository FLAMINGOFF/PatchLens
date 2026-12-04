import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest
import zstandard
from fastapi.testclient import TestClient
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.server import create_app
from patchlens.session import Session, _function_views, open_session

_FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"
_SIGNED_BLOCK = -((1 << 53) + 17)
_OLD = "unsigned value(unsigned v) {\n    return CountValue(v);\n}\n"
_NEW = (
    "unsigned value(unsigned v) {\n"
    "    if (v < 33) return CountValue(v);\n"
    "    return 0;\n}\n"
)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    paths = {name: tmp_path / f"{name}.plx" for name in ("old", "new")}
    for name, code in (("old", _OLD), ("new", _NEW)):
        fixture = _FIXTURES / f"added-length-check-{name}.sql"
        with create_plx(paths[name]) as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            db.execute(
                """INSERT INTO pseudocode
                   SELECT id, 'ok', ? FROM function WHERE name = 'patchlens_case'""",
                (zstandard.compress(code.encode("utf-8")),),
            )
            if name == "new":
                db.execute(
                    """INSERT INTO pseudocode
                       SELECT id, 'timeout', NULL FROM function WHERE name = 'CountValue'"""
                )
                db.execute(
                    """INSERT INTO function VALUES
                       (3, 4608, 'fixture_added', 'dwarf', NULL, 1, 1, 1, 0)"""
                )
                db.execute("INSERT INTO function_chunk VALUES (3, 4608, 4609)")
                db.execute(
                    "INSERT INTO block VALUES (?, 3, 4608, 4609, 1, 3)",
                    (_SIGNED_BLOCK,),
                )
                db.execute(
                    "INSERT INTO insn VALUES (?, 0, 4608, X'C3', 'RET', '', 'ret')",
                    (_SIGNED_BLOCK,),
                )
            same_id = 3 if name == "old" else 4
            db.execute(
                """INSERT INTO function VALUES
                   (?, 4624, 'fixture_same', 'dwarf', NULL, 1, 1, 1, 0)""",
                (same_id,),
            )
            db.execute("INSERT INTO function_chunk VALUES (?, 4624, 4625)", (same_id,))
            db.execute("INSERT INTO block VALUES (5, ?, 4624, 4625, 1, 3)", (same_id,))
            db.execute("INSERT INTO insn VALUES (5, 0, 4624, X'C3', 'RET', '', 'ret')")

    output = tmp_path / "comparison.pldb"
    _core.match_and_diff(str(paths["old"]), str(paths["new"]), str(output), "{}")
    return open_session(output)


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    app = create_app(session)
    with TestClient(
        app,
        base_url="http://127.0.0.1",
        headers={"Authorization": f"Bearer {app.state.access_token}"},
    ) as api:
        yield api


def _match_id(session: Session, name: str) -> int:
    with closing(sqlite3.connect(session.path)) as db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = ?", (name,)
        ).fetchone()
    return int(match_id)


def test_session_and_candidates_read_saved_rankings_only(
    session: Session, client: TestClient
) -> None:
    before = session.path.read_bytes()
    response = client.get("/api/session")
    assert response.status_code == 200
    assert response.json() == {"name": session.path.name, "summary": session.summary()}
    response = client.get("/api/candidates")
    assert response.status_code == 200
    assert response.json() == {
        "ranked": False,
        "total": 0,
        "offset": 0,
        "limit": 50,
        "items": [],
    }
    assert session.path.read_bytes() == before

    ranking = session.triage()
    before = session.path.read_bytes()
    assert len(ranking) >= 2
    for offset, candidate in enumerate(ranking[:2]):
        response = client.get("/api/candidates", params={"offset": offset, "limit": 1})
        assert response.status_code == 200
        page = response.json()
        assert (page["ranked"], page["total"], page["offset"], page["limit"]) == (
            True,
            len(ranking),
            offset,
            1,
        )
        (item,) = page["items"]
        assert (item["rank"], item["score"], item["match_id"]) == (
            candidate.rank,
            candidate.score,
            candidate.match_id,
        )
        assert item["breakdown"] == candidate.breakdown
        changes = session.function_diff(candidate).blocks
        assert item["blocks"] == {
            "added": len(changes.added),
            "removed": len(changes.removed),
            "modified": len(changes.modified),
        }
    empty = client.get("/api/candidates", params={"offset": len(ranking)}).json()
    assert empty["ranked"] and empty["total"] == len(ranking) and empty["items"] == []
    assert client.get("/api/candidates", params={"limit": 101}).status_code == 422
    assert client.get("/api/candidates", params={"offset": -1}).status_code == 422
    assert session.path.read_bytes() == before


def test_structural_diff_and_both_cfgs(session: Session, client: TestClient) -> None:
    match_id = _match_id(session, "patchlens_case")
    before = session.path.read_bytes()
    diff = client.get(f"/api/functions/{match_id}/diff")
    assert diff.status_code == 200
    body = diff.json()
    assert (
        body["match_id"],
        body["kind"],
        body["changed"],
        body["view_available"],
    ) == (match_id, "matched", True, True)
    assert body["old"]["name"] == body["new"]["name"] == "patchlens_case"
    assert body["blocks"]["added"] and body["blocks"]["modified"]
    assert body["edges"] and body["insns"]
    assert any(
        edit["new"] and edit["new"]["mnemonic"] == "CMP" for edit in body["insns"]
    )

    cfg = client.get(f"/api/functions/{match_id}/cfg")
    assert cfg.status_code == 200
    graph = cfg.json()
    assert graph["match_id"] == match_id
    assert graph["alignment"] == body["blocks"]
    assert graph["old"]["function"]["entry_rva"] == 4480
    assert [block["id"] for block in graph["old"]["blocks"]] == ["2"]
    assert graph["old"]["edges"] == []
    assert {block["id"] for block in graph["new"]["blocks"]} == {"2", "3", "4"}
    assert {
        (edge["src_block"], edge["dst_block"], edge["kind"], edge["case_idx"])
        for edge in graph["new"]["edges"]
    } == {("2", "3", "false", -1), ("2", "4", "true", -1)}
    assert any(
        edit["new"] and edit["new"]["src_block"] == "2" for edit in body["edges"]
    )
    assert session.path.read_bytes() == before


def test_pseudocode_returns_saved_or_unavailable_without_writes(
    session: Session, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    decompile = Mock(side_effect=AssertionError("read routes must not decompile"))
    monkeypatch.setattr(_function_views, "load_pseudocode", decompile)
    before = session.path.read_bytes()
    patch = _match_id(session, "patchlens_case")
    response = client.get(f"/api/functions/{patch}/pseudocode")
    assert response.status_code == 200
    body = response.json()
    assert body["old"] == {"status": "ok", "text": _OLD}
    assert body["new"] == {"status": "ok", "text": _NEW}
    assert "+    if (v < 33)" in body["unified"]

    helper = _match_id(session, "CountValue")
    response = client.get(f"/api/functions/{helper}/pseudocode")
    assert response.status_code == 200
    assert response.json() == {
        "match_id": helper,
        "old": {"status": "unavailable", "text": None},
        "new": {"status": "timeout", "text": None},
        "unified": "",
    }
    decompile.assert_not_called()
    assert session.path.read_bytes() == before


def test_cfg_preserves_signed_block_ids_and_missing_sides(
    session: Session, client: TestClient
) -> None:
    added = _match_id(session, "fixture_added")
    cfg = client.get(f"/api/functions/{added}/cfg")
    assert cfg.status_code == 200
    assert cfg.json()["old"] is None
    assert cfg.json()["new"]["blocks"][0]["id"] == str(_SIGNED_BLOCK)
    (added_block,) = cfg.json()["alignment"]["added"]
    assert added_block["new"] == str(_SIGNED_BLOCK)
    diff = client.get(f"/api/functions/{added}/diff")
    assert diff.json()["old"] is None
    assert diff.json()["kind"] == "added"
    assert diff.json()["blocks"]["added"][0]["new"] == str(_SIGNED_BLOCK)
    assert diff.json()["insns"][0]["new"]["block"] == str(_SIGNED_BLOCK)
    code = client.get(f"/api/functions/{added}/pseudocode")
    assert code.json()["old"] is None
    schemas = client.get("/openapi.json").json()["components"]["schemas"]
    assert schemas["GraphBlock"]["properties"]["id"]["type"] == "string"
    assert schemas["GraphEdge"]["properties"]["src_block"]["type"] == "string"
    assert schemas["Instruction"]["properties"]["block"]["type"] == "string"

    same = _match_id(session, "fixture_same")
    unchanged = client.get(f"/api/functions/{same}/cfg")
    assert unchanged.status_code == 200
    assert unchanged.json()["view_available"] is False
    assert unchanged.json()["old"] is unchanged.json()["new"] is None
    diff = client.get(f"/api/functions/{same}/diff")
    assert diff.json()["view_available"] is False
    assert diff.json()["old"]["name"] == "fixture_same"
    assert not diff.json()["insns"]


@pytest.mark.parametrize("endpoint", ("diff", "cfg", "pseudocode"))
def test_unknown_and_invalid_matches_map_to_http_statuses(
    client: TestClient, endpoint: str
) -> None:
    assert client.get(f"/api/functions/999999/{endpoint}").status_code == 404
    assert client.get(f"/api/functions/0/{endpoint}").status_code == 422
    assert client.get(f"/api/functions/{1 << 63}/{endpoint}").status_code == 422
