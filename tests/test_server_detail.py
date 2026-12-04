import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.server import create_app, detail
from patchlens.session import Session, open_session

_FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"
_ADDED_BLOCK = -((1 << 53) + 17)


def _replace_helper(db: sqlite3.Connection, *, increment: int, backedge: bool) -> None:
    db.execute("DELETE FROM ref WHERE function_id = 1")
    db.execute("DELETE FROM ir_summary WHERE function_id = 1")
    db.execute("DELETE FROM insn WHERE block_id = 1")
    end = 4473 if backedge else 4468
    n_insns = 3 if backedge else 2
    db.execute(
        "UPDATE function SET size = ?, n_insns = ? WHERE id = 1", (end - 4464, n_insns)
    )
    db.execute("UPDATE function_chunk SET end_rva = ? WHERE function_id = 1", (end,))
    db.execute("UPDATE block SET end_rva = ?, n_insns = ? WHERE id = 1", (end, n_insns))
    if backedge:
        db.execute(
            "INSERT INTO insn VALUES (1, 0, 4464, X'E80B000000', 'CALL', '0x00101180', 'call fn:2')"
        )
        db.execute("INSERT INTO call VALUES (1, 0, 4464, 2, NULL, 'direct')")
    db.execute(
        "INSERT INTO insn VALUES (1, ?, ?, ?, 'LEA', ?, ?)",
        (
            int(backedge),
            4469 if backedge else 4464,
            bytes((0x8D, 0x47, increment)),
            f"EAX, [RDI + 0x{increment:x}]",
            f"lea eax [ rdi + 0x{increment:x} ]",
        ),
    )
    db.execute(
        "INSERT INTO insn VALUES (1, ?, ?, X'C3', 'RET', '', 'ret')",
        (n_insns - 1, end - 1),
    )


def _session(
    tmp_path: Path, *, cycle: bool = False, stable_helper: bool = False
) -> Session:
    for name in ("old", "new"):
        fixture = _FIXTURES / f"added-length-check-{name}.sql"
        with create_plx(tmp_path / f"{name}.plx") as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            if cycle:
                _replace_helper(db, increment=1 if name == "old" else 2, backedge=True)
            elif stable_helper and name == "old":
                _replace_helper(db, increment=1, backedge=False)
            if name == "new":
                db.execute(
                    "INSERT INTO function VALUES (3, 4608, 'only_new', 'dwarf', NULL, 1, 1, 1, 0)"
                )
                db.execute("INSERT INTO function_chunk VALUES (3, 4608, 4609)")
                db.execute(
                    "INSERT INTO block VALUES (?, 3, 4608, 4609, 1, 3)", (_ADDED_BLOCK,)
                )
                db.execute(
                    "INSERT INTO insn VALUES (?, 0, 4608, X'C3', 'RET', '', 'ret')",
                    (_ADDED_BLOCK,),
                )
    path = tmp_path / "detail.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(path), "{}"
    )
    return open_session(path)


def _match(session: Session, name: str) -> int:
    with closing(sqlite3.connect(session.path)) as db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = ?", (name,)
        ).fetchone()
    return int(match_id)


@contextmanager
def _client(session: Session) -> Iterator[TestClient]:
    app = create_app(session)
    with TestClient(
        app,
        base_url="http://127.0.0.1",
        headers={"Authorization": f"Bearer {app.state.access_token}"},
    ) as client:
        yield client


def test_full_instructions_include_unchanged_context_in_address_order(
    tmp_path: Path,
) -> None:
    session = _session(tmp_path)
    helper = _match(session, "CountValue")
    before = session.path.read_bytes()
    with _client(session) as client:
        response = client.get(f"/api/functions/{helper}/instructions")
    assert response.status_code == 200
    assert response.json() == {
        "old": [
            {"block": "1", "rva": 4464, "text": "AND EDI, 0x3f"},
            {"block": "1", "rva": 4467, "text": "LEA EAX, [RDI + 0x1]"},
            {"block": "1", "rva": 4470, "text": "RET"},
        ],
        "new": [
            {"block": "1", "rva": 4464, "text": "LEA EAX, [RDI + 0x1]"},
            {"block": "1", "rva": 4467, "text": "RET"},
        ],
    }
    assert session.path.read_bytes() == before


def test_detail_distinguishes_absent_sides_and_missing_views(tmp_path: Path) -> None:
    session = _session(tmp_path, stable_helper=True)
    root, helper, added = (
        _match(session, name) for name in ("patchlens_case", "CountValue", "only_new")
    )
    before = session.path.read_bytes()
    with _client(session) as client:
        response = client.get(f"/api/functions/{added}/instructions")
        assert response.status_code == 200
        assert response.json() == {
            "old": None,
            "new": [{"block": str(_ADDED_BLOCK), "rva": 4608, "text": "RET"}],
        }
        response = client.get(f"/api/functions/{helper}/instructions")
        assert response.status_code == 200
        assert response.json() == {"old": [], "new": []}
        added_graph = client.get(f"/api/functions/{added}/callgraph").json()
        assert added_graph["old"] is None
        assert added_graph["new"] == {
            "nodes": [{"id": "3", "name": "only_new", "rva": 4608, "depth": 0}],
            "edges": [],
            "complete": True,
        }
        one = client.get(f"/api/functions/{root}/callgraph").json()
        two = client.get(f"/api/functions/{root}/callgraph", params={"hops": 2}).json()
        for side in ("old", "new"):
            assert one[side]["complete"] is True
            assert one[side]["nodes"] == [
                {"id": "2", "name": "patchlens_case", "rva": 4480, "depth": 0},
                {"id": "1", "name": "CountValue", "rva": 4464, "depth": 1},
            ]
            assert two[side] == {**one[side], "complete": False}
    assert session.path.read_bytes() == before


def test_callgraph_walk_is_bounded_and_preserves_back_edges(tmp_path: Path) -> None:
    session = _session(tmp_path, cycle=True)
    root = _match(session, "patchlens_case")
    before = session.path.read_bytes()
    with _client(session) as client:
        path = f"/api/functions/{root}/callgraph"
        one = client.get(path, params={"hops": 1})
        two = client.get(path, params={"hops": 2})
        three = client.get(path, params={"hops": 3})
        for response in (one, two, three):
            assert response.status_code == 200
        expected = [{"source": "2", "target": "1"}]
        for side in ("old", "new"):
            assert one.json()[side]["edges"] == expected
            assert two.json()[side] == {
                **one.json()[side],
                "edges": [{"source": "1", "target": "2"}, *expected],
            }
            assert three.json()[side] == two.json()[side]
            assert two.json()[side]["complete"] is True
        assert client.get(path, params={"hops": 0}).status_code == 422
        assert client.get(path, params={"hops": 4}).status_code == 422
        assert client.get("/api/functions/9999/callgraph").status_code == 404
        assert client.get("/api/functions/9999/instructions").status_code == 404
    assert session.path.read_bytes() == before


@pytest.mark.parametrize(
    ("limit", "nodes", "edges"), [("_MAX_NODES", 1, 0), ("_MAX_EDGES", 2, 1)]
)
def test_callgraph_indicates_truncated_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str, nodes: int, edges: int
) -> None:
    session = _session(tmp_path, cycle=True)
    root = _match(session, "patchlens_case")
    monkeypatch.setattr(detail, limit, 1)
    with _client(session) as client:
        response = client.get(f"/api/functions/{root}/callgraph", params={"hops": 2})
    assert response.status_code == 200
    for graph in response.json().values():
        assert graph["complete"] is False
        assert len(graph["nodes"]) == nodes
        assert len(graph["edges"]) == edges
