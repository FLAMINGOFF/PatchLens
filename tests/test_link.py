import ast
import socket
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from fastapi.testclient import TestClient
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.server import create_app
from patchlens.session import Session, open_session
from patchlens.session.coloring import coloring, find_side, locate, side_refs

from plugins.common import patchlens_link as link

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "testdata/fixtures/rules"
PLUGINS = ROOT / "plugins"


@pytest.fixture
def session(tmp_path: Path) -> Session:
    """The added-length-check pair plus an added and an unchanged function."""
    paths = {name: tmp_path / f"{name}.plx" for name in ("old", "new")}
    for name in ("old", "new"):
        fixture = RULES / f"added-length-check-{name}.sql"
        with create_plx(paths[name]) as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            if name == "new":
                db.execute(
                    """INSERT INTO function VALUES
                       (3, 4608, 'fixture_added', 'dwarf', NULL, 1, 1, 1, 0)"""
                )
                db.execute("INSERT INTO function_chunk VALUES (3, 4608, 4609)")
                db.execute("INSERT INTO block VALUES (9, 3, 4608, 4609, 1, 3)")
                db.execute(
                    "INSERT INTO insn VALUES (9, 0, 4608, X'C3', 'RET', '', 'ret')"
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
    opened = open_session(output)
    opened.triage()
    return opened


def _match_id(session: Session, name: str) -> int:
    with closing(sqlite3.connect(session.path)) as db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE coalesce(new_name, old_name) = ?",
            (name,),
        ).fetchone()
    assert isinstance(match_id, int)
    return match_id


def test_coloring_marks_changed_added_and_removed_code(session: Session) -> None:
    old, new = side_refs(session.path)
    assert (old.side, new.side) == ("old", "new")
    assert old.image_base == new.image_base == 0x100000
    assert find_side(session.path, new.sha256.upper()) == new
    assert find_side(session.path, "0" * 64) is None

    case = _match_id(session, "patchlens_case")
    added = _match_id(session, "fixture_added")
    newer = coloring(session.path, new)
    marks = {mark.name: mark for mark in newer.functions}
    # The unchanged function gets no color.
    assert set(marks) == {"CountValue", "patchlens_case", "fixture_added"}
    assert marks["patchlens_case"].status == "changed"
    assert marks["patchlens_case"].rank == 1
    assert marks["patchlens_case"].ranges == ((4480, 4487), (4496, 4502))
    assert (marks["fixture_added"].status, marks["fixture_added"].ranges) == (
        "added",
        ((4608, 4609),),
    )
    assert marks["fixture_added"].match_id == added
    blocks = [
        (mark.start_rva, mark.end_rva, mark.status)
        for mark in newer.blocks
        if mark.match_id == case
    ]
    assert blocks == [
        (4480, 4485, "modified"),
        (4485, 4487, "added"),
        (4496, 4502, "added"),
    ]
    # The old binary has no added function and only the modified block.
    older = coloring(session.path, old)
    assert {mark.name for mark in older.functions} == {"CountValue", "patchlens_case"}
    assert [
        (mark.start_rva, mark.status) for mark in older.blocks if mark.match_id == case
    ] == [(4480, "modified")]


def test_locate_maps_addresses_to_the_other_side(session: Session) -> None:
    old, new = side_refs(session.path)
    case = _match_id(session, "patchlens_case")
    # An added block has no counterpart, so the other side gets the entry.
    found = locate(session.path, new, 4486)
    assert found is not None and (found.match_id, found.other_rva) == (case, 4480)
    # A modified block maps to the start of its counterpart.
    found = locate(session.path, old, 4481)
    assert found is not None and (found.match_id, found.other_rva) == (case, 4480)
    added = locate(session.path, new, 4608)
    assert added is not None and added.other_rva is None
    # Functions without a view are only found at their entry.
    same = locate(session.path, new, 4624)
    assert same is not None and same.match_id == _match_id(session, "fixture_same")
    assert same.other_rva == 4624
    assert locate(session.path, new, 0x9999) is None


@pytest.fixture
def client(session: Session) -> Iterator[TestClient]:
    app = create_app(session)
    with TestClient(
        app,
        base_url="http://127.0.0.1",
        headers={"Authorization": f"Bearer {app.state.access_token}"},
    ) as test_client:
        yield test_client


def test_coloring_and_cursor_routes(session: Session, client: TestClient) -> None:
    sides = client.get("/api/link/sides").json()
    assert [side["side"] for side in sides] == ["old", "new"]
    new = sides[1]["sha256"]
    colors = client.get("/api/link/coloring", params={"sha256": new})
    assert colors.status_code == 200
    assert colors.json()["side"]["file_name"] == "added-length-check-new.so"
    assert {item["status"] for item in colors.json()["blocks"]} == {
        "added",
        "modified",
    }
    unknown = client.get("/api/link/coloring", params={"sha256": "0" * 64})
    assert unknown.status_code == 404
    bad = client.get("/api/link/coloring", params={"sha256": "zz"})
    assert bad.status_code == 422

    assert client.get("/api/link/cursor").status_code == 204
    case = _match_id(session, "patchlens_case")
    moved = client.post(
        "/api/link/cursor", json={"source": "ida-1", "sha256": new, "rva": 4485}
    )
    assert moved.status_code == 200
    first = moved.json()
    assert (first["seq"], first["match_id"]) == (1, case)
    assert [(item["side"], item["rva"]) for item in first["targets"]] == [
        ("new", 4485),
        ("old", 4480),
    ]
    picked = client.post(
        "/api/link/cursor",
        json={"source": "web", "match_id": case, "old_rva": 4480, "new_rva": 4496},
    ).json()
    assert picked["seq"] == 2
    assert [(item["side"], item["rva"]) for item in picked["targets"]] == [
        ("old", 4480),
        ("new", 4496),
    ]
    assert client.get("/api/link/cursor", params={"after": 1}).json() == picked
    assert client.get("/api/link/cursor", params={"after": 2}).status_code == 204

    invalid = (
        {"source": "web", "match_id": case},
        {"source": "Web", "match_id": case, "old_rva": 1},
        {"source": "web", "sha256": new, "rva": -1},
        {"source": "web", "sha256": new, "rva": 1, "extra": 1},
    )
    for body in invalid:
        assert client.post("/api/link/cursor", json=body).status_code == 422
    missing = client.post(
        "/api/link/cursor", json={"source": "web", "match_id": 999, "old_rva": 1}
    )
    assert missing.status_code == 404
    elsewhere = client.post(
        "/api/link/cursor", json={"source": "ida-1", "sha256": "1" * 64, "rva": 1}
    )
    assert elsewhere.status_code == 404
    wrong = {"Authorization": "Bearer wrong"}
    assert client.get("/api/link/sides", headers=wrong).status_code == 401


@pytest.fixture
def service(session: Session) -> Iterator[tuple[str, str]]:
    """A real loopback server, as the plugins reach it."""
    app = create_app(session)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}/", app.state.access_token
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()


def test_plugin_client_colors_and_follows(
    session: Session, service: tuple[str, str]
) -> None:
    url, token = service
    ida = link.Link(url, token, source=link.new_source("ida"))
    web = link.Link(url, token, source="web")
    old, new = side_refs(session.path)
    assert [side["sha256"] for side in ida.sides()] == [old.sha256, new.sha256]
    assert ida.coloring("0" * 64) is None
    colors = ida.coloring(new.sha256)
    assert colors is not None
    plan = link.color_plan(colors, 0x400000)
    functions = [item for item in plan if item.kind == "function"]
    assert functions[0].start == 0x400000 + colors["functions"][0]["rva"]
    assert {item.label for item in functions} >= {"PatchLens #1", "PatchLens #2"}
    assert plan.index(functions[-1]) < min(
        index for index, item in enumerate(plan) if item.kind == "block"
    )

    jumps: list[int] = []
    jumped = threading.Event()

    def jump(address: int) -> None:
        jumps.append(address)
        jumped.set()

    follower = link.Follower(ida, new.sha256, 0x400000, jump, wait=5)
    follower.start_after_latest()
    follower.start()
    try:
        case = _match_id(session, "patchlens_case")
        # Its own move is not followed; the workbench's move is.
        ida.post_cursor(new.sha256, 4485)
        web._request(
            "POST",
            "/api/link/cursor",
            {"source": "web", "match_id": case, "new_rva": 4496},
        )
        assert jumped.wait(10)
        assert jumps == [0x400000 + 4496]
    finally:
        follower.stop()
        follower.join(10)
    assert not follower.is_alive()

    wrong = link.Link(url, "wrong-token", source="ida-1")
    with pytest.raises(link.LinkError, match="HTTP 401"):
        wrong.sides()


def test_publisher_sends_the_latest_move_without_echoes() -> None:
    sent: list[tuple[str, int]] = []
    posted = threading.Event()

    class Recorder(link.Link):
        def post_cursor(self, sha256: str, rva: int) -> dict[str, Any] | None:
            sent.append((sha256, rva))
            posted.set()
            return None

    recorder = Recorder("http://127.0.0.1:1/", "t", source="ida-1")
    publisher = link.Publisher(recorder, "AB" * 32, 0x1000, interval=0.05)
    try:
        publisher.suppress(0x1010)
        publisher.moved(0x1010)
        publisher.moved(0x10)  # below the image base
        publisher.moved(0x1020)
        assert posted.wait(5)
        time.sleep(0.2)
        assert sent == [("ab" * 32, 0x20)]
    finally:
        publisher.stop()


def test_link_helpers() -> None:
    assert link.to_bgr(0x112233) == 0x332211
    assert link.to_components(0x112233) == (0x11, 0x22, 0x33)
    assert link.check_url(" http://127.0.0.1:8765/ ") == "http://127.0.0.1:8765"
    for url in (
        "https://127.0.0.1:8765/",
        "http://localhost:8765/",
        "http://127.0.0.1/",
        "http://user:pw@127.0.0.1:8765/",
        "http://127.0.0.1:8765/api",
        "http://example.test:8765/",
    ):
        with pytest.raises(link.LinkError):
            link.check_url(url)
    with pytest.raises(link.LinkError):
        link.Link("http://127.0.0.1:8765/", " ", source="ida-1")
    source = link.new_source("ida")
    assert source.startswith("ida-") and len(source) == 8
    event = {"seq": 3, "source": "web", "targets": [{"sha256": "AB", "rva": 5}]}
    assert list(link.targets(event, "ab")) == [5]
    assert list(link.targets(event, "cd")) == []


@pytest.mark.parametrize(
    "path",
    [
        PLUGINS / "common/patchlens_link.py",
        PLUGINS / "ida/patchlens/patchlens_ida.py",
        PLUGINS / "binja/patchlens/__init__.py",
        PLUGINS / "ghidra/PatchLens/ghidra_scripts/PatchLensFollow.py",
    ],
    ids=lambda path: path.relative_to(PLUGINS).parts[0],
)
def test_plugin_sources_parse_for_python_39(path: Path) -> None:
    # Disassemblers embed their own Python; keep to syntax 3.9 understands.
    ast.parse(path.read_text(encoding="utf-8"), str(path), feature_version=(3, 9))
