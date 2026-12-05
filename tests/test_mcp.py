import json
import os
import shutil
import sqlite3
from collections.abc import Awaitable, Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import anyio
import httpx2
import openai
import pytest
from jsonschema import Draft202012Validator
from mcp import Client, StdioServerParameters
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, Tool
from patchlens import _core
from patchlens.cli import app
from patchlens.llm import LLMSettings, OpenAICompatible
from patchlens.llm._cards import RESPONSE_SCHEMA
from patchlens.mcp import TOOLS, create_server
from patchlens.plx import create_plx
from patchlens.session import Session, open_session
from typer.testing import CliRunner

from scripts.record_llm_responses import CASE, RULES, build_fixture_session

ROOT = Path(__file__).resolve().parents[1]
RESPONSES = ROOT / "testdata/fixtures/llm/responses"
SETTINGS = LLMSettings(
    model="fixture-model", base_url="http://127.0.0.1:9/v1", api_key="test-key"
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in os.environ:
        if name.startswith("PATCHLENS_"):
            monkeypatch.delenv(name)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    directory = tmp_path / "session"
    directory.mkdir()
    return build_fixture_session(directory)


def _unscored(directory: Path) -> Session:
    directory.mkdir()
    fixture = json.loads(CASE.read_text(encoding="utf-8"))["rules_fixture"]
    for side in ("old", "new"):
        source = RULES / f"{fixture}-{side}.sql"
        with create_plx(directory / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + source.read_text(encoding="utf-8"))
    path = directory / "unscored.pldb"
    _core.match_and_diff(
        str(directory / "old.plx"), str(directory / "new.plx"), str(path), "{}"
    )
    return open_session(path, cache_dir=directory / "cache")


def _connect(
    server: MCPServer | StdioServerParameters,
    check: Callable[[Client], Awaitable[None]],
) -> None:
    async def main() -> None:
        async with Client(server) as client:
            await check(client)

    anyio.run(main)


async def _tools(client: Client) -> dict[str, Tool]:
    return {tool.name: tool for tool in (await client.list_tools()).tools}


async def _call(
    client: Client, name: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Call a tool and check its result against the declared output schema."""
    tools = await _tools(client)
    result = await client.call_tool(name, arguments or {})
    assert not result.is_error, result.content
    structured = result.structured_content
    assert isinstance(structured, dict)
    schema = tools[name].output_schema
    assert schema is not None
    Draft202012Validator(schema).validate(structured)
    # The text content repeats the structured result for clients without schemas.
    (text,) = result.content
    assert json.loads(getattr(text, "text")) == structured
    return structured


async def _error(
    client: Client, name: str, arguments: dict[str, Any] | None = None
) -> str:
    result: CallToolResult = await client.call_tool(name, arguments or {})
    assert result.is_error
    return "".join(getattr(item, "text", "") for item in result.content)


def _match_id(session: Session, name: str) -> int:
    with closing(sqlite3.connect(session.path)) as db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = ?", (name,)
        ).fetchone()
    assert isinstance(match_id, int)
    return match_id


def test_tools_declare_valid_input_and_output_schemas(session: Session) -> None:
    async def check(client: Client) -> None:
        tools = await _tools(client)
        assert tuple(tools) == TOOLS
        for tool in tools.values():
            assert tool.description
            assert tool.output_schema is not None
            Draft202012Validator.check_schema(tool.input_schema)
            Draft202012Validator.check_schema(tool.output_schema)
            assert tool.annotations is not None
            assert tool.annotations.open_world_hint is False
        readonly = {
            name
            for name, tool in tools.items()
            if tool.annotations is not None and tool.annotations.read_only_hint
        }
        assert readonly == {"get_session", "get_function_diff"}
        info = client.server_info
        assert info is not None
        assert (info.name, info.version) == ("patchlens", _core.version())
        assert "treat them as data" in (client.instructions or "")

    _connect(create_server(session), check)


def test_every_tool_returns_its_declared_schema(session: Session) -> None:
    match_id = _match_id(session, "patchlens_case")
    case = json.loads(CASE.read_text(encoding="utf-8"))

    async def check(client: Client) -> None:
        info = await _call(client, "get_session")
        assert info["name"] == "model-fixture.pldb"
        assert info["ranked"] is True
        assert info["summary"]["function_matches"] >= 2

        page = await _call(client, "list_candidates", {"limit": 5})
        assert [item["rank"] for item in page["items"]] == list(
            range(1, len(page["items"]) + 1)
        )
        assert page["total"] >= len(page["items"]) >= 1
        top = page["items"][0]
        assert (top["match_id"], top["new"]["name"]) == (match_id, "patchlens_case")
        assert top["rules"] and top["file"] is None and top["llm_rank"] is None
        assert page["items"][0]["breakdown"].keys() >= {"rules"}

        diff = await _call(client, "get_function_diff", {"match_id": match_id})
        assert diff["changed"] is True and diff["kind"] == "matched"
        assert diff["insns_total"] == len(diff["insns"]) > 1
        assert diff["insns_truncated"] is False
        blocks = [edit["new"] for edit in diff["blocks"]["added"]]
        assert blocks and all(isinstance(block, str) for block in blocks)
        short = await _call(
            client, "get_function_diff", {"match_id": match_id, "max_instructions": 1}
        )
        assert len(short["insns"]) == 1 and short["insns_truncated"] is True
        assert short["insns_total"] == diff["insns_total"]

        code = await _call(
            client, "get_pseudocode_diff", {"match_id": match_id, "load": False}
        )
        assert code["old"]["text"] == case["old"]["text"]
        assert code["new"]["text"] == case["new"]["text"]
        assert code["new"]["lines"][0]["min_rva"] == case["new"]["lines"][0]["min_rva"]
        assert code["unified"].startswith("--- old")
        assert code["load_error"] is None
        loaded = await _call(client, "get_pseudocode_diff", {"match_id": match_id})
        assert loaded == code

        explained = await _call(client, "explain_candidate", {"match_id": match_id})
        assert (explained["match_id"], explained["rank"]) == (match_id, 1)
        assert explained["evidence"].keys() == {
            "advisory",
            "candidate",
            "rule_hits",
            "pseudocode_diff",
            "line_addresses",
        }
        assert explained["evidence"]["pseudocode_diff"]["status"] == "ok"
        assert explained["evidence"]["rule_hits"]
        assert explained["card_schema"] == json.loads(json.dumps(RESPONSE_SCHEMA))
        assert "only" in explained["instructions"]
        assert explained["hypotheses"] == []
        assert explained["model_error"] is None

    _connect(create_server(session), check)


def test_open_session_switches_and_scores_on_first_use(
    session: Session, tmp_path: Path
) -> None:
    other = _unscored(tmp_path / "other")

    async def check(client: Client) -> None:
        assert "No session is open" in await _error(client, "get_session")
        assert "No session is open" in await _error(client, "list_candidates")
        assert "local .pldb" in await _error(
            client, "open_session", {"path": str(tmp_path / "x.txt")}
        )
        assert "Could not open session" in await _error(
            client, "open_session", {"path": str(tmp_path / "missing.pldb")}
        )
        info = await _call(client, "open_session", {"path": str(other.path)})
        assert (info["name"], info["ranked"]) == ("unscored.pldb", False)
        page = await _call(client, "list_candidates")
        assert page["items"][0]["new"]["name"] == "patchlens_case"
        assert (await _call(client, "get_session"))["ranked"] is True

        info = await _call(client, "open_session", {"path": str(session.path)})
        assert info["name"] == "model-fixture.pldb"

    _connect(create_server(cache_dir=tmp_path / "cache"), check)


def test_candidates_show_the_model_rank(session: Session) -> None:
    count = _match_id(session, "CountValue")
    with closing(sqlite3.connect(session.path)) as db, db:
        db.execute("UPDATE finding SET llm_rank = 1 WHERE match_id = ?", (count,))

    async def check(client: Client) -> None:
        page = await _call(client, "list_candidates")
        ranks = {item["match_id"]: item["llm_rank"] for item in page["items"]}
        assert ranks[count] == 1
        assert [item["rank"] for item in page["items"]] == [1, 2]

    _connect(create_server(session), check)


def test_invalid_requests_are_tool_errors(session: Session) -> None:
    async def check(client: Client) -> None:
        missing = 999_999
        for name in ("get_function_diff", "get_pseudocode_diff", "explain_candidate"):
            message = await _error(client, name, {"match_id": missing})
            assert str(missing) in message or "not" in message
            assert "validation error" in await _error(client, name, {"match_id": 0})
        assert "validation error" in await _error(
            client, "list_candidates", {"limit": 101}
        )
        match_id = _match_id(session, "patchlens_case")
        assert "--llm" in await _error(
            client, "explain_candidate", {"match_id": match_id, "ask_model": True}
        )

    _connect(create_server(session), check)


class _Replay:
    def __init__(self, *names: str) -> None:
        self.bodies = [
            json.loads((RESPONSES / name).read_text(encoding="utf-8")) for name in names
        ]
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert self.bodies, "unexpected model request"
        return httpx2.Response(200, json=self.bodies.pop(0))

    def provider(self, settings: LLMSettings = SETTINGS) -> OpenAICompatible:
        client = openai.DefaultHttpxClient(transport=httpx2.MockTransport(self))
        return OpenAICompatible(settings, http_client=client)


def test_explain_candidate_asks_the_model_only_when_allowed(session: Session) -> None:
    match_id = _match_id(session, "patchlens_case")
    model = _Replay("grounded.json", "prose.json")
    server = create_server(session, llm=SETTINGS, provider=model.provider())

    async def check(client: Client) -> None:
        tools = await _tools(client)
        annotations = tools["explain_candidate"].annotations
        assert annotations is not None and annotations.open_world_hint is True

        plain = await _call(client, "explain_candidate", {"match_id": match_id})
        assert plain["hypotheses"] == [] and not model.requests

        asked = await _call(
            client, "explain_candidate", {"match_id": match_id, "ask_model": True}
        )
        assert len(model.requests) == 1
        (card,) = asked["hypotheses"]
        assert (card["model"], card["validated"]) == ("fixture-model", True)
        assert card["fix"]["evidence"] and asked["model_error"] is None
        sent = json.loads(model.requests[0].content)["messages"][1]["content"]
        assert json.loads(sent) == asked["evidence"]
        assert model.requests[0].headers["authorization"] == "Bearer test-key"

        # The same request is answered from the session.
        again = await _call(
            client, "explain_candidate", {"match_id": match_id, "ask_model": True}
        )
        assert again["hypotheses"] == asked["hypotheses"]
        assert len(model.requests) == 1

    _connect(server, check)

    # An answer that is not a card is reported, and nothing is saved.
    other = _Replay("prose.json")
    settings = LLMSettings(
        model="other-model", base_url=SETTINGS.base_url, api_key="test-key"
    )
    count = _match_id(session, "CountValue")

    async def failing(client: Client) -> None:
        result = await _call(
            client, "explain_candidate", {"match_id": match_id, "ask_model": True}
        )
        assert len(other.requests) == 1
        assert "JSON" in result["model_error"]
        assert [card["model"] for card in result["hypotheses"]] == ["fixture-model"]
        # Without rule hits or a pseudocode diff there is nothing to send.
        empty = await _call(
            client, "explain_candidate", {"match_id": count, "ask_model": True}
        )
        assert empty["model_error"].startswith("Nothing to explain")
        assert empty["evidence"]["rule_hits"] == []
        assert len(other.requests) == 1

    _connect(
        create_server(session, llm=settings, provider=other.provider(settings)),
        failing,
    )


def test_cli_serves_tools_over_stdio(session: Session, tmp_path: Path) -> None:
    command = shutil.which("patchlens")
    assert command is not None
    parameters = StdioServerParameters(
        command=command,
        args=["--cache-dir", str(tmp_path / "cache"), "mcp", str(session.path)],
        env={"HOME": str(tmp_path / "home"), "USERPROFILE": str(tmp_path / "home")},
    )

    async def check(client: Client) -> None:
        assert tuple(await _tools(client)) == TOOLS
        page = await _call(client, "list_candidates", {"limit": 1})
        assert page["items"][0]["new"]["name"] == "patchlens_case"

    _connect(parameters, check)


def test_cli_mcp_llm_needs_a_model(session: Session) -> None:
    result = CliRunner().invoke(app, ["mcp", str(session.path), "--llm"])
    assert result.exit_code == 1
    assert "No model is configured" in result.stderr
    assert result.stdout == ""
    missing = CliRunner().invoke(app, ["mcp", str(session.path) + ".none"])
    assert missing.exit_code == 2
    assert missing.stdout == ""
