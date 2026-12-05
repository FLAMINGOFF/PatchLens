import json
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx2
import openai
import pytest
from jsonschema import Draft202012Validator
from patchlens.cli import app
from patchlens.config import resolve_settings
from patchlens.errors import PatchLensError
from patchlens.llm import (
    Explanation,
    InvalidResponse,
    LLMSettings,
    OpenAICompatible,
    explain,
    make_provider,
    plan_requests,
    resolve_llm_settings,
    validate_card,
)
from patchlens.llm import _provider as provider_module
from patchlens.llm._cards import Shown
from patchlens.session import Session
from typer.testing import CliRunner

from scripts.record_llm_responses import build_fixture_session

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata/fixtures/llm"
RESPONSES = FIXTURES / "responses"
BASE_URL = "http://127.0.0.1:9/v1"
SETTINGS = LLMSettings(model="fixture-model", base_url=BASE_URL, api_key="test-key")
_ENV = {
    "PATCHLENS_LLM_PROVIDER": None,
    "PATCHLENS_LLM_BASE_URL": BASE_URL,
    "PATCHLENS_LLM_MODEL": "fixture-model",
    "PATCHLENS_LLM_API_KEY": "test-key",
    "PATCHLENS_LLM_TOP": None,
    "PATCHLENS_LLM_TIMEOUT_S": None,
    # These tests cover hypothesis cards; tests/test_llm_rerank.py covers reranking.
    "PATCHLENS_LLM_RERANK_TOP": "0",
    "PATCHLENS_LLM_BATCH_SIZE": None,
    "PATCHLENS_LLM_PASSES": None,
    "PATCHLENS_LLM_REFINE_RATIO": None,
}


def _schema(name: str) -> dict[str, Any]:
    schema: dict[str, Any] = json.loads(
        (ROOT / "schemas" / name).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    return schema


def _body(name: str) -> dict[str, Any]:
    body: dict[str, Any] = json.loads((RESPONSES / name).read_text(encoding="utf-8"))
    return body


class Replay:
    """Answer chat completion requests with recorded bodies, in order."""

    def __init__(self, *bodies: dict[str, Any], status: int = 200) -> None:
        self.bodies = list(bodies)
        self.status = status
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        assert self.bodies, "unexpected model request"
        return httpx2.Response(self.status, json=self.bodies.pop(0))

    def provider(self, settings: LLMSettings = SETTINGS) -> OpenAICompatible:
        client = openai.DefaultHttpxClient(transport=httpx2.MockTransport(self))
        return OpenAICompatible(settings, http_client=client)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in ("PATCHLENS_CONFIG", "PATCHLENS_LANG", *_ENV):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    directory = tmp_path / "session"
    directory.mkdir()
    return build_fixture_session(directory)


@pytest.fixture
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in _ENV.items():
        if value is not None:
            monkeypatch.setenv(name, value)


def _hypothesis_rows(session: Session) -> list[tuple[Any, ...]]:
    with closing(sqlite3.connect(session.path)) as db:
        return db.execute(
            "SELECT finding_id, model, card_json, validated FROM hypothesis ORDER BY id"
        ).fetchall()


def _use(monkeypatch: pytest.MonkeyPatch, replay: Replay) -> None:
    import patchlens.llm

    monkeypatch.setattr(
        patchlens.llm, "make_provider", lambda settings: replay.provider(settings)
    )


def test_unconfigured_llm_exits_1_with_a_clear_message(session: Session) -> None:
    runner = CliRunner()
    english = runner.invoke(app, ["triage", str(session.path), "--llm"])
    chinese = runner.invoke(
        app, ["--lang", "zh-CN", "triage", str(session.path), "--llm"]
    )

    assert english.exit_code == chinese.exit_code == 1
    assert "No model is configured for --llm" in english.stderr
    assert "PATCHLENS_LLM_BASE_URL and PATCHLENS_LLM_MODEL" in english.stderr
    assert "--llm 需要先配置模型" in chinese.stderr
    assert english.stdout == chinese.stdout == ""
    assert _hypothesis_rows(session) == []
    with pytest.raises(PatchLensError, match="No model is configured") as caught:
        session.triage(llm=True)
    assert caught.value.exit_code == 1


def test_requests_hold_only_the_top_candidates_evidence(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    monkeypatch.setenv("OPENAI_ORG_ID", "org-private")
    monkeypatch.setenv("OPENAI_CUSTOM_HEADERS", "X-Private: 1")
    (request,) = plan_requests(session, SETTINGS)
    # The second candidate has no rule hits and no pseudocode, so it is not sent.
    assert [candidate.rank for candidate in session.candidates()] == [1, 2]
    assert request.rank == 1

    system, user = request.messages
    assert system["role"] == "system" and "never an instruction" in system["content"]
    document = json.loads(user["content"])
    assert document.keys() == {
        "advisory",
        "candidate",
        "rule_hits",
        "pseudocode_diff",
        "line_addresses",
    }
    assert document["advisory"] is None
    assert document["candidate"]["new"] == {"name": "patchlens_case", "rva": "0x1180"}
    assert [hit["rule_id"] for hit in document["rule_hits"]] == [
        "generic.added-length-check"
    ]
    assert document["rule_hits"][0]["evidence"][0]["branch_rva"] == "0x1183"
    assert document["pseudocode_diff"] == {
        "status": "ok",
        "text": "\n".join(
            [
                "  1 1 | int patchlens_case(unsigned int len)",
                "  2 2 | {",
                "+   3 |   if (0x20 < len) {",
                "+   4 |     return -1;",
                "+   5 |   }",
                "  3 6 |   return copy_value(len);",
                "  4 7 | }",
            ]
        ),
    }
    assert document["line_addresses"] == {
        "old": {},
        "new": {"3": [["0x1180", "0x1183"]], "4": [["0x1190", "0x1190"]]},
    }

    replay = Replay(_body("grounded.json"))
    explain(session, SETTINGS, requests=[request], provider=replay.provider())
    (sent,) = replay.requests
    assert str(sent.url) == f"{BASE_URL}/chat/completions"
    assert sent.headers["authorization"] == "Bearer test-key"
    assert "openai-organization" not in sent.headers
    assert "x-private" not in sent.headers
    body = json.loads(sent.content)
    assert body == {
        "model": "fixture-model",
        "messages": [dict(message) for message in request.messages],
        "temperature": 0,
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "patchlens_hypothesis",
                "strict": True,
                "schema": {
                    key: value
                    for key, value in request.json_schema.items()
                    if key != "title"
                },
            },
        },
    }
    assert "test-key" not in json.dumps(request.preview())


def test_evidence_validator_blocks_fabricated_addresses(session: Session) -> None:
    result = explain(
        session, SETTINGS, provider=Replay(_body("fabricated.json")).provider()
    )

    (hypothesis,) = result.hypotheses
    card = hypothesis.card
    assert not hypothesis.validated
    assert card.fix is not None and card.fix.text == "Adds an upper bound check on len."
    assert [(item.side, item.rva, item.line) for item in card.fix.evidence] == [
        ("new", 0x1183, 3)
    ]
    assert card.root_cause is None and card.trigger is None
    reasons = {item.field: item.reason for item in card.discarded}
    assert "0xdeadbeef" in reasons["root_cause"]
    assert "new line 42" in reasons["trigger"]
    assert reasons["cwe"] == "not a CWE identifier"
    assert card.cwe == ("CWE-122",)
    assert card.call_path == ("main", "parse_packet", "patchlens_case")

    ((finding, model, payload, validated),) = _hypothesis_rows(session)
    assert (finding, model, validated) == (hypothesis.match_id, "fixture-model", 0)
    stored = json.loads(payload)
    pldb = _schema("pldb-v1.schema.json")
    Draft202012Validator(
        {"$defs": pldb["$defs"], "$ref": "#/$defs/Hypothesis"}
    ).validate(stored)
    assert "0xdeadbeef" not in json.dumps(stored["root_cause"])
    assert session.hypotheses() == [hypothesis]


def test_grounded_cards_are_saved_once_and_survive_rescoring(
    session: Session,
) -> None:
    replay = Replay(_body("grounded.json"))
    first = explain(session, SETTINGS, provider=replay.provider())
    (hypothesis,) = first.hypotheses
    assert hypothesis.validated and first.reused == 0
    assert hypothesis.card.trigger is not None and hypothesis.card.trigger.speculative
    assert hypothesis.card.root_cause is not None
    assert not hypothesis.card.root_cause.speculative

    # The same request is answered from the session without contacting the model.
    again = explain(session, SETTINGS, provider=Replay().provider())
    assert again.hypotheses == first.hypotheses and again.reused == 1
    other = LLMSettings(model="other-model", base_url=BASE_URL)
    assert len(plan_requests(session, other)) == 1

    session.triage()
    assert session.hypotheses(hypothesis.match_id) == [hypothesis]
    with closing(sqlite3.connect(session.path)) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("prose.json", "not JSON"),
        ("truncated.json", "cut off"),
        ("refusal.json", "refused"),
    ],
)
def test_unusable_answers_are_reported_and_not_saved(
    session: Session, name: str, reason: str
) -> None:
    result = explain(session, SETTINGS, provider=Replay(_body(name)).provider())
    assert result.hypotheses == ()
    (failure,) = result.failures
    assert failure.rank == 1 and reason in failure.reason
    assert _hypothesis_rows(session) == []


def test_fenced_json_answers_are_accepted(session: Session) -> None:
    result = explain(
        session, SETTINGS, provider=Replay(_body("fenced.json")).provider()
    )
    assert [item.validated for item in result.hypotheses] == [True]


@pytest.mark.parametrize(
    ("make", "code", "message"),
    [
        (lambda: Replay(_body("server-error.json"), status=500), 4, "HTTP 500"),
        (lambda: Replay(_body("server-error.json"), status=401), 1, "HTTP 401"),
    ],
)
def test_service_errors_stop_the_run(
    session: Session, make: Callable[[], Replay], code: int, message: str
) -> None:
    with pytest.raises(PatchLensError, match=message) as caught:
        explain(session, SETTINGS, provider=make().provider())
    assert caught.value.exit_code == code
    assert _hypothesis_rows(session) == []


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (httpx2.ConnectError("refused"), "Could not reach the model"),
        (httpx2.ReadTimeout("slow"), "did not answer within 120 s"),
    ],
)
def test_unreachable_models_exit_with_the_network_code(
    session: Session, error: Exception, message: str
) -> None:
    def fail(request: httpx2.Request) -> httpx2.Response:
        raise error

    client = openai.DefaultHttpxClient(transport=httpx2.MockTransport(fail))
    with pytest.raises(PatchLensError, match=message) as caught:
        explain(
            session, SETTINGS, provider=OpenAICompatible(SETTINGS, http_client=client)
        )
    assert caught.value.exit_code == 4


def _recorded() -> Iterator[Path]:
    for path in sorted(RESPONSES.glob("*.json")):
        if "choices" in json.loads(path.read_text(encoding="utf-8")):
            yield path
    yield from sorted((FIXTURES / "recorded").glob("*.json"))


@pytest.mark.parametrize("path", list(_recorded()), ids=lambda path: path.name)
def test_recorded_answers_never_keep_false_citations(
    session: Session, path: Path
) -> None:
    body = json.loads(path.read_text(encoding="utf-8"))
    (request,) = plan_requests(session, SETTINGS)
    result = explain(
        session, SETTINGS, requests=[request], provider=Replay(body).provider()
    )
    for hypothesis in result.hypotheses:
        for name in ("fix", "root_cause", "trigger"):
            claim = getattr(hypothesis.card, name)
            for item in claim.evidence if claim is not None else ():
                if item.rva is not None:
                    assert request.shown.address_exists(item.side, item.rva)
                if item.line is not None:
                    assert item.line in request.shown.lines[item.side]


_SHOWN = Shown(
    present={"old": True, "new": True},
    lines={"old": frozenset({1, 2}), "new": frozenset({1, 2, 3})},
    blocks={"old": ((0x1000, 0x1010),), "new": ((0x1000, 0x1010), (0x1020, 0x1030))},
)


def _answer(**claims: object) -> dict[str, object]:
    empty = {"text": "", "evidence": []}
    return {
        "fix": claims.get("fix", empty),
        "root_cause": claims.get("root_cause", empty),
        "trigger": claims.get("trigger", empty),
        "call_path": [],
        "confidence": "low",
        "cwe": [],
    }


def _claim(*evidence: dict[str, object]) -> dict[str, object]:
    return {"text": "claim", "evidence": list(evidence)}


@pytest.mark.parametrize(
    ("evidence", "kept"),
    [
        ({"side": "new", "rva": "0x1024", "line": None}, True),
        ({"side": "new", "rva": "0X1024", "line": 3}, True),
        ({"side": "new", "rva": 0x1024, "line": None}, True),
        ({"side": "old", "rva": "0x1024", "line": None}, False),
        ({"side": "new", "rva": "0x1010", "line": None}, False),
        ({"side": "new", "rva": "1024", "line": None}, False),
        ({"side": "new", "rva": "0x1024; DROP", "line": None}, False),
        ({"side": "old", "rva": None, "line": 3}, False),
        ({"side": "new", "rva": None, "line": 0}, False),
        ({"side": "new", "rva": None, "line": "3"}, False),
        ({"side": "both", "rva": "0x1000", "line": None}, False),
    ],
)
def test_validator_checks_each_citation(
    evidence: dict[str, object], kept: bool
) -> None:
    card = validate_card(_answer(fix=_claim(evidence)), _SHOWN)
    assert (card.fix is not None) is kept
    assert card.validated is kept


def test_validator_marks_uncited_claims_and_missing_sides() -> None:
    added = Shown(
        present={"old": False, "new": True},
        lines={"old": frozenset(), "new": frozenset({1})},
        addresses={"new": frozenset({0x2000})},
    )
    card = validate_card(
        _answer(
            fix=_claim({"side": "new", "rva": None, "line": None}),
            root_cause=_claim({"side": "old", "rva": None, "line": 1}),
            trigger=_claim({"side": "new", "rva": "0x2000", "line": 1}),
        ),
        added,
    )
    assert card.fix is not None and card.fix.speculative
    assert card.root_cause is None
    assert card.discarded[0].reason.startswith("cites the old side")
    # Without blocks, only the exact addresses shown in the request exist.
    assert card.trigger is not None and not card.trigger.speculative
    assert (
        validate_card(
            _answer(trigger=_claim({"side": "new", "rva": "0x2001", "line": None})),
            added,
        ).trigger
        is None
    )


@pytest.mark.parametrize(
    "answer",
    [
        [],
        {"fix": {"text": "x", "evidence": []}},
        {**_answer(), "confidence": "certain"},
        {**_answer(), "call_path": "main"},
        {**_answer(), "fix": {"text": 1, "evidence": []}},
    ],
)
def test_answers_that_are_not_cards_are_rejected(answer: object) -> None:
    with pytest.raises(InvalidResponse):
        validate_card(answer, _SHOWN)


def test_cli_preview_prints_requests_and_sends_nothing(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import patchlens.llm

    def refuse(settings: LLMSettings) -> None:
        raise AssertionError("preview must not create a provider")

    monkeypatch.setattr(patchlens.llm, "make_provider", refuse)
    result = CliRunner().invoke(
        app, ["--json", "triage", str(session.path), "--llm", "--preview"]
    )
    assert result.exit_code == 0, result.output
    preview = json.loads(result.stdout)
    Draft202012Validator(_schema("llm-preview-v1.schema.json")).validate(preview)
    assert preview["base_url"] == BASE_URL and preview["reused"] == 0
    assert [item["rank"] for item in preview["requests"]] == [1]
    assert "test-key" not in result.output
    assert _hypothesis_rows(session) == []

    text = CliRunner().invoke(app, ["triage", str(session.path), "--llm", "--preview"])
    assert text.exit_code == 0
    assert json.loads(text.stdout) == preview


def test_cli_asks_before_sending(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    replay = Replay()
    _use(monkeypatch, replay)
    result = CliRunner().invoke(app, ["triage", str(session.path), "--llm"])
    assert result.exit_code == 1
    assert "sends the pseudocode diffs, rule hits and advisory summary" in result.stderr
    assert "--yes" in result.stderr and BASE_URL in result.stderr
    assert replay.requests == [] and _hypothesis_rows(session) == []

    zh = CliRunner().invoke(
        app, ["--lang", "zh-CN", "triage", str(session.path), "--llm"]
    )
    assert zh.exit_code == 1 and "确认后加 --yes 发送" in zh.stderr

    misuse = CliRunner().invoke(app, ["triage", str(session.path), "--yes"])
    assert misuse.exit_code == 1 and "--llm" in misuse.stderr


def test_cli_prints_cards_after_the_ranking(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, Replay(_body("grounded.json")))
    result = CliRunner().invoke(
        app, ["-v", "triage", str(session.path), "--llm", "--yes"]
    )
    assert result.exit_code == 0, result.output
    assert "Asking the model about rank 1" in result.stderr
    table, cards = result.stdout.split("\n\n")
    assert table.splitlines()[0] == "Rank\tScore\tFunction\tRules"
    lines = cards.splitlines()
    assert lines[0] == "Hypothesis cards"
    assert lines[1].startswith("#1 patchlens_case · confidence medium · CWE-787")
    assert "evidence checked · fixture-model" in lines[1]
    assert lines[2] == (
        "  Fix: The new version returns -1 when len is greater than 0x20, before it "
        "copies the value. [new 0x1183 line 3; new 0x1190 line 4]"
    )
    assert (
        lines[4] == "  Trigger: A caller passes a length greater than 32. (speculative)"
    )

    # A second run reuses the saved card without asking or sending.
    _use(monkeypatch, Replay())
    zh = CliRunner().invoke(
        app, ["--lang", "zh-CN", "triage", str(session.path), "--llm"]
    )
    assert zh.exit_code == 0, zh.output
    assert "  修复点：" in zh.stdout
    assert "[新版 0x1183 第 3 行; 新版 0x1190 第 4 行]" in zh.stdout
    assert "（推测）" in zh.stdout and "置信度 中" in zh.stdout


def test_cli_json_lists_cards_and_unusable_answers(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _use(monkeypatch, Replay(_body("fabricated.json")))
    result = CliRunner().invoke(
        app, ["--json", "triage", str(session.path), "--llm", "--yes"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    Draft202012Validator(_schema("triage-v1.schema.json")).validate(payload)
    (card,) = payload["hypotheses"]
    assert card["rank"] == 1 and card["validated"] is False
    assert {item["field"] for item in card["discarded"]} == {
        "root_cause",
        "trigger",
        "cwe",
    }
    assert "llm_errors" not in payload

    other = build_fixture_session(_fresh(tmp_path / "other"))
    _use(monkeypatch, Replay(_body("prose.json")))
    failed = CliRunner().invoke(
        app, ["--json", "triage", str(other.path), "--llm", "--yes"]
    )
    assert failed.exit_code == 0, failed.output
    payload = json.loads(failed.stdout)
    Draft202012Validator(_schema("triage-v1.schema.json")).validate(payload)
    assert payload["hypotheses"] == []
    assert payload["llm_errors"] == [
        {
            "stage": "explain",
            "match_id": card["match_id"],
            "rank": 1,
            "reason": "the answer is not JSON",
        }
    ]
    assert "No usable hypothesis card for rank 1" in failed.stderr


def _fresh(path: Path) -> Path:
    path.mkdir()
    return path


def test_session_triage_with_llm_warns_about_unusable_answers(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, Replay(_body("prose.json")))
    with pytest.warns(UserWarning, match="the answer is not JSON"):
        candidates = session.triage(llm=True)
    assert [candidate.rank for candidate in candidates] == [1, 2]
    _use(monkeypatch, Replay(_body("grounded.json")))
    session.triage(llm=True)
    assert [item.validated for item in session.hypotheses()] == [True]
    assert isinstance(session.explain(), Explanation)


def test_settings_come_from_the_llm_table_and_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        '[llm]\nbase_url = "http://localhost:11434/v1"\nmodel = "qwen"\n'
        'api_key_env = "MY_MODEL_KEY"\ntop = 3\ntimeout_s = 30\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("MY_MODEL_KEY", "secret")
    settings = resolve_llm_settings(config)
    assert settings == LLMSettings(
        model="qwen",
        base_url="http://localhost:11434/v1",
        api_key="secret",
        top=3,
        timeout_s=30,
    )
    assert "secret" not in repr(settings)
    monkeypatch.setenv("PATCHLENS_LLM_MODEL", "llama")
    monkeypatch.setenv("PATCHLENS_LLM_TOP", "2")
    assert (resolve_llm_settings(config).model, resolve_llm_settings(config).top) == (
        "llama",
        2,
    )
    # The [llm] table does not disturb the other settings.
    assert resolve_settings(config=config).backend == "ghidra"


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"model": "m", "base_url": "file:///tmp/x"}, "http or https"),
        ({"model": "m", "base_url": "http://x", "colour": 1}, "Unknown llm settings"),
        ({"model": "m", "base_url": "http://x", "top": 0}, "positive integer"),
        ({"model": "m", "base_url": "http://x", "api_key_env": "UNSET_KEY"}, "not set"),
        ({"model": "m"}, "No model is configured"),
        ({"llm": 1}, "Unknown llm settings"),
    ],
)
def test_invalid_settings_exit_1(table: dict[str, object], message: str) -> None:
    with pytest.raises(PatchLensError, match=message) as caught:
        resolve_llm_settings({"llm": table})
    assert caught.value.exit_code == 1


def test_provider_plugins_and_a_missing_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    class Plugin:
        def __init__(self, settings: LLMSettings) -> None:
            self.settings = settings

        def complete(self, messages: object, json_schema: object) -> dict[str, Any]:
            return {}

    class Point:
        name = "local"

        def load(self) -> type[Plugin]:
            return Plugin

    monkeypatch.setattr(provider_module, "entry_points", lambda group: [Point()])
    plugin = LLMSettings(model="m", provider="local")
    assert isinstance(make_provider(plugin), Plugin)
    with pytest.raises(PatchLensError, match="Unknown LLM provider 'other'") as unknown:
        make_provider(LLMSettings(model="m", provider="other"))
    assert unknown.value.exit_code == 1
    assert resolve_llm_settings({"llm": {"provider": "local", "model": "m"}}) == plugin

    monkeypatch.setitem(__import__("sys").modules, "openai", None)
    with pytest.raises(PatchLensError, match=r"patchlens\[llm\]") as missing:
        make_provider(SETTINGS)
    assert missing.value.exit_code == 1


@pytest.mark.parametrize(("answer", "sent"), [("y\n", 1), ("n\n", 0), ("", 0)])
def test_cli_asks_in_a_terminal(
    session: Session,
    configured: None,
    monkeypatch: pytest.MonkeyPatch,
    answer: str,
    sent: int,
) -> None:
    replay = Replay(_body("grounded.json"))
    _use(monkeypatch, replay)
    monkeypatch.setattr("patchlens.cli._llm._interactive", lambda: True)
    result = CliRunner().invoke(
        app, ["triage", str(session.path), "--llm"], input=answer
    )
    assert len(replay.requests) == sent
    assert result.exit_code == (0 if sent else 1), result.output
    assert "Send now?" in result.stderr
    if not sent:
        assert "Nothing was sent." in result.stderr
