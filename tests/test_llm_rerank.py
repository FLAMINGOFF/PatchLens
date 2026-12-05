import importlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import openai
import pytest
import zstandard
from jsonschema import Draft202012Validator
from patchlens.bench import patchlens as benchmark
from patchlens.bench.metrics import Match
from patchlens.bench.synth import SyntheticPair
from patchlens.cli import app
from patchlens.llm import (
    InvalidResponse,
    LLMSettings,
    OpenAICompatible,
    rerank,
    rerank_requests,
    stored_reranking,
)
from patchlens.llm._rerank import _batches, _Item, _order, _round_sizes
from patchlens.session import Session
from patchlens.session._views import decode_function_view
from patchlens.session.triage import triage_session
from typer.testing import CliRunner

from scripts.record_llm_responses import build_fixture_session

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = "http://127.0.0.1:9/v1"
SETTINGS = LLMSettings(
    model="fixture-model",
    base_url=BASE_URL,
    api_key="test-key",
    top=1,
    rerank_top=20,
    batch_size=2,
    passes=2,
)
_ENV = {
    "PATCHLENS_LLM_BASE_URL": BASE_URL,
    "PATCHLENS_LLM_MODEL": "fixture-model",
    "PATCHLENS_LLM_API_KEY": "test-key",
    "PATCHLENS_LLM_TOP": "1",
    "PATCHLENS_LLM_RERANK_TOP": "20",
    "PATCHLENS_LLM_BATCH_SIZE": "2",
    "PATCHLENS_LLM_PASSES": "2",
}
_SERVED = "fixture-model-2026-12-01"


def _completion(content: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-fixture",
        "object": "chat.completion",
        "created": 1764892800,
        "model": _SERVED,
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": content},
            }
        ],
    }


class Model:
    """Answer rankings by a recorded preference of function names, and cards."""

    def __init__(self, preference: list[str], *, broken: int = 0) -> None:
        self.preference = preference
        self.broken = broken
        self.rankings: list[list[str]] = []
        self.cards: list[dict[str, Any]] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        document = json.loads(body["messages"][1]["content"])
        if body["response_format"]["json_schema"]["name"] == "patchlens_hypothesis":
            self.cards.append(document)
            card = (ROOT / "testdata/fixtures/llm/responses/grounded.json").read_text()
            return httpx2.Response(200, json=json.loads(card))
        assert body["response_format"]["json_schema"]["name"] == "patchlens_ranking"
        items = document["items"]
        self.rankings.append([item["function"] for item in items])
        if self.broken:
            self.broken -= 1
            ranking = [items[0]["id"], items[0]["id"]]
        else:
            ordered = sorted(
                items, key=lambda item: self.preference.index(item["function"])
            )
            ranking = [item["id"] for item in ordered]
        return httpx2.Response(200, json=_completion(json.dumps({"ranking": ranking})))

    def provider(self, settings: LLMSettings = SETTINGS) -> OpenAICompatible:
        client = openai.DefaultHttpxClient(transport=httpx2.MockTransport(self))
        return OpenAICompatible(settings, http_client=client)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for name in ("PATCHLENS_CONFIG", "PATCHLENS_LANG"):
        monkeypatch.delenv(name, raising=False)
    for name in (
        *_ENV,
        "PATCHLENS_LLM_PROVIDER",
        "PATCHLENS_LLM_TIMEOUT_S",
        "PATCHLENS_LLM_REFINE_RATIO",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def session(tmp_path: Path) -> Session:
    directory = tmp_path / "session"
    directory.mkdir()
    session = build_fixture_session(directory)
    # Give the second candidate pseudocode too, so that both can be explained.
    with closing(sqlite3.connect(session.path)) as db, db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = 'CountValue'"
        ).fetchone()
        (payload,) = db.execute(
            "SELECT view_zst FROM function_view WHERE match_id = ?", (match_id,)
        ).fetchone()
        view = decode_function_view(payload)
        view["old"]["pseudocode"] = {
            "status": "ok",
            "text": "int CountValue(int value)\n{\n  return value;\n}\n",
        }
        view["new"]["pseudocode"] = {
            "status": "ok",
            "text": "int CountValue(int value)\n{\n  return value + 1;\n}\n",
        }
        db.execute(
            "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
            (zstandard.ZstdCompressor().compress(json.dumps(view).encode()), match_id),
        )
    return session


@pytest.fixture
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in _ENV.items():
        monkeypatch.setenv(name, value)


def _use(monkeypatch: pytest.MonkeyPatch, model: Model) -> None:
    import patchlens.llm

    monkeypatch.setattr(patchlens.llm, "make_provider", model.provider)


def _items(count: int) -> list[_Item]:
    return [
        _Item(number, number, f"f{number:02d}", {}) for number in range(1, count + 1)
    ]


def test_listwise_passes_and_refinement_find_the_best_candidates() -> None:
    # The deterministic rank puts the true best last.
    items = _items(12)
    truth = {item.label: 12 - item.rank for item in items}
    batches: list[list[str]] = []

    def ask(batch: list[_Item], seed: str) -> list[_Item]:
        batches.append([item.label for item in batch])
        return sorted(batch, key=lambda item: truth[item.label])

    settings = LLMSettings(model="m", batch_size=4, passes=3, refine_ratio=0.5)
    order = _order(items, ask, settings, depth=0)
    # Refinement isolates the best candidates; lower places keep the
    # averages of the rounds they reached.
    assert [item.rank for item in order[:2]] == [12, 11]
    assert sorted(item.rank for item in order) == list(range(1, 13))
    # Rounds of 12, 6, 3 and 2 candidates, three passes each.
    assert _round_sizes(12, 0.5) == [12, 6, 3, 2]
    assert len(batches) == 3 * (3 + 2 + 1 + 1)
    assert [len(batch) for batch in _batches(items[:11], 4)] == [4, 4, 3]
    assert _round_sizes(12, 0.0) == [12]
    # The same inputs give the same batches.
    first = list(batches)
    batches.clear()
    _order(items, ask, settings, depth=0)
    assert batches == first


def test_rerank_saves_llm_rank_and_keeps_rank(session: Session) -> None:
    model = Model(["CountValue", "patchlens_case"])
    before = session.candidates()
    assert [(c.rank, c.new.name, c.llm_rank) for c in before] == [
        (1, "patchlens_case", None),
        (2, "CountValue", None),
    ]
    result = rerank(session, SETTINGS, provider=model.provider())
    after = session.candidates()
    assert [(c.rank, c.new.name, c.llm_rank) for c in after] == [
        (1, "patchlens_case", 2),
        (2, "CountValue", 1),
    ]
    assert [c.score for c in after] == [c.score for c in before]
    assert result.order == (after[1].match_id, after[0].match_id)
    assert result.calls == len(model.rankings) == 2
    assert result.served_models == (_SERVED,)
    record = stored_reranking(session)
    assert record is not None
    assert (record["model"], record["served_models"]) == ("fixture-model", [_SERVED])
    assert record["basis"] == [c.match_id for c in before]

    # Each batch holds only the evidence of its candidates.
    (first, *_), calls = rerank_requests(session, SETTINGS)
    assert calls == 2
    document = json.loads(first.messages[1]["content"])
    assert document.keys() == {"advisory", "items"}
    assert {item["function"] for item in document["items"]} == {
        "patchlens_case",
        "CountValue",
    }
    for item in document["items"]:
        assert item.keys() == {"id", "function", "rule_hits", "cwe", "pseudocode_diff"}
        assert item["id"].startswith("f")
    assert "test-key" not in json.dumps(first.preview())

    # A second run answers from the session.
    again = rerank(session, SETTINGS, provider=Model([]).provider())
    assert (again.order, again.calls, again.reused) == (result.order, 0, 2)

    # A saved answer that no longer lists the batch is asked again.
    with closing(sqlite3.connect(session.path)) as db:
        (value,) = db.execute(
            "SELECT value FROM meta WHERE key = 'llm_rerank_cache'"
        ).fetchone()
        broken = {key: ["f9", "f9"] for key in json.loads(value)}
        db.execute(
            "UPDATE meta SET value = ? WHERE key = 'llm_rerank_cache'",
            (json.dumps(broken),),
        )
        db.commit()
    model = Model(["CountValue", "patchlens_case"])
    fixed = rerank(session, SETTINGS, provider=model.provider())
    assert (fixed.order, fixed.calls, fixed.reused) == (result.order, 2, 0)


def test_rescoring_keeps_a_current_model_order_and_clears_a_stale_one(
    session: Session,
) -> None:
    model = Model(["CountValue", "patchlens_case"])
    rerank(session, SETTINGS, provider=model.provider())
    session.triage()
    triage_session(session.path)
    assert [c.llm_rank for c in session.candidates()] == [2, 1]

    # A model order made for other top candidates is stale after rescoring.
    with closing(sqlite3.connect(session.path)) as db:
        db.execute(
            "UPDATE meta SET value = json_set(value, '$.basis', json('[999, 998]'))"
            " WHERE key = 'llm_rerank'"
        )
        db.commit()
    session.triage()
    assert [c.llm_rank for c in session.candidates()] == [None, None]
    assert stored_reranking(session) is None


def test_invalid_rankings_are_asked_again_then_reported(session: Session) -> None:
    model = Model(["CountValue", "patchlens_case"], broken=1)
    result = rerank(session, replace(SETTINGS, passes=1), provider=model.provider())
    assert result.calls == 2 and len(model.rankings) == 2

    broken = Model(["CountValue", "patchlens_case"], broken=99)
    fresh = replace(SETTINGS, model="other-model")
    with pytest.raises(InvalidResponse, match="after 3 attempts.*repeated f"):
        rerank(session, fresh, provider=broken.provider())
    assert len(broken.rankings) == 3
    # The earlier model order is untouched.
    assert [c.llm_rank for c in session.candidates()] == [2, 1]


def test_cli_reranks_then_explains_the_new_top(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = Model(["CountValue", "patchlens_case"])
    _use(monkeypatch, model)
    result = CliRunner().invoke(
        app, ["-v", "triage", str(session.path), "--llm", "--yes"]
    )
    assert result.exit_code == 0, result.output
    assert "Reranking: request 1 of about 2" in result.stderr
    assert (
        "Saved the model order of the top 2 candidates (2 requests sent"
        in result.stderr
    )
    table = result.stdout.split("\n\n")[0].splitlines()
    assert table[0] == "LLM\tRank\tScore\tFunction\tRules"
    assert [row.split("\t")[:2] for row in table[1:]] == [["1", "2"], ["2", "1"]]
    # Cards go to the model's top candidate.
    (card,) = model.cards
    assert card["candidate"]["new"]["name"] == "CountValue"
    assert "model rank 1" in result.stdout

    _use(monkeypatch, Model([]))
    json_run = CliRunner().invoke(
        app, ["--json", "triage", str(session.path), "--llm", "--top", "1"]
    )
    assert json_run.exit_code == 0, json_run.output
    payload = json.loads(json_run.stdout)
    schema = json.loads((ROOT / "schemas/triage-v1.schema.json").read_text())
    Draft202012Validator(schema).validate(payload)
    (top,) = payload["candidates"]
    assert (top["rank"], top["llm_rank"]) == (2, 1)
    assert [item["rank"] for item in payload["hypotheses"]] == [2]


def test_cli_preview_lists_rerank_and_explain_requests(
    session: Session, configured: None
) -> None:
    result = CliRunner().invoke(
        app, ["--json", "triage", str(session.path), "--llm", "--preview"]
    )
    assert result.exit_code == 0, result.output
    preview = json.loads(result.stdout)
    schema = json.loads((ROOT / "schemas/llm-preview-v1.schema.json").read_text())
    Draft202012Validator(schema).validate(preview)
    assert (preview["rerank_calls"], preview["explain_top"]) == (2, 1)
    kinds = [request["kind"] for request in preview["requests"]]
    # Two first-round batches, then a card request for every reranked candidate.
    assert kinds == ["rerank", "rerank", "explain", "explain"]

    refused = CliRunner().invoke(app, ["triage", str(session.path), "--llm"])
    assert refused.exit_code == 1
    assert "2 candidates" in refused.stderr and "about 3 requests" in refused.stderr


def test_cli_keeps_the_rank_when_reranking_fails(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    model = Model(["CountValue", "patchlens_case"], broken=99)
    _use(monkeypatch, model)
    result = CliRunner().invoke(
        app, ["--json", "triage", str(session.path), "--llm", "--yes"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert [c.get("llm_rank") for c in payload["candidates"]] == [None, None]
    assert payload["llm_errors"][0]["stage"] == "rerank"
    assert "after 3 attempts" in payload["llm_errors"][0]["reason"]
    assert "The model reranking failed" in result.stderr
    # The deterministic top still gets its card.
    assert [card["candidate"]["new"]["name"] for card in model.cards] == [
        "patchlens_case"
    ]


def test_session_triage_with_llm_returns_the_model_order(
    session: Session, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use(monkeypatch, Model(["CountValue", "patchlens_case"]))
    ranked = session.triage(llm=True)
    assert [(c.llm_rank, c.rank) for c in ranked] == [(1, 2), (2, 1)]
    assert session.rerank().calls == 0


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"batch_size": 1}, "at least 2"),
        ({"refine_ratio": 1}, "below 1"),
        ({"passes": 0}, "positive integer"),
        ({"rerank_top": -1}, "nonnegative integer"),
    ],
)
def test_invalid_rerank_settings(table: dict[str, object], message: str) -> None:
    from patchlens.errors import PatchLensError
    from patchlens.llm import resolve_llm_settings

    with pytest.raises(PatchLensError, match=message):
        resolve_llm_settings({"llm": {"model": "m", "base_url": BASE_URL, **table}})


def test_bench_worker_measures_the_model_order(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    import patchlens.llm

    monkeypatch.setattr(
        patchlens.llm,
        "make_provider",
        Model(["CountValue", "patchlens_case"]).provider,
    )
    candidates = session.triage()
    ordered, usage = benchmark._rerank(session, SETTINGS, candidates)
    assert [c.new.name for c in ordered] == ["CountValue", "patchlens_case"]
    assert usage == {"calls": 2, "served_models": [_SERVED]}

    monkeypatch.setattr(patchlens.llm, "make_provider", Model([], broken=99).provider)
    fresh = replace(SETTINGS, model="other-model")
    kept, failed = benchmark._rerank(session, fresh, candidates)
    assert kept == candidates and "after 3 attempts" in failed["failed"]


def test_bench_run_records_the_model(
    tmp_path: Path, configured: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = SyntheticPair(
        "sample",
        "elf-x86_64-gcc",
        "debug",
        tmp_path / "old.so",
        tmp_path / "new.so",
        {10},
        {11},
        {(10, 11)},
        {11},
    )
    seen = []

    def run(
        old: Path,
        new: Path,
        output: Path,
        settings: Any,
        timeout_s: float,
        *,
        features: bool = False,
        llm: LLMSettings | None = None,
    ) -> benchmark._Observation:
        seen.append(llm)
        return benchmark._Observation(
            [Match(10, 11, 1.0)],
            [(10, 11)],
            llm={"calls": 4, "served_models": [_SERVED]},
        )

    monkeypatch.setattr(benchmark, "_run", run)
    module = importlib.import_module("patchlens.cli.bench")
    monkeypatch.setattr(module, "load_synthetic_pairs", lambda *a, **k: [pair])
    result = CliRunner().invoke(
        app,
        [
            "--json",
            "bench",
            "run",
            str(tmp_path / "manifest.json"),
            "--tool",
            "patchlens",
            "--llm",
        ],
    )
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    Draft202012Validator(
        json.loads((ROOT / "schemas/bench-v1.schema.json").read_text())
    ).validate(report)
    assert report["llm"]["model"] == "fixture-model"
    assert report["llm"]["served_models"] == [_SERVED]
    assert report["llm"]["calls"] == 4 and report["llm"]["failed_cases"] == []
    assert seen[0] is not None and seen[0].model == "fixture-model"

    from patchlens.bench.comparison import parse_report

    assert parse_report(report)[0] == "patchlens"

    other = CliRunner().invoke(
        app,
        ["bench", "run", str(tmp_path / "m.json"), "--tool", "ghidriff", "--llm"],
    )
    assert other.exit_code != 0 and "--llm" in other.output
