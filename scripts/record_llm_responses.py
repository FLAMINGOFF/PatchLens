"""Record a real model's answers for the model tests.

Builds the fixture session that tests/test_llm.py uses, sends its hypothesis
requests to the model configured in the [llm] table or PATCHLENS_LLM_* variables,
and writes each raw chat completion body to OUT/<model>-rank<N>.json. Nothing is
saved in the session. Point it at a local model, for example Ollama or vLLM.

    python scripts/record_llm_responses.py testdata/fixtures/llm/recorded
"""

import argparse
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import zstandard
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.session import Session, open_session
from patchlens.session._views import decode_function_view

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "testdata/fixtures/llm/case.json"
RULES = ROOT / "testdata/fixtures/rules"


def build_fixture_session(directory: Path) -> Session:
    """Compare the rule fixture and store the case's pseudocode in its view."""
    case = json.loads(CASE.read_text(encoding="utf-8"))
    for side in ("old", "new"):
        source = RULES / f"{case['rules_fixture']}-{side}.sql"
        with create_plx(directory / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + source.read_text(encoding="utf-8"))
    path = directory / "model-fixture.pldb"
    _core.match_and_diff(
        str(directory / "old.plx"), str(directory / "new.plx"), str(path), "{}"
    )
    with closing(sqlite3.connect(path)) as db, db:
        (match_id,) = db.execute(
            "SELECT id FROM function_match WHERE new_name = ?", (case["function"],)
        ).fetchone()
        (payload,) = db.execute(
            "SELECT view_zst FROM function_view WHERE match_id = ?", (match_id,)
        ).fetchone()
        view: dict[str, Any] = decode_function_view(payload)
        for side in ("old", "new"):
            view[side]["pseudocode"] = case[side]
        db.execute(
            "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
            (
                zstandard.ZstdCompressor().compress(json.dumps(view).encode("utf-8")),
                match_id,
            ),
        )
    session = open_session(path, cache_dir=directory / "cache")
    session.triage()
    return session


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path, help="Folder for the response bodies")
    parser.add_argument("--config", type=Path, help="PatchLens configuration file")
    args = parser.parse_args(argv)

    import tempfile

    import openai
    from patchlens.llm import OpenAICompatible, plan_requests, resolve_llm_settings

    settings = resolve_llm_settings(args.config)
    bodies: list[bytes] = []

    def keep(response: Any) -> None:
        response.read()
        bodies.append(response.content)

    provider = OpenAICompatible(
        settings,
        http_client=openai.DefaultHttpxClient(event_hooks={"response": [keep]}),
    )
    args.out.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", settings.model).strip("-") or "model"
    with tempfile.TemporaryDirectory() as scratch:
        session = build_fixture_session(Path(scratch))
        for request in plan_requests(session, settings):
            bodies.clear()
            try:
                provider.complete(request.messages, request.json_schema)
            except ValueError as error:
                print(f"rank {request.rank}: {error}", file=sys.stderr)
            if not bodies:
                print(f"rank {request.rank}: no response body", file=sys.stderr)
                continue
            target = args.out / f"{slug}-rank{request.rank}.json"
            body = json.loads(bodies[-1])
            target.write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
            print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
