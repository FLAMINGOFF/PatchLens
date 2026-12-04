import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
import zstandard
from patchlens.session import open_session
from patchlens.session._views import decode_function_view
from playwright.sync_api import Locator, Page, Route, expect, sync_playwright

from tests.test_web_overview import _serve
from tests.test_web_overview import session_path as session_path

pytestmark = pytest.mark.browser

_NOTE = "Reviewed both sides of the synthetic length check."
_OLD_CODE = """unsigned patchlens_case(unsigned input) {
    return CountValue(input);
}
"""
_NEW_CODE = """unsigned patchlens_case(unsigned input) {
    if (input > 32) {
        return 0xffffffea;
    }
    return CountValue(input);
}
"""


def _line_map(side: dict[str, Any], lines: dict[int, int]) -> list[dict[str, int]]:
    blocks = {block["id"]: block for block in side["blocks"]}
    return [
        {
            "line": line,
            "min_rva": blocks[block]["start_rva"],
            "max_rva": blocks[block]["end_rva"] - 1,
        }
        for line, block in sorted(lines.items())
    ]


@pytest.fixture
def review_case(session_path: Path) -> tuple[Path, int, int, int]:
    session = open_session(session_path)
    (candidate,) = session.candidates(top=1)
    assert candidate.new.name == candidate.old.name == "patchlens_case"
    (paired,) = session.function_diff(candidate).blocks.modified
    assert paired.old is not None and paired.new is not None

    with closing(sqlite3.connect(session_path)) as db, db:
        (payload,) = db.execute(
            "SELECT view_zst FROM function_view WHERE match_id = ?",
            (candidate.match_id,),
        ).fetchone()
        view = decode_function_view(payload)
        old, new = view["old"], view["new"]
        # The old entry is the tail call. In the new view the paired entry is
        # the compare and branch, followed by the tail call and error return.
        tail, error = sorted(
            (block for block in new["blocks"] if block["id"] != paired.new),
            key=lambda block: block["start_rva"],
        )
        old["pseudocode"] = {
            "status": "ok",
            "text": _OLD_CODE,
            "lines": _line_map(old, {2: paired.old}),
        }
        new["pseudocode"] = {
            "status": "ok",
            "text": _NEW_CODE,
            "lines": _line_map(new, {2: paired.new, 3: error["id"], 5: tail["id"]}),
        }
        db.execute(
            "UPDATE function_view SET view_zst = ? WHERE match_id = ?",
            (
                zstandard.compress(json.dumps(view, sort_keys=True).encode()),
                candidate.match_id,
            ),
        )
    return session_path, candidate.match_id, paired.old, paired.new


def _open_review(page: Page, token: str, session: Path | None = None) -> None:
    credential = page.get_by_label("Access token")
    expect(credential).to_be_visible()
    credential.fill(token)
    page.get_by_role("button", name="Connect", exact=True).click()
    if session is not None:
        page.get_by_label("Session path").fill(str(session))
        page.get_by_role("button", name="Open session", exact=True).click()
    page.get_by_role("button", name="Open CFG for patchlens_case", exact=True).click()


def _editor(page: Page, kind: str, side: str) -> Locator:
    return page.locator(
        f"[data-merge-kind='{kind}'] .cm-editor[data-code-side='{side}']"
    )


def _wait_for_layout(page: Page, new_id: int) -> None:
    """Let the lazily loaded layout module finish before this server stops."""
    graph = page.locator("[data-cfg-view]")
    expect(
        graph.locator(f"[data-cfg-side='new'] [data-block-id='{new_id}']")
    ).to_be_visible()


def _check_linked_lines(page: Page, old_id: int, new_id: int) -> None:
    graph = page.locator("[data-cfg-view]")
    old = graph.locator(f"[data-cfg-side='old'] [data-block-id='{old_id}']")
    new = graph.locator(f"[data-cfg-side='new'] [data-block-id='{new_id}']")
    expect(old).to_be_visible()
    expect(new).to_be_visible()
    old.click()
    expect(old).to_have_attribute("aria-pressed", "true")
    expect(new).to_have_attribute("aria-pressed", "true")

    for kind, side, text in (
        ("instructions", "old", "JMP"),
        ("instructions", "new", "CMP"),
        ("pseudocode", "old", "return CountValue(input);"),
        ("pseudocode", "new", "if (input > 32)"),
    ):
        selected = _editor(page, kind, side).locator(".cm-line.cfg-linked-line")
        expect(selected.filter(has_text=text)).to_be_visible()

    new_instructions = _editor(page, "instructions", "new")
    expect(new_instructions.locator(".cm-line").filter(has_text="MOV")).to_be_visible()
    expect(
        new_instructions.locator(".cm-line.cfg-linked-line").filter(has_text="MOV")
    ).to_have_count(0)
    expect(
        _editor(page, "pseudocode", "new")
        .locator(".cm-line.cfg-linked-line")
        .filter(has_text="return CountValue(input);")
    ).to_have_count(0)


def test_linked_diff_and_review_persistence(
    tmp_path: Path, review_case: tuple[Path, int, int, int]
) -> None:
    session, match_id, old_id, new_id = review_case
    external: list[str] = []
    errors: list[str] = []
    # Requests still pending from an earlier server of this test are local too.
    # Routing can run after the next server starts, so keep every served origin.
    served: set[str] = set()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("PATCHLENS_CHROMIUM_EXECUTABLE"),
        )
        context = browser.new_context(
            viewport={"width": 1440, "height": 1100},
            locale="en-US",
            color_scheme="light",
            service_workers="block",
        )

        def local_only(route: Route) -> None:
            if any(route.request.url.startswith(f"{origin}/") for origin in served):
                route.continue_()
            else:
                external.append(route.request.url)
                route.abort()

        context.route("**/*", local_only)
        page = context.new_page()
        page.set_default_timeout(15_000)
        page.on("pageerror", lambda error: errors.append(str(error)))

        try:
            with _serve(tmp_path) as (origin, token):
                served.add(origin)
                page.goto(origin)
                _open_review(page, token, session)
                _check_linked_lines(page, old_id, new_id)

                original = session.read_bytes()
                with page.expect_response(
                    f"{origin}/api/functions/{match_id}/callgraph?hops=2"
                ) as calls:
                    page.get_by_label("Call graph hops").select_option("2")
                assert calls.value.ok and calls.value.request.method == "GET"
                for side in calls.value.json().values():
                    assert [
                        (node["name"], node["depth"]) for node in side["nodes"]
                    ] == [
                        ("patchlens_case", 0),
                        ("CountValue", 1),
                    ]
                    assert side["complete"]
                neighborhood = page.get_by_role("region", name="Call neighborhood")
                expect(
                    neighborhood.get_by_role("rowheader", name="CountValue", exact=True)
                ).to_have_count(2)
                assert session.read_bytes() == original

                annotations_url = f"{origin}/api/functions/{match_id}/annotations"
                page.get_by_label("Review note").fill(_NOTE)
                with page.expect_response(
                    lambda response: (
                        response.url == annotations_url
                        and response.request.method == "POST"
                    )
                ) as save:
                    page.get_by_role("button", name="Save note", exact=True).click()
                assert save.value.status == 201
                notes = page.locator("[data-review-annotations]")
                expect(notes.get_by_text(_NOTE, exact=True)).to_be_visible()
                page.get_by_label("Review verdict").select_option("confirmed")
                with page.expect_response(
                    lambda response: (
                        response.url == annotations_url
                        and response.request.method == "POST"
                    )
                ) as verdict:
                    page.get_by_role("button", name="Save verdict", exact=True).click()
                assert verdict.value.status == 201
                expect(notes.get_by_text("Confirmed", exact=True)).to_be_visible()

                page.reload()
                _open_review(page, token)
                expect(notes.get_by_text(_NOTE, exact=True)).to_be_visible()
                expect(notes.get_by_text("Confirmed", exact=True)).to_be_visible()
                _wait_for_layout(page, new_id)

            with _serve(tmp_path) as (origin, token):
                served.add(origin)
                page.goto(origin)
                _open_review(page, token, session)
                expect(notes.get_by_text(_NOTE, exact=True)).to_be_visible()
                expect(notes.get_by_text("Confirmed", exact=True)).to_be_visible()
                _wait_for_layout(page, new_id)

            assert [
                (saved.kind, saved.value)
                for saved in open_session(session).annotations(match_id)
            ] == [("note", _NOTE), ("verdict", "confirmed")]
            assert external == []
            assert errors == []
        finally:
            browser.close()
