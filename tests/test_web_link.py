import json
import os
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from patchlens.session.coloring import side_refs
from playwright.sync_api import Route, expect, sync_playwright

from plugins.common import patchlens_link as link
from tests.test_web_diff_review import _open_review, _wait_for_layout
from tests.test_web_diff_review import review_case as review_case
from tests.test_web_overview import _serve
from tests.test_web_overview import session_path as session_path

pytestmark = pytest.mark.browser


def _cfg(origin: str, token: str, match_id: int) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{origin}/api/functions/{match_id}/cfg",
        headers={"Authorization": f"Bearer {token}"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        return dict(json.load(response))


def _start(side: dict[str, Any], block_id: int) -> int:
    (block,) = (block for block in side["blocks"] if block["id"] == str(block_id))
    return int(block["start_rva"])


def test_workbench_and_a_disassembler_follow_each_other(
    tmp_path: Path, review_case: tuple[Path, int, int, int]
) -> None:
    session, match_id, old_id, new_id = review_case
    refs = {ref.side: ref for ref in side_refs(session)}
    errors: list[str] = []
    served: set[str] = set()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("PATCHLENS_CHROMIUM_EXECUTABLE"),
        )
        context = browser.new_context(
            viewport={"width": 1440, "height": 1100},
            locale="en-US",
            service_workers="block",
        )

        def local_only(route: Route) -> None:
            if any(route.request.url.startswith(f"{origin}/") for origin in served):
                route.continue_()
            else:
                route.abort()

        context.route("**/*", local_only)
        page = context.new_page()
        page.set_default_timeout(15_000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        try:
            with _serve(tmp_path) as (origin, token):
                served.add(origin)
                page.goto(origin)
                # The page opens the session on this server.
                _open_review(page, token, session)
                _wait_for_layout(page, new_id)
                cfg = _cfg(origin, token, match_id)
                graph = page.locator("[data-cfg-view]")

                # Selecting a block in the workbench publishes both sides.
                with page.expect_response(
                    lambda response: (
                        response.url == f"{origin}/api/link/cursor"
                        and response.request.method == "POST"
                    )
                ) as posted:
                    graph.locator(
                        f"[data-cfg-side='old'] [data-block-id='{old_id}']"
                    ).click()
                move = posted.value.json()
                assert (move["source"], move["match_id"]) == ("web", match_id)
                targets = {target["side"]: target["rva"] for target in move["targets"]}
                assert targets == {
                    "old": _start(cfg["old"], old_id),
                    "new": _start(cfg["new"], new_id),
                }

                # A disassembler sees the move, then moves to another block.
                plugin = link.Link(origin, token, source="ida-test")
                seen = plugin.wait_cursor(0, 0)
                assert seen is not None and seen["seq"] == move["seq"]
                blocks = cfg["new"]["blocks"]
                other = next(block for block in blocks if block["id"] != str(new_id))
                event = plugin.post_cursor(
                    refs["new"].sha256, int(other["start_rva"]) + 1
                )
                assert event is not None and event["match_id"] == match_id
                expect(
                    graph.locator(
                        f"[data-cfg-side='new'] [data-block-id='{other['id']}']"
                    )
                ).to_have_attribute("aria-pressed", "true")

                # Following the disassembler does not send the move back.
                assert plugin.wait_cursor(event["seq"], 2) is None
            assert errors == []
        finally:
            browser.close()
