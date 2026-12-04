import json
import os
from pathlib import Path

import patchlens
import pytest
import zstandard
from patchlens.plx import create_plx
from playwright.sync_api import expect, sync_playwright

pytestmark = pytest.mark.browser

FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"
PSEUDOCODE = {
    "old": "unsigned patchlens_case(unsigned input) {\n"
    "    return CountValue(input);\n"
    "}\n",
    "new": "unsigned patchlens_case(unsigned input) {\n"
    "    if (input < 33) return CountValue(input);\n"
    "    return 0xffffffea;\n"
    "}\n",
}


def test_html_report_works_in_chromium_without_network(tmp_path: Path) -> None:
    for side, pseudocode in PSEUDOCODE.items():
        fixture = FIXTURES / f"added-length-check-{side}.sql"
        with create_plx(tmp_path / f"{side}.plx") as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            db.execute(
                """INSERT INTO pseudocode
                   SELECT id, 'ok', ? FROM function WHERE name = 'patchlens_case'""",
                (zstandard.ZstdCompressor().compress(pseudocode.encode("utf-8")),),
            )
    session = patchlens.diff(
        tmp_path / "old.plx",
        tmp_path / "new.plx",
        out=tmp_path / "session.pldb",
        config={"cache_dir": str(tmp_path / "cache")},
    )
    candidate = next(
        row for row in session.candidates() if row.new.name == "patchlens_case"
    )
    out = patchlens.report(session, fmt="html", out=tmp_path / "offline report.html")
    url = out.as_uri()
    fragment = f"function-{candidate.match_id}"

    requests: list[str] = []
    errors: list[str] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("PATCHLENS_CHROMIUM_EXECUTABLE"),
        )
        context = browser.new_context(offline=True)
        context.on("request", lambda request: requests.append(request.url))
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "console",
            lambda message: (
                errors.append(message.text) if message.type == "error" else None
            ),
        )
        page.goto(url, wait_until="load")

        overview = page.locator("#summary")
        expect(
            overview.get_by_role("heading", name="Summary", exact=True)
        ).to_be_visible()
        candidates = page.locator("#candidates")
        expect(candidates.get_by_role("table")).to_be_visible()
        detail = page.locator(f"#{fragment}")
        disclosure = page.locator("details").filter(has=detail)
        disclosure.locator(":scope > summary").click()
        expect(detail).to_be_hidden()

        link = candidates.locator(f'a[href="#{fragment}"]')
        expect(link).to_contain_text("patchlens_case")
        link.focus()
        link.press("Enter")
        expect(page).to_have_url(f"{url}#{fragment}")

        expect(detail).to_be_visible()
        for title in ("Block changes", "Instruction changes", "Pseudocode diff"):
            expect(
                detail.get_by_role("heading", name=title, exact=True)
            ).to_be_visible()
        expect(detail.get_by_text("EDI, 0x20", exact=False)).to_be_visible()
        expect(detail.locator("pre")).to_contain_text("+    if (input < 33)")

        graph = detail.locator("[data-cfg-view]")
        expect(graph).to_be_visible()
        dataset = detail.locator("[data-report-cfg] script[type='application/json']")
        cfg = json.loads(dataset.text_content() or "")
        aligned = cfg["alignment"]["modified"][0]
        old_node = graph.locator(
            f"[data-cfg-side='old'] [data-block-id='{aligned['old']}']"
        )
        new_node = graph.locator(
            f"[data-cfg-side='new'] [data-block-id='{aligned['new']}']"
        )
        expect(old_node).to_be_visible()
        expect(new_node).to_be_visible()
        old_box, new_box = old_node.bounding_box(), new_node.bounding_box()
        assert old_box is not None and new_box is not None
        assert abs(old_box["y"] - new_box["y"]) < 1
        old_node.click()
        expect(old_node).to_have_attribute("aria-pressed", "true")
        expect(new_node).to_have_attribute("aria-pressed", "true")

        assert set(requests) <= {url}, requests
        assert not errors, errors
        browser.close()
