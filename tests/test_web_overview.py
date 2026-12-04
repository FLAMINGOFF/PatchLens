import json
import os
import sqlite3
import subprocess
import sysconfig
from collections.abc import Iterator
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import monotonic, sleep
from urllib.parse import urlsplit

import pytest
from patchlens import _core
from patchlens.plx import create_plx
from patchlens.session import open_session
from playwright.sync_api import ConsoleMessage, Route, expect, sync_playwright

pytestmark = pytest.mark.browser

_FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/rules"


@pytest.fixture
def session_path(tmp_path: Path) -> Path:
    for name in ("old", "new"):
        fixture = _FIXTURES / f"added-length-check-{name}.sql"
        with create_plx(tmp_path / f"{name}.plx") as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
    output = tmp_path / "synthetic overview.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(output), "{}"
    )
    candidates = open_session(output).triage()
    assert [candidate.new.name for candidate in candidates] == [
        "patchlens_case",
        "CountValue",
    ]
    assert candidates[0].score > candidates[1].score
    return output


def _wait_for_shell(port: int) -> None:
    deadline = monotonic() + 10
    while True:
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as connection:
            try:
                connection.request("GET", "/")
                response = connection.getresponse()
                if response.status != 200:
                    pytest.fail(
                        f"Web shell returned HTTP {response.status}. Run `just build-web` first.",
                        pytrace=False,
                    )
                return
            except OSError:
                if monotonic() >= deadline:
                    pytest.fail(
                        "The local web server did not become ready", pytrace=False
                    )
        sleep(0.05)


@contextmanager
def _serve(tmp_path: Path) -> Iterator[tuple[str, str]]:
    config = tmp_path / "overview.toml"
    config.write_text("", encoding="utf-8")
    executable = Path(sysconfig.get_path("scripts")) / (
        "patchlens.exe" if os.name == "nt" else "patchlens"
    )
    lines: Queue[str] = Queue()
    with subprocess.Popen(
        [
            str(executable),
            "--config",
            str(config),
            "--lang",
            "en",
            "--json",
            "serve",
            "--port",
            "0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        env={
            key: value
            for key, value in os.environ.items()
            if not key.startswith("PATCHLENS_")
        },
    ) as process:
        output = process.stdout
        assert output is not None

        def read() -> None:
            for line in output:
                lines.put(line.strip())

        reader = Thread(target=read, daemon=True)
        reader.start()
        try:
            try:
                address = json.loads(lines.get(timeout=15))
                label, separator, token = lines.get(timeout=15).partition(": ")
            except (Empty, ValueError):
                pytest.fail(
                    "Serve did not announce its URL and access token", pytrace=False
                )
            assert address["schema"] == "patchlens.serve/v1"
            origin = address["url"]
            url = urlsplit(origin)
            assert (
                url.scheme == "http"
                and url.hostname == "127.0.0.1"
                and url.port is not None
            )
            if label != "Access token" or not separator or not token:
                pytest.fail("Serve did not announce its access token", pytrace=False)
            _wait_for_shell(url.port)
            yield origin, token
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            reader.join(timeout=5)


def test_open_and_explore_a_local_session(tmp_path: Path, session_path: Path) -> None:
    with closing(sqlite3.connect(session_path)) as db, db:
        db.executemany(
            "INSERT OR REPLACE INTO meta VALUES (?, ?)",
            [
                ("noise_version", "1"),
                ("noise_summary", '{"covered":1,"total":4,"tags":["wil_telemetry"]}'),
            ],
        )
        db.execute(
            """UPDATE diff_summary SET noise_ratio = 0.5 WHERE match_id =
               (SELECT id FROM function_match WHERE new_name = 'patchlens_case')"""
        )
    with _serve(tmp_path) as (origin, token), sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("PATCHLENS_CHROMIUM_EXECUTABLE"),
        )
        context = browser.new_context(
            locale="en-US", color_scheme="light", service_workers="block"
        )
        session_url = f"{origin}/api/session"
        external: list[str] = []
        errors: list[str] = []

        def local_only(route: Route) -> None:
            if route.request.url.startswith(f"{origin}/"):
                route.continue_()
                return
            external.append(route.request.url)
            route.abort()

        def console(message: ConsoleMessage) -> None:
            empty_session = (
                message.location.get("url") == session_url
                and "status of 409" in message.text
            )
            if message.type == "error" and not empty_session:
                errors.append(message.text)

        context.route("**/*", local_only)
        page = context.new_page()
        page.set_default_timeout(10_000)
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on("console", console)
        page.goto(origin)
        token_input = page.get_by_label("Access token")
        expect(token_input).to_have_attribute("type", "password")
        expect(token_input).to_have_value("")
        token_input.fill(token)
        with page.expect_response(
            lambda response: (
                response.url == session_url and response.request.method == "GET"
            )
        ) as initial:
            page.get_by_role("button", name="Connect", exact=True).click()
        assert initial.value.status == 409

        page.get_by_label("Session path").fill(str(session_path))
        with page.expect_response(
            lambda response: (
                response.url == session_url and response.request.method == "POST"
            )
        ) as opened:
            page.get_by_role("button", name="Open session", exact=True).click()
        assert opened.value.ok
        assert opened.value.request.post_data_json == {"path": str(session_path)}
        expect(page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
        expect(page.get_by_text(session_path.name, exact=True)).to_be_visible()
        expect(page.locator("[data-session-noise]")).to_have_text("25%")

        table = page.get_by_role("table", name="Candidates", exact=True)
        rows = table.get_by_role("row").filter(has=page.get_by_role("cell"))
        expect(rows).to_have_count(2)
        expect(rows.nth(0)).to_contain_text("patchlens_case")
        expect(rows.nth(0).locator("[data-candidate-noise]")).to_have_text("50%")
        expect(rows.nth(1)).to_contain_text("CountValue")
        expect(rows.nth(0).get_by_text("3", exact=True)).to_be_visible()
        expect(
            rows.nth(0).get_by_text("generic.added-length-check", exact=True)
        ).to_be_visible()
        rows.nth(0).locator("summary").click()
        expect(rows.nth(0).get_by_text("Reachability", exact=True)).to_be_visible()

        score_header = table.get_by_role("columnheader", name="Score", exact=True)
        score = score_header.get_by_role("button")
        score.click()
        expect(score_header).to_have_attribute("aria-sort", "descending")
        score.click()
        expect(score_header).to_have_attribute("aria-sort", "ascending")
        expect(rows.nth(0)).to_contain_text("CountValue")
        expect(rows.nth(1)).to_contain_text("patchlens_case")

        search = page.get_by_label("Search candidates")
        search.fill("countvalue")
        expect(rows).to_have_count(1)
        expect(rows.nth(0)).to_contain_text("CountValue")
        search.fill("")
        expect(rows).to_have_count(2)
        page.get_by_label("Filter by rule").select_option("generic.added-length-check")
        expect(rows).to_have_count(1)
        expect(rows.nth(0)).to_contain_text("patchlens_case")

        document = page.locator("html")
        theme = page.get_by_role("combobox", name="Theme", exact=True)
        theme.select_option("dark")
        expect(document).to_have_attribute("data-theme", "dark")
        expect(document).to_have_css("color-scheme", "dark")
        theme.select_option("light")
        expect(document).to_have_attribute("data-theme", "light")
        expect(document).to_have_css("color-scheme", "light")

        page.get_by_role("combobox", name="Language", exact=True).select_option("zh-CN")
        expect(document).to_have_attribute("lang", "zh-CN")
        expect(page.get_by_role("heading", name="会话概览", exact=True)).to_be_visible()
        localized_table = page.get_by_role("table", name="候选函数", exact=True)
        expect(localized_table).to_contain_text("patchlens_case")
        expect(
            localized_table.get_by_role("columnheader", name="变更噪声比例")
        ).to_be_visible()

        page.set_viewport_size({"width": 390, "height": 844})
        assert document.evaluate("node => node.scrollWidth === node.clientWidth")
        assert page.locator(".table-scroll").evaluate(
            "node => node.scrollWidth > node.clientWidth"
        )

        stored = page.evaluate(
            "secret => JSON.stringify([localStorage, sessionStorage]).includes(secret)",
            token,
        )
        assert not stored
        assert not any(token in cookie["value"] for cookie in context.cookies())
        expect(page).to_have_url(f"{origin}/")
        page.reload()
        expect(page.locator('input[type="password"]')).to_have_value("")
        assert not external, external
        assert not errors, errors
        browser.close()
