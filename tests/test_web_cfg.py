import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from patchlens.session import open_session
from playwright.sync_api import Locator, Page, Route, expect, sync_playwright

from tests.test_web_overview import _serve
from tests.test_web_overview import session_path as session_path

pytestmark = pytest.mark.browser

_NODES = 1000
_FRAME_WINDOW_MS = 2200
_VIEW = "[data-cfg-view]"
_VIEWPORT = "[data-cfg-viewport]"
_WEBGL = "[data-cfg-renderer='webgl']"


def _large_cfg(match_id: int) -> dict[str, object]:
    blocks = [
        {
            "id": str(index + 1),
            "start_rva": 4096 + index * 16,
            "end_rva": 4096 + (index + 1) * 16,
            "n_insns": 2,
            "flags": 0,
        }
        for index in range(_NODES)
    ]
    edges = [
        {
            "src_block": str((child - 1) // 2 + 1),
            "dst_block": str(child + 1),
            "kind": "true" if child % 2 else "false",
            "case_idx": -1,
        }
        for child in range(1, _NODES)
    ]
    graph = {
        "function": {"id": 1, "name": "patchlens_case", "entry_rva": 4096},
        "blocks": blocks,
        "edges": edges,
    }
    return {
        "match_id": match_id,
        "view_available": True,
        "old": graph,
        "new": graph,
        "alignment": {
            "added": [],
            "removed": [],
            "modified": [
                {
                    "old": block["id"],
                    "new": block["id"],
                    "status": "modified",
                    "cost": 0.25,
                }
                for block in blocks
            ],
            "unchanged": [],
        },
    }


@contextmanager
def _open_cfg(
    tmp_path: Path, session_path: Path, *, large: bool = False
) -> Iterator[tuple[Page, dict[str, Any]]]:
    (candidate,) = open_session(session_path).candidates(top=1)
    with _serve(tmp_path) as (origin, token), sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("PATCHLENS_CHROMIUM_EXECUTABLE"),
        )
        context = browser.new_context(
            viewport={"width": 1360, "height": 980},
            locale="en-US",
            color_scheme="light",
            service_workers="block",
        )
        cfg_url = f"{origin}/api/functions/{candidate.match_id}/cfg"
        external: list[str] = []
        errors: list[str] = []

        def local_only(route: Route) -> None:
            url = route.request.url
            if large and url == cfg_url:
                # Only replace this saved graph; navigation and the renderer are real.
                route.fulfill(json=_large_cfg(candidate.match_id))
            elif url.startswith(f"{origin}/"):
                route.continue_()
            else:
                external.append(url)
                route.abort()

        context.route("**/*", local_only)
        try:
            page = context.new_page()
            page.set_default_timeout(15_000)
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(origin)
            page.get_by_label("Access token").fill(token)
            page.get_by_role("button", name="Connect", exact=True).click()
            page.get_by_label("Session path").fill(str(session_path))
            page.get_by_role("button", name="Open session", exact=True).click()
            with page.expect_response(cfg_url) as response:
                page.get_by_role(
                    "button", name="Open CFG for patchlens_case", exact=True
                ).click()
            assert response.value.ok
            yield page, response.value.json()
            assert not external, external
            assert not errors, errors
        finally:
            browser.close()


def _top(locator: Locator) -> float:
    box = locator.bounding_box()
    assert box is not None
    return box["y"]


def test_web_cfg_aligns_saved_graph_and_highlights_counterpart(
    tmp_path: Path, session_path: Path
) -> None:
    with _open_cfg(tmp_path, session_path) as (page, cfg):
        assert cfg["view_available"]
        (paired,) = cfg["alignment"]["modified"]
        view = page.locator(_VIEW)
        old_side = view.locator("[data-cfg-side='old']")
        new_side = view.locator("[data-cfg-side='new']")
        old = old_side.locator(f"button[data-block-id='{paired['old']}']")
        new = new_side.locator(f"button[data-block-id='{paired['new']}']")
        expect(old).to_be_visible()
        expect(new).to_be_visible()
        assert _top(old) == pytest.approx(_top(new), abs=0.1)

        additions = cfg["alignment"]["added"]
        assert len(additions) == 2
        for item in additions:
            added = new_side.locator(f"button[data-block-id='{item['new']}']")
            union_id = added.get_attribute("data-cfg-node")
            assert union_id is not None
            gap = old_side.locator(f"[data-cfg-node='{union_id}'][data-placeholder]")
            assert _top(gap) == pytest.approx(_top(added), abs=0.1)
            assert gap.get_attribute("data-block-id") is None

        baseline = view.screenshot(animations="disabled")
        old.click()
        expect(old).to_have_attribute("aria-pressed", "true")
        expect(new).to_have_attribute("aria-pressed", "true")
        selected = view.screenshot(
            path=tmp_path / "cfg-aligned-selection.png", animations="disabled"
        )
        assert selected != baseline
        assert selected == view.screenshot(animations="disabled")


def _render_frames(viewport: Locator, action: str) -> tuple[int, float, int]:
    return_tuple = viewport.evaluate(
        """async (viewport, {action, duration}) => {
            const renderer = viewport.querySelector("[data-cfg-renderer='webgl']");
            if (!renderer) throw new Error("Missing Pixi WebGL renderer");
            const bounds = viewport.getBoundingClientRect();
            const centerX = bounds.left + bounds.width / 2;
            const centerY = bounds.top + bounds.height / 2;
            const pointerId = Number(viewport.dataset.testPointerId);
            let frames = 0;
            let previous;
            const frame = ({detail}) => {
                if (previous && (action === "pan"
                    ? detail.x !== previous.x || detail.y !== previous.y
                    : detail.scale !== previous.scale)) frames += 1;
                previous = detail;
            };
            renderer.addEventListener("cfg:frame", frame);
            let moves = 0;
            let x = centerX;
            let y = centerY;
            const start = performance.now();
            const elapsed = await new Promise((resolve) => {
                // Feed input independently of the renderer's frame scheduler.
                const input = setInterval(() => {
                    if (action === "pan") {
                        const newX = centerX + Math.sin(moves / 10) * bounds.width / 4;
                        const newY = centerY + Math.sin(moves / 8) * bounds.height / 4;
                        viewport.dispatchEvent(new PointerEvent("pointermove", {
                            pointerId, pointerType: "mouse", isPrimary: true,
                            clientX: newX, clientY: newY, buttons: 1,
                            movementX: newX - x, movementY: newY - y,
                            bubbles: true, cancelable: true,
                        }));
                        x = newX;
                        y = newY;
                    } else {
                        viewport.dispatchEvent(new WheelEvent("wheel", {
                            deltaY: Math.floor(moves / 48) % 2 === 0 ? -2 : 2,
                            clientX: centerX, clientY: centerY,
                            bubbles: true, cancelable: true,
                        }));
                    }
                    moves += 1;
                }, 8);
                setTimeout(() => {
                    clearInterval(input);
                    resolve(performance.now() - start);
                }, duration);
            });
            renderer.removeEventListener("cfg:frame", frame);
            return [frames, elapsed / 1000, moves];
        }""",
        {"action": action, "duration": _FRAME_WINDOW_MS},
    )
    count, seconds, moves = return_tuple
    return int(count), float(seconds), int(moves)


def test_webgl_cfg_renders_pan_and_zoom_at_thirty_fps(
    tmp_path: Path, session_path: Path
) -> None:
    with _open_cfg(tmp_path, session_path, large=True) as (page, _):
        view = page.locator(_VIEW)
        expect(view).to_have_attribute(
            "data-cfg-node-count", str(_NODES), timeout=45_000
        )
        viewport = view.locator(_VIEWPORT)
        canvas = viewport.locator(f"{_WEBGL} canvas")
        expect(canvas).to_be_visible(timeout=45_000)
        assert canvas.evaluate(
            """canvas => {
                const gl = canvas.getContext("webgl2") || canvas.getContext("webgl");
                return gl !== null && !gl.isContextLost();
            }"""
        )
        view.get_by_role("button", name="Zoom in", exact=True).click()

        viewport.evaluate(
            """viewport => viewport.addEventListener("pointerdown", event => {
                viewport.dataset.testPointerId = event.pointerId;
            }, {capture: true, once: true})"""
        )
        bounds = viewport.bounding_box()
        assert bounds is not None
        page.mouse.move(
            bounds["x"] + bounds["width"] / 2, bounds["y"] + bounds["height"] / 2
        )
        page.mouse.down()
        try:
            pan = _render_frames(viewport, "pan")
        finally:
            page.mouse.up()
        zoom = _render_frames(viewport, "zoom")
        rates = {}
        for action, (frames, seconds, inputs) in (("pan", pan), ("zoom", zoom)):
            fps = frames / seconds
            rates[action] = fps
            print(
                f"{_NODES} nodes: {action} rendered {frames} changed frames in "
                f"{seconds:.2f}s from {inputs} inputs ({fps:.1f} FPS)"
            )
        assert min(rates.values()) >= 30, f"Rendered FPS across {_NODES} nodes: {rates}"
