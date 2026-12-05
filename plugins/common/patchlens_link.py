"""Connect a disassembler to `patchlens serve`: colors and cursor sync.

Standard library only, Python 3.9 or later, so that the IDA, Binary Ninja and
Ghidra plugins can ship this one file. The plugins pass in what differs between
disassemblers: how to read the open binary's SHA-256 and image base, how to
color an address range, and how to jump.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

# Background colors as 0xRRGGBB, light enough for black text.
PALETTE = {
    "changed": 0xFFF1B8,
    "added": 0xCDEFC6,
    "removed": 0xF6CACA,
    "modified": 0xFFD99A,
}
WAIT_S = 20.0
RETRY_S = 2.0


class LinkError(Exception):
    """The local service refused a request or could not be reached."""


def to_bgr(rgb: int) -> int:
    """IDA stores colors as 0xBBGGRR."""
    return ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF)


def to_components(rgb: int) -> tuple[int, int, int]:
    return (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF


def check_url(url: str) -> str:
    """Accept only the loopback service that `patchlens serve` starts."""
    parts = urllib.parse.urlsplit(url.strip())
    if (
        parts.scheme != "http"
        or parts.hostname != "127.0.0.1"
        or parts.port is None
        or parts.username is not None
        or parts.password is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise LinkError(
            "Use the http://127.0.0.1:<port>/ address that `patchlens serve` prints."
        )
    return f"http://127.0.0.1:{parts.port}"


def new_source(kind: str) -> str:
    """A cursor source name such as ida-3f2a, unique to this window."""
    return f"{kind}-{secrets.token_hex(2)}"


@dataclass(frozen=True)
class Range:
    """An address range to color, end exclusive, as absolute addresses."""

    start: int
    end: int
    rgb: int
    kind: str
    status: str
    match_id: int
    label: str | None = None


def color_plan(
    coloring: dict[str, Any], image_base: int, palette: dict[str, int] | None = None
) -> list[Range]:
    """Turn a coloring response into absolute ranges: functions, then blocks.

    Blocks of a changed function override the function color, so apply the
    ranges in order.
    """
    colors = {**PALETTE, **(palette or {})}
    plan: list[Range] = []
    for function in coloring.get("functions", []):
        rank = function.get("rank")
        label = f"PatchLens #{rank}" if isinstance(rank, int) else None
        for low, high in function.get("ranges", []):
            plan.append(
                Range(
                    image_base + low,
                    image_base + high,
                    colors[function["status"]],
                    "function",
                    function["status"],
                    function["match_id"],
                    label,
                )
            )
    for block in coloring.get("blocks", []):
        plan.append(
            Range(
                image_base + block["start_rva"],
                image_base + block["end_rva"],
                colors[block["status"]],
                "block",
                block["status"],
                block["match_id"],
            )
        )
    return plan


class Link:
    """A client for the `/api/link` routes of one local service."""

    def __init__(
        self, url: str, token: str, *, source: str, timeout: float = 10.0
    ) -> None:
        self.url = check_url(url)
        token = token.strip()
        if not token or any(ch.isspace() for ch in token):
            raise LinkError("Paste the access token that `patchlens serve` prints.")
        self._token = token
        self.source = source
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.url + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/json",
                **({"Content-Type": "application/json"} if data is not None else {}),
            },
        )
        # A direct connection: the loopback service must not go through a proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=timeout or self.timeout) as response:
                status = response.status
                payload = response.read()
        except urllib.error.HTTPError as error:
            detail = ""
            try:
                detail = json.loads(error.read()).get("detail", "")
            except (ValueError, AttributeError):
                pass
            if error.code == 404:
                return 404, None
            raise LinkError(
                f"PatchLens answered HTTP {error.code}: {detail}"
            ) from error
        except (urllib.error.URLError, OSError) as error:
            raise LinkError(
                f"Could not reach PatchLens at {self.url}: {error}"
            ) from error
        if status == 204 or not payload:
            return status, None
        try:
            return status, json.loads(payload)
        except ValueError as error:
            raise LinkError("PatchLens answered with invalid JSON") from error

    def sides(self) -> list[dict[str, Any]]:
        _, payload = self._request("GET", "/api/link/sides")
        return list(payload or [])

    def coloring(self, sha256: str) -> dict[str, Any] | None:
        """The colors for this binary, or None when the session lacks it."""
        query = urllib.parse.urlencode({"sha256": sha256})
        status, payload = self._request("GET", f"/api/link/coloring?{query}")
        return None if status == 404 else payload

    def post_cursor(self, sha256: str, rva: int) -> dict[str, Any] | None:
        status, payload = self._request(
            "POST",
            "/api/link/cursor",
            {"source": self.source, "sha256": sha256, "rva": rva},
        )
        return None if status == 404 else payload

    def wait_cursor(self, after: int, wait: float = WAIT_S) -> dict[str, Any] | None:
        query = urllib.parse.urlencode({"after": after, "wait": wait})
        _, payload = self._request(
            "GET", f"/api/link/cursor?{query}", timeout=wait + self.timeout
        )
        return payload if isinstance(payload, dict) else None


class Follower(threading.Thread):
    """Long-poll cursor moves and call `jump` with addresses in this binary.

    Moves this window published itself are skipped. `jump` runs on this
    thread; plugins hand it to their UI thread.
    """

    def __init__(
        self,
        link: Link,
        sha256: str,
        image_base: int,
        jump: Callable[[int], None],
        *,
        on_error: Callable[[str], None] | None = None,
        wait: float = WAIT_S,
    ) -> None:
        super().__init__(name="patchlens-follow", daemon=True)
        self.link = link
        self.sha256 = sha256.lower()
        self.image_base = image_base
        self.jump = jump
        self.on_error = on_error
        self.wait = wait
        self._halt = threading.Event()
        self.after = 0

    def stop(self) -> None:
        self._halt.set()

    @property
    def stopped(self) -> bool:
        return self._halt.is_set()

    def start_after_latest(self) -> None:
        """Skip the move that happened before this window started following."""
        latest = self.link.wait_cursor(0, 0)
        if latest is not None:
            self.after = int(latest["seq"])

    def handle(self, event: dict[str, Any]) -> int | None:
        """Jump for one event; return the address, or None if it is not ours."""
        self.after = max(self.after, int(event["seq"]))
        if event.get("source") == self.link.source:
            return None
        for target in targets(event, self.sha256):
            address = self.image_base + target
            self.jump(address)
            return address
        return None

    def run(self) -> None:
        reported = False
        while not self._halt.is_set():
            try:
                event = self.link.wait_cursor(self.after, self.wait)
                reported = False
            except LinkError as error:
                if self.on_error is not None and not reported:
                    self.on_error(str(error))
                    reported = True
                self._halt.wait(RETRY_S)
                continue
            if event is not None and not self._halt.is_set():
                self.handle(event)


def targets(event: dict[str, Any], sha256: str) -> Iterable[int]:
    """The RVAs an event names in the binary with this SHA-256."""
    digest = sha256.lower()
    for target in event.get("targets", []):
        if str(target.get("sha256", "")).lower() == digest:
            yield int(target["rva"])


class Publisher:
    """Send cursor moves in the background, at most one every `interval` s.

    Only the latest address is kept, so a fast scroll sends one move.
    """

    def __init__(
        self,
        link: Link,
        sha256: str,
        image_base: int,
        *,
        interval: float = 0.3,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self.link = link
        self.sha256 = sha256.lower()
        self.image_base = image_base
        self.interval = interval
        self.on_error = on_error
        self._pending: int | None = None
        self._last: int | None = None
        self._wake = threading.Condition()
        self._stopped = False
        self._thread = threading.Thread(
            target=self._run, name="patchlens-publish", daemon=True
        )
        self._thread.start()

    def suppress(self, address: int) -> None:
        """Do not echo a move that came from another window."""
        with self._wake:
            self._last = address

    def moved(self, address: int) -> None:
        if address < self.image_base:
            return
        with self._wake:
            self._pending = address
            self._wake.notify()

    def stop(self) -> None:
        with self._wake:
            self._stopped = True
            self._wake.notify()

    def _run(self) -> None:
        while True:
            with self._wake:
                while self._pending is None and not self._stopped:
                    self._wake.wait()
                if self._stopped:
                    return
                address, self._pending = self._pending, None
            with self._wake:
                echo = address == self._last
                self._last = address
            if address is not None and not echo:
                try:
                    self.link.post_cursor(self.sha256, address - self.image_base)
                except LinkError as error:
                    if self.on_error is not None:
                        self.on_error(str(error))
            time.sleep(self.interval)
