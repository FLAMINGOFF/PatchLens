"""PatchLens for Binary Ninja: color changed code and follow the web workbench.

Start `patchlens serve <session.pldb>`, open the old or new binary of that
session, and choose Plugins > PatchLens > Connect. Connect again to stop.
"""

from __future__ import annotations

import hashlib
import os

from binaryninja import (
    BinaryView,
    HighlightColor,
    PluginCommand,
    interaction,
    log_error,
    log_info,
    mainthread,
)

from .patchlens_link import (
    Follower,
    Link,
    LinkError,
    Publisher,
    color_plan,
    new_source,
    to_components,
)

try:  # The UI module is missing in headless Binary Ninja.
    from binaryninjaui import UIContext, UIContextNotification
except ImportError:  # pragma: no cover - depends on the host
    UIContext = UIContextNotification = None

_TAG = "PatchLens"
_active: dict[int, tuple[Follower, Publisher, object | None]] = {}


def _sha256(view: BinaryView) -> str:
    raw = view.file.raw
    return hashlib.sha256(raw.read(0, raw.length)).hexdigest()


def _image_base(view: BinaryView) -> int:
    base = getattr(view, "image_base", None)
    return int(base) if isinstance(base, int) else int(view.start)


def apply_colors(view: BinaryView, coloring: dict, image_base: int) -> int:
    """Highlight the blocks of each changed function, then the changed blocks."""
    functions = set()
    tag_type = None
    for item in color_plan(coloring, image_base):
        red, green, blue = to_components(item.rgb)
        color = HighlightColor(red=red, green=green, blue=blue)
        for function in view.get_functions_containing(item.start):
            for block in function.basic_blocks:
                if item.start <= block.start < item.end:
                    block.set_user_highlight(color)
            if item.kind == "function" and function.start == item.start:
                functions.add(function.start)
                if item.label:
                    try:
                        if tag_type is None:
                            tag_type = view.get_tag_type(_TAG) or view.create_tag_type(
                                _TAG, "P"
                            )
                        function.add_tag(_TAG, item.label)
                    except (AttributeError, TypeError):
                        pass
    return len(functions)


if UIContextNotification is not None:

    class _Cursor(UIContextNotification):  # type: ignore[misc, valid-type]
        def __init__(self, view: BinaryView, publisher: Publisher) -> None:
            super().__init__()
            self.view = view
            self.publisher = publisher

        def OnAddressChange(self, context, frame, view, location):  # noqa: N802
            if frame is None or frame.getCurrentBinaryView() != self.view:
                return
            self.publisher.moved(location.getOffset())


def _stop(view: BinaryView) -> bool:
    entry = _active.pop(id(view), None)
    if entry is None:
        return False
    follower, publisher, notification = entry
    follower.stop()
    publisher.stop()
    if notification is not None and UIContext is not None:
        UIContext.unregisterNotification(notification)
    return True


def connect(view: BinaryView) -> None:
    if _stop(view):
        log_info("PatchLens: stopped following the workbench.")
        return
    url = os.environ.get("PATCHLENS_URL") or interaction.get_text_line_input(
        "Service address, such as http://127.0.0.1:8765/", "PatchLens"
    )
    token = os.environ.get("PATCHLENS_TOKEN") or interaction.get_text_line_input(
        "Access token", "PatchLens"
    )
    if not url or not token:
        return
    url = url.decode() if isinstance(url, bytes) else url
    token = token.decode() if isinstance(token, bytes) else token
    try:
        link = Link(url, token, source=new_source("binja"))
        sha256 = _sha256(view)
        coloring = link.coloring(sha256)
        if coloring is None:
            raise LinkError("This binary is not part of the open PatchLens session.")
        base = _image_base(view)
        count = apply_colors(view, coloring, base)
    except LinkError as error:
        log_error(f"PatchLens: {error}")
        interaction.show_message_box("PatchLens", str(error))
        return
    side = coloring["side"]
    log_info(
        f"PatchLens: colored {count} functions and {len(coloring['blocks'])} blocks "
        f"of the {side['side']} binary {side['file_name']}."
    )
    publisher = Publisher(link, sha256, base, on_error=log_error)

    def jump(address: int) -> None:
        def go() -> None:
            publisher.suppress(address)
            view.file.navigate(view.file.view, address)

        mainthread.execute_on_main_thread(go)

    follower = Follower(link, sha256, base, jump, on_error=log_error)
    try:
        follower.start_after_latest()
    except LinkError as error:
        publisher.stop()
        log_error(f"PatchLens: {error}")
        interaction.show_message_box("PatchLens", str(error))
        return
    follower.start()
    notification = None
    if UIContextNotification is not None and UIContext is not None:
        notification = _Cursor(view, publisher)
        UIContext.registerNotification(notification)
    _active[id(view)] = (follower, publisher, notification)


PluginCommand.register(
    "PatchLens\\Connect",
    "Color the changes PatchLens found and follow the workbench cursor; "
    "run again to stop.",
    connect,
)
