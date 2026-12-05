"""PatchLens for IDA Pro 9: color changed code and follow the web workbench.

Unpack the patchlens folder of patchlens-ida-<version>.zip into the IDA plugins
folder. Start `patchlens serve <session.pldb>`, open the old or new binary of
that session in IDA, and choose Edit > Plugins > PatchLens. Run it again to stop
following.
"""

from __future__ import annotations

import os
import sys

import ida_funcs
import ida_gdl
import ida_graph
import ida_idaapi
import ida_kernwin
import ida_nalt
import idautils
import idc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from patchlens_link import (  # noqa: E402 - ships next to this file
    Follower,
    Link,
    LinkError,
    Publisher,
    color_plan,
    new_source,
    to_bgr,
)


def _say(message: str) -> None:
    ida_kernwin.msg(f"[PatchLens] {message}\n")


def _sha256() -> str:
    digest = ida_nalt.retrieve_input_file_sha256()
    if not digest:
        raise LinkError("IDA did not record the input file's SHA-256.")
    return bytes(digest).hex()


def apply_colors(coloring: dict, image_base: int) -> int:
    """Color functions, then the listing and graph nodes of changed blocks."""
    count = 0
    for item in color_plan(coloring, image_base):
        color = to_bgr(item.rgb)
        function = ida_funcs.get_func(item.start)
        if function is None:
            continue
        if item.kind == "function" and function.start_ea == item.start:
            function.color = color
            ida_funcs.update_func(function)
            count += 1
            continue
        for head in idautils.Heads(item.start, item.end):
            idc.set_color(head, idc.CIC_ITEM, color)
        if item.kind == "block":
            for block in ida_gdl.FlowChart(function):
                if block.start_ea == item.start:
                    info = ida_graph.node_info_t()
                    info.bg_color = color
                    ida_graph.set_node_info(
                        function.start_ea, block.id, info, ida_graph.NIF_BG_COLOR
                    )
    ida_kernwin.refresh_idaview_anyway()
    return count


class _Cursor(ida_kernwin.UI_Hooks):
    def __init__(self, publisher: Publisher) -> None:
        super().__init__()
        self.publisher = publisher

    def screen_ea_changed(self, ea: int, prev_ea: int) -> None:
        self.publisher.moved(ea)


class PatchLensPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_KEEP
    comment = "Color PatchLens changes and follow the workbench cursor"
    help = "Connect to `patchlens serve`"
    wanted_name = "PatchLens"
    wanted_hotkey = ""

    def init(self) -> int:
        self.follower: Follower | None = None
        self.publisher: Publisher | None = None
        self.hooks: _Cursor | None = None
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg: int) -> None:
        if self.follower is not None:
            self.stop()
            _say("Stopped following the workbench.")
            return
        url = ida_kernwin.ask_str(
            os.environ.get("PATCHLENS_URL", "http://127.0.0.1:8765/"),
            0,
            "PatchLens service address",
        )
        if not url:
            return
        token = os.environ.get("PATCHLENS_TOKEN") or ida_kernwin.ask_str(
            "", 0, "PatchLens access token"
        )
        if not token:
            return
        try:
            self.start(url, token)
        except LinkError as error:
            ida_kernwin.warning(f"PatchLens: {error}")

    def start(self, url: str, token: str) -> None:
        link = Link(url, token, source=new_source("ida"))
        sha256 = _sha256()
        coloring = link.coloring(sha256)
        if coloring is None:
            raise LinkError("This binary is not part of the open PatchLens session.")
        base = ida_nalt.get_imagebase()
        functions = apply_colors(coloring, base)
        side = coloring["side"]
        _say(
            f"Colored {functions} functions and {len(coloring['blocks'])} blocks "
            f"of the {side['side']} binary {side['file_name']}."
        )
        publisher = Publisher(link, sha256, base, on_error=_say)

        def jump(address: int) -> None:
            def go() -> int:
                publisher.suppress(address)
                ida_kernwin.jumpto(address)
                return 1

            ida_kernwin.execute_sync(go, ida_kernwin.MFF_WRITE)

        follower = Follower(link, sha256, base, jump, on_error=_say)
        try:
            follower.start_after_latest()
        except LinkError:
            publisher.stop()
            raise
        follower.start()
        self.hooks = _Cursor(publisher)
        self.hooks.hook()
        self.follower, self.publisher = follower, publisher
        _say("Following the workbench. Run PatchLens again to stop.")

    def stop(self) -> None:
        if self.hooks is not None:
            self.hooks.unhook()
        if self.follower is not None:
            self.follower.stop()
        if self.publisher is not None:
            self.publisher.stop()
        self.follower = self.publisher = self.hooks = None

    def term(self) -> None:
        self.stop()


def PLUGIN_ENTRY() -> PatchLensPlugin:  # noqa: N802 - name required by IDA
    return PatchLensPlugin()
