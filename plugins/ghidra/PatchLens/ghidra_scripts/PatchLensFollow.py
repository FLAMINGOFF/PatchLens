# Color the changes PatchLens found and follow the PatchLens workbench cursor.
# Start `patchlens serve <session.pldb>` first and open its old or new binary.
# Cancel the script in the task monitor to stop following.
# @category PatchLens
# @runtime PyGhidra
# ruff: noqa: F821 - GhidraScript provides the script globals

import os
import sys
import time

# The shared client ships in the extension's data folder, outside the scripts
# folder, so that the Script Manager does not list it as a script.
_SCRIPTS = os.path.dirname(getSourceFile().getAbsolutePath())
sys.path.insert(0, os.path.join(os.path.dirname(_SCRIPTS), "data"))

from ghidra.app.services import CodeViewerService  # noqa: E402
from ghidra.program.model.address import AddressSet  # noqa: E402
from java.awt import Color  # noqa: E402
from patchlens_link import (  # noqa: E402
    RETRY_S,
    Follower,
    Link,
    LinkError,
    Publisher,
    color_plan,
    new_source,
    to_components,
)


def apply_colors(coloring, image_base):
    """Color function ranges, then the changed blocks on top of them."""
    functions = set()
    for item in color_plan(coloring, image_base):
        red, green, blue = to_components(item.rgb)
        addresses = AddressSet(toAddr(item.start), toAddr(item.end - 1))
        setBackgroundColor(addresses, Color(red, green, blue))
        if item.kind == "function" and item.match_id not in functions:
            functions.add(item.match_id)
            if item.label:
                # Bookmark the entry once, whichever range comes first.
                function = getFunctionContaining(toAddr(item.start))
                at = function.getEntryPoint() if function else toAddr(item.start)
                createBookmark(at, "PatchLens", item.label)
    return len(functions)


def main():
    if isRunningHeadless():
        println("PatchLens: run this script from the Ghidra Script Manager.")
        return
    url = os.environ.get("PATCHLENS_URL") or askString(
        "PatchLens", "Service address", "http://127.0.0.1:8765/"
    )
    token = os.environ.get("PATCHLENS_TOKEN") or askString("PatchLens", "Access token")
    try:
        link = Link(url, token, source=new_source("ghidra"))
        sha256 = currentProgram.getExecutableSHA256()
        coloring = link.coloring(sha256)
        if coloring is None:
            raise LinkError("This binary is not part of the open PatchLens session.")
    except LinkError as error:
        popup(str(error))
        return
    base = currentProgram.getImageBase().getOffset()
    count = apply_colors(coloring, base)
    # Commit the colors now: Ghidra holds a script's transaction until it ends,
    # which would block saving and undo for as long as the script follows.
    end(True)
    side = coloring["side"]
    println(
        "PatchLens: colored {} functions and {} blocks of the {} binary {}.".format(
            count, len(coloring["blocks"]), side["side"], side["file_name"]
        )
    )
    publisher = Publisher(link, sha256, base, on_error=println)

    def jump(address):
        publisher.suppress(address)
        goTo(toAddr(address))

    follower = Follower(link, sha256, base, jump, on_error=println)
    try:
        follower.start_after_latest()
    except LinkError as error:
        publisher.stop()
        popup(str(error))
        return
    viewer = state.getTool().getService(CodeViewerService)
    monitor.setMessage("PatchLens: following the workbench")
    try:
        while not monitor.isCancelled():
            try:
                event = link.wait_cursor(follower.after, 1.0)
            except LinkError as error:
                println(f"PatchLens: {error}")
                time.sleep(RETRY_S)
                continue
            if event is not None:
                follower.handle(event)
            location = viewer.getCurrentLocation() if viewer is not None else None
            if location is not None and location.getAddress() is not None:
                publisher.moved(location.getAddress().getOffset())
    finally:
        publisher.stop()
        println("PatchLens: stopped following the workbench.")


main()
