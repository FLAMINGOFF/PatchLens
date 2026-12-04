"""Decode the structural function view stored in a PLDB session."""

import json
from typing import Any

import zstandard

from patchlens.errors import PatchLensError

_VIEW_SCHEMA = "patchlens.function_view/v1"


def decode_function_view(data: bytes) -> dict[str, Any]:
    """Return a v1 view or raise a session validation error."""
    try:
        json_bytes = zstandard.ZstdDecompressor().decompress(data)
        view = json.loads(json_bytes)
    except (zstandard.ZstdError, ValueError, TypeError, RecursionError) as error:
        raise PatchLensError(f"Invalid function view: {error}", exit_code=5) from error
    if not isinstance(view, dict) or view.get("schema") != _VIEW_SCHEMA:
        raise PatchLensError("Invalid function view schema", exit_code=5)
    if any(
        key not in view or not isinstance(view[key], (dict, type(None)))
        for key in ("old", "new", "diff")
    ):
        raise PatchLensError("Invalid function view structure", exit_code=5)
    return view
