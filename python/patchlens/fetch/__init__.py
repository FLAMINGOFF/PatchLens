"""Acquire the files before and after a security update, with their symbols."""

from patchlens.fetch._http import FetchError, NotFound
from patchlens.fetch._output import FetchResult
from patchlens.fetch.firmware import fetch_firmware
from patchlens.fetch.linux import fetch_linux
from patchlens.fetch.windows import SYMBOL_SERVER, fetch_windows

__all__ = [
    "FetchError",
    "FetchResult",
    "NotFound",
    "SYMBOL_SERVER",
    "fetch_firmware",
    "fetch_linux",
    "fetch_windows",
]
