import os
import subprocess
from importlib.metadata import version
from inspect import isbuiltin

from patchlens import _core


def test_core_version_matches_distribution() -> None:
    assert isbuiltin(_core.version)
    assert _core.version() == version("patchlens")


def test_console_script_version() -> None:
    result = subprocess.run(
        ["patchlens", "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout == f"patchlens {version('patchlens')}\n"
    assert result.stderr == ""


def test_help_with_a_limited_output_encoding() -> None:
    result = subprocess.run(
        ["patchlens", "analyze", "--help"],
        check=True,
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
    )
    assert b"Usage:" in result.stdout
    assert b"Input binary." in result.stdout
    assert result.stderr == b""
