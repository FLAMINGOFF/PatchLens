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
