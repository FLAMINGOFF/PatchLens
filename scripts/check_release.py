"""Check that a release tag matches the Python and Rust package versions.

The Python version in pyproject.toml follows PEP 440 and the Cargo workspace
version follows SemVer, so an alpha is ``0.1.0a1`` in Python and
``0.1.0-alpha.1`` in Cargo. The tag is ``v`` plus the Python version. The
script prints ``version=`` and ``prerelease=`` lines for ``$GITHUB_OUTPUT``.
"""

import argparse
import re
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_PYTHON = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:(a|b|rc)(\d+))?")
_CARGO = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?")
_STAGES = {"a": "alpha", "b": "beta", "rc": "rc"}


def cargo_version(python_version: str) -> str:
    """Return the Cargo version that corresponds to a PEP 440 release."""
    match = _PYTHON.fullmatch(python_version)
    if match is None:
        raise ValueError(
            f"Python version {python_version!r} must be X.Y.Z with an optional "
            "aN, bN or rcN suffix"
        )
    major, minor, patch, stage, number = match.groups()
    release = f"{int(major)}.{int(minor)}.{int(patch)}"
    if release != f"{major}.{minor}.{patch}" or (
        number is not None and str(int(number)) != number
    ):
        raise ValueError(f"Python version {python_version!r} has leading zeros")
    return release if stage is None else f"{release}-{_STAGES[stage]}.{number}"


def read_versions(root: Path = ROOT) -> tuple[str, str]:
    """Return the pyproject.toml and Cargo workspace versions."""
    with (root / "pyproject.toml").open("rb") as source:
        python = tomllib.load(source)["project"]["version"]
    with (root / "Cargo.toml").open("rb") as source:
        cargo = tomllib.load(source)["workspace"]["package"]["version"]
    if not isinstance(python, str) or not isinstance(cargo, str):
        raise ValueError("Package versions must be strings")
    return python, cargo


def check(python: str, cargo: str, tag: str | None = None) -> bool:
    """Validate the versions and return whether they name a pre-release."""
    expected = cargo_version(python)
    if _CARGO.fullmatch(cargo) is None or cargo != expected:
        raise ValueError(
            f"Cargo version {cargo!r} does not match Python version {python!r}; "
            f"expected {expected!r}"
        )
    if tag is not None and tag != f"v{python}":
        raise ValueError(
            f"Tag {tag!r} does not match version {python!r}; expected v{python}"
        )
    return "-" in expected


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="Release tag, such as v0.1.0a1")
    args = parser.parse_args(argv)
    try:
        python, cargo = read_versions()
        prerelease = check(python, cargo, args.tag)
    except (OSError, KeyError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"Release check failed / 发布检查未通过: {error}", file=sys.stderr)
        return 1
    print(f"version={python}")
    print(f"prerelease={str(prerelease).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
