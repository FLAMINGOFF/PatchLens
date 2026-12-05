"""Build the IDA Pro, Binary Ninja and Ghidra plugin archives.

    python scripts/package_plugins.py [--out DIR] [--ghidra-version X.Y.Z]

Each archive holds one plugin folder with its own copy of
``plugins/common/patchlens_link.py`` and the license. The plugin version is
the PatchLens version from pyproject.toml. A Ghidra extension installs only
into the Ghidra release it names, which defaults to the release pinned in
``scripts/ghidra-version.env``. Archives are reproducible: entries are sorted
and carry a fixed time and mode, so two builds of one commit are identical.
"""

import argparse
import tomllib
import zipfile
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGINS = ROOT / "plugins"
LINK = PLUGINS / "common" / "patchlens_link.py"
# The earliest time a ZIP entry can carry.
_TIME = (1980, 1, 1, 0, 0, 0)


def project_version(root: Path = ROOT) -> str:
    with (root / "pyproject.toml").open("rb") as file:
        return str(tomllib.load(file)["project"]["version"])


def pinned_ghidra_version(root: Path = ROOT) -> str:
    for line in (root / "scripts/ghidra-version.env").read_text().splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "GHIDRA_VERSION":
            return value.strip()
    raise ValueError("scripts/ghidra-version.env has no GHIDRA_VERSION")


def _read(path: Path, **values: str) -> bytes:
    text = path.read_text(encoding="utf-8")
    for key, value in values.items():
        marker = f"@{key}@"
        if marker not in text:
            raise ValueError(f"{path} has no {marker}")
        text = text.replace(marker, value)
    return text.encode()


def ida_files(version: str) -> dict[str, bytes]:
    """A plugin folder with ida-plugin.json, as IDA 9 loads it."""
    source = PLUGINS / "ida" / "patchlens"
    return {
        "patchlens/ida-plugin.json": _read(source / "ida-plugin.json", version=version),
        "patchlens/patchlens_ida.py": (source / "patchlens_ida.py").read_bytes(),
        "patchlens/patchlens_link.py": LINK.read_bytes(),
        "patchlens/LICENSE": (ROOT / "LICENSE").read_bytes(),
    }


def binja_files(version: str) -> dict[str, bytes]:
    """A Python plugin package for the Binary Ninja plugins folder."""
    source = PLUGINS / "binja" / "patchlens"
    return {
        "patchlens/__init__.py": (source / "__init__.py").read_bytes(),
        "patchlens/plugin.json": _read(source / "plugin.json", version=version),
        "patchlens/patchlens_link.py": LINK.read_bytes(),
        "patchlens/LICENSE": (ROOT / "LICENSE").read_bytes(),
    }


def ghidra_files(ghidra_version: str) -> dict[str, bytes]:
    """A Ghidra extension; its scripts find the client in the data folder."""
    source = PLUGINS / "ghidra" / "PatchLens"
    scripts = source / "ghidra_scripts"
    files = {
        "PatchLens/extension.properties": _read(
            source / "extension.properties", extversion=ghidra_version
        ),
        "PatchLens/Module.manifest": (source / "Module.manifest").read_bytes(),
        "PatchLens/data/patchlens_link.py": LINK.read_bytes(),
        "PatchLens/LICENSE": (ROOT / "LICENSE").read_bytes(),
    }
    for script in sorted(scripts.glob("*.py")):
        files[f"PatchLens/ghidra_scripts/{script.name}"] = script.read_bytes()
    return files


def write_zip(path: Path, files: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, _TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3  # Unix, so the mode above is used
            archive.writestr(info, files[name], compresslevel=9)
    return path


def package(
    out: Path, version: str | None = None, ghidra_version: str | None = None
) -> list[Path]:
    """Write the three archives into `out` and return their paths."""
    version = version or project_version()
    ghidra_version = ghidra_version or pinned_ghidra_version()
    return [
        write_zip(out / f"patchlens-ida-{version}.zip", ida_files(version)),
        write_zip(out / f"patchlens-binja-{version}.zip", binja_files(version)),
        write_zip(
            out / f"patchlens-ghidra-{version}-ghidra_{ghidra_version}.zip",
            ghidra_files(ghidra_version),
        ),
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=ROOT / "target" / "plugins",
        help="output folder (default: target/plugins)",
    )
    parser.add_argument(
        "--ghidra-version",
        help="the Ghidra release the extension installs into "
        "(default: the one in scripts/ghidra-version.env)",
    )
    args = parser.parse_args(argv)
    for path in package(args.out, ghidra_version=args.ghidra_version):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
