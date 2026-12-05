import json
import zipfile
from pathlib import Path

import pytest

from scripts.package_plugins import (
    LINK,
    main,
    package,
    pinned_ghidra_version,
    project_version,
)


def _entries(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def test_archives_hold_each_plugin_with_the_shared_client(tmp_path: Path) -> None:
    ida, binja, ghidra = package(tmp_path, "1.2.3", "12.1.4")
    assert [path.name for path in (ida, binja, ghidra)] == [
        "patchlens-ida-1.2.3.zip",
        "patchlens-binja-1.2.3.zip",
        "patchlens-ghidra-1.2.3-ghidra_12.1.4.zip",
    ]
    link = LINK.read_bytes()

    files = _entries(ida)
    assert sorted(files) == [
        "patchlens/LICENSE",
        "patchlens/ida-plugin.json",
        "patchlens/patchlens_ida.py",
        "patchlens/patchlens_link.py",
    ]
    metadata = json.loads(files["patchlens/ida-plugin.json"])["plugin"]
    assert (metadata["version"], metadata["entryPoint"]) == (
        "1.2.3",
        "patchlens_ida.py",
    )
    assert files["patchlens/patchlens_link.py"] == link

    files = _entries(binja)
    assert sorted(files) == [
        "patchlens/LICENSE",
        "patchlens/__init__.py",
        "patchlens/patchlens_link.py",
        "patchlens/plugin.json",
    ]
    assert json.loads(files["patchlens/plugin.json"])["version"] == "1.2.3"
    assert files["patchlens/patchlens_link.py"] == link

    files = _entries(ghidra)
    assert sorted(files) == [
        "PatchLens/LICENSE",
        "PatchLens/Module.manifest",
        "PatchLens/data/patchlens_link.py",
        "PatchLens/extension.properties",
        "PatchLens/ghidra_scripts/PatchLensFollow.py",
    ]
    properties = dict(
        line.split("=", 1)
        for line in files["PatchLens/extension.properties"].decode().splitlines()
    )
    # Ghidra installs an extension only into the release it names.
    assert properties["version"] == "12.1.4"
    assert properties["name"] == "PatchLens"
    assert files["PatchLens/data/patchlens_link.py"] == link
    for name, content in files.items():
        assert b"@version@" not in content and b"@extversion@" not in content, name


def test_archives_are_reproducible(tmp_path: Path) -> None:
    first = package(tmp_path / "first")
    second = package(tmp_path / "second")
    assert [path.read_bytes() for path in first] == [
        path.read_bytes() for path in second
    ]
    version, ghidra = project_version(), pinned_ghidra_version()
    assert first[0].name == f"patchlens-ida-{version}.zip"
    assert first[2].name.endswith(f"-ghidra_{ghidra}.zip")
    with zipfile.ZipFile(first[0]) as archive:
        assert {info.date_time for info in archive.infolist()} == {
            (1980, 1, 1, 0, 0, 0)
        }


def test_command_line_prints_the_archives(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--out", str(tmp_path), "--ghidra-version", "12.0"]) == 0
    printed = capsys.readouterr().out.splitlines()
    assert [Path(line).parent for line in printed] == [tmp_path] * 3
    assert printed[2].endswith("-ghidra_12.0.zip")
    assert all(Path(line).is_file() for line in printed)
