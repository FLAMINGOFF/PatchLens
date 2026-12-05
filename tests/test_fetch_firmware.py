import hashlib
import json
import os
import shlex
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from patchlens.cli import app
from patchlens.errors import PatchLensError
from patchlens.fetch import FetchError, NotFound, fetch_firmware
from patchlens.fetch.firmware import UNBLOB_ENV, _names
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE = ROOT / "testdata/firmware"
SCHEMA = json.loads((ROOT / "schemas/fetch-v1.schema.json").read_text(encoding="utf-8"))

# A stand-in for unblob that builds the extraction tree described by the
# JSON "image", using unblob's directory names.
FAKE_UNBLOB = """
import json
import sys
import time
from pathlib import Path

args = sys.argv[1:]
if args == ["--version"]:
    print("26.11.26-fake")
    raise SystemExit(0)
extract = Path(args[args.index("--extract-dir") + 1])
log = Path(args[args.index("--log") + 1])
image = Path(args[-1])
spec = json.loads(image.read_text(encoding="utf-8"))
time.sleep(spec.get("sleep", 0))
extract.mkdir(parents=True, exist_ok=True)
log.write_text("fake unblob log", encoding="utf-8")
tree = spec.get("tree")
if tree is not None:
    root = extract / (image.name + "_extract")
    root.mkdir()
    for name, value in tree.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, dict) and "link" in value:
            try:
                path.symlink_to(value["link"])
            except OSError:
                pass
        elif isinstance(value, dict) and "elf" in value:
            path.write_bytes(b"\\x7fELF" + value["elf"].encode())
        else:
            path.write_text(value, encoding="utf-8")
print(spec.get("stderr", ""), file=sys.stderr)
raise SystemExit(spec.get("exit", 0))
"""

V1 = "1024-5120.squashfs_v4_le_extract"
V2 = "2048-6144.squashfs_v4_le_extract"
FS = "squashfs_v4_le_extract"


def _links_supported(tmp_path: Path) -> bool:
    try:
        (tmp_path / "link-probe").symlink_to("target")
    except OSError:
        return False
    return True


def _image(path: Path, tree: Mapping[str, Any] | None, **options: Any) -> Path:
    path.write_text(json.dumps({"tree": tree, **options}), encoding="utf-8")
    return path


def _unblob(tmp_path: Path) -> list[str]:
    script = tmp_path / "fake_unblob.py"
    script.write_text(FAKE_UNBLOB, encoding="utf-8")
    return [sys.executable, str(script)]


OLD_TREE = {
    "0-1024.unknown": "vendor header 1.0",
    f"{V1}/bin/httpd": {"elf": "httpd 1.0"},
    f"{V1}/bin/same": {"elf": "same"},
    f"{V1}/bin/sh": {"link": "httpd"},
    f"{V1}/bin/escape": {"link": "../../../../../etc/passwd"},
    f"{V1}/lib/libold.so": {"elf": "libold"},
    f"{V1}/etc/version": "1.0\n",
    f"{V1}/usr/share/tools.gz_extract/tool": {"elf": "nested"},
    # A second file system of the same kind later in the image.
    "9000-9100.squashfs_v4_le_extract/data/blob": "same data",
}
NEW_TREE = {
    "0-2048.unknown": "vendor header 1.1",
    f"{V2}/bin/httpd": {"elf": "httpd 1.1"},
    f"{V2}/bin/same": {"elf": "same"},
    f"{V2}/bin/sh": {"link": "httpd"},
    f"{V2}/bin/updated": {"elf": "updated"},
    f"{V2}/etc/version": "1.1\n",
    f"{V2}/usr/share/tools.gz_extract/tool": {"elf": "nested"},
    "7000-7100.squashfs_v4_le_extract/data/blob": "same data",
}


def _fetch(tmp_path: Path, old: Any, new: Any, **options: Any) -> dict[str, Any]:
    options.setdefault("unblob", _unblob(tmp_path))
    result = fetch_firmware(
        old, new, tmp_path / "work", cache_dir=tmp_path / "cache", **options
    )
    assert result.manifest == (tmp_path / "work/fetch.json").resolve()
    Draft202012Validator(SCHEMA).validate(result.data)
    assert json.loads(result.manifest.read_text(encoding="utf-8")) == result.data
    return result.data


def test_unpacked_trees_use_stable_paths_and_list_changed_elf_files(
    tmp_path: Path,
) -> None:
    old = _image(tmp_path / "fw-1.0.bin", OLD_TREE)
    new = _image(tmp_path / "fw-1.1.bin", NEW_TREE)
    data = _fetch(tmp_path, old, new)
    work = tmp_path / "work"

    assert data["source"] == "firmware" and data["unblob"] == "26.11.26-fake"
    assert data["old"]["image"] == {
        "name": "fw-1.0.bin",
        "sha256": hashlib.sha256(old.read_bytes()).hexdigest(),
        "size": old.stat().st_size,
        "url": None,
    }
    assert data["old"]["complete"] and data["new"]["complete"]
    links = 2 if _links_supported(tmp_path) else 0
    assert (data["old"]["files"], data["old"]["skipped"]) == (7, links)
    assert (data["new"]["files"], data["new"]["skipped"]) == (7, links // 2)
    assert data["summary"] == {"unchanged": 3, "changed": 3, "added": 1, "removed": 1}
    assert [(item["path"], item["status"]) for item in data["files"]] == [
        (f"{FS}/bin/httpd", "changed"),
        (f"{FS}/bin/updated", "added"),
        (f"{FS}/lib/libold.so", "removed"),
    ]
    httpd = data["files"][0]
    assert httpd["old"]["path"] == f"old/{FS}/bin/httpd"
    assert (work / httpd["new"]["path"]).read_bytes() == b"\x7fELFhttpd 1.1"
    assert data["files"][1]["old"] is None and data["files"][2]["new"] is None
    for side in ("old", "new"):
        assert (work / side / "unknown").is_file()
        assert (work / side / f"{FS}~2/data/blob").read_text() == "same data"
        assert (work / side / f"{FS}/usr/share/tools.gz_extract/tool").is_file()
        assert not (work / side / f"{FS}/bin/sh").exists()
    assert not (work / f"old/{FS}/bin/escape").exists()
    assert sorted(path.name for path in work.iterdir()) == ["fetch.json", "new", "old"]


def test_chunk_names_avoid_plain_names(tmp_path: Path) -> None:
    for name in ("unknown", "10-20.unknown", "0-10.unknown", "5-9.gzip_extract"):
        (tmp_path / name).mkdir()
    named = sorted(name for _, name in _names(list(os.scandir(tmp_path))))
    assert named == ["gzip_extract", "unknown", "unknown~2", "unknown~3"]


def test_images_can_be_downloaded_through_the_cache(tmp_path: Path) -> None:
    old = json.dumps({"tree": OLD_TREE}).encode()
    new = json.dumps({"tree": NEW_TREE}).encode()
    urls = {
        "https://fw.example.test/releases/fw%201.0.bin": old,
        "https://fw.example.test/releases/": new,
    }

    class Replay:
        calls: list[str] = []

        def get(self, url: str, headers: Mapping[str, str]) -> bytes:
            self.calls.append(url)
            if url not in urls:
                raise NotFound(url)
            return urls[url]

    replay = Replay()
    data = _fetch(
        tmp_path,
        *urls,
        transport=replay,
        old_sha256=hashlib.sha256(old).hexdigest().upper(),
    )
    assert data["old"]["image"]["name"] == "fw 1.0.bin"
    assert data["old"]["image"]["url"] == next(iter(urls))
    assert data["new"]["image"]["name"] == "firmware.bin"
    assert len(data["files"]) == 3

    calls = len(replay.calls)
    _fetch(tmp_path, *urls, transport=replay)
    assert len(replay.calls) == calls
    with pytest.raises(FetchError, match="does not match") as caught:
        _fetch(tmp_path, *urls, transport=replay, new_sha256="0" * 64, refresh=True)
    assert caught.value.exit_code == 4


def test_unblob_problems_exit_with_code_three(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _image(tmp_path / "old.bin", OLD_TREE)
    monkeypatch.delenv(UNBLOB_ENV, raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    for options, message in (
        ({"unblob": None}, "unblob was not found"),
        ({"unblob": [str(tmp_path / "missing-unblob")]}, "Cannot run unblob"),
        (
            {"unblob": [sys.executable, "-c", "import sys; sys.exit(3)"]},
            "Cannot run unblob --version",
        ),
    ):
        with pytest.raises(PatchLensError, match=message) as caught:
            _fetch(tmp_path, old, old, **options)
        assert caught.value.exit_code == 3

    for name, spec, message in (
        (
            "crash.bin",
            {"tree": None, "exit": 2, "stderr": "Traceback"},
            "exit code 2: Traceback",
        ),
        ("broken.bin", {"tree": None, "exit": 1}, "exit code 1"),
        ("slow.bin", {"tree": OLD_TREE, "sleep": 5}, "did not finish within 1 seconds"),
    ):
        image = tmp_path / name
        image.write_text(json.dumps(spec), encoding="utf-8")
        with pytest.raises(PatchLensError, match=message) as caught:
            _fetch(tmp_path, old, image, timeout_s=1)
        assert caught.value.exit_code == 3
    assert not (tmp_path / "work").exists()


def test_partial_and_empty_extractions(tmp_path: Path) -> None:
    old = _image(tmp_path / "old.bin", OLD_TREE)
    partial = _image(tmp_path / "partial.bin", NEW_TREE, exit=1)
    data = _fetch(tmp_path, old, partial)
    assert data["old"]["complete"] and not data["new"]["complete"]
    assert len(data["files"]) == 3

    empty = _image(tmp_path / "empty.bin", None)
    with pytest.raises(
        PatchLensError, match="found nothing to unpack in empty.bin"
    ) as caught:
        _fetch(tmp_path, old, empty)
    assert caught.value.exit_code == 2


def test_input_and_argument_errors(tmp_path: Path) -> None:
    old = _image(tmp_path / "old.bin", OLD_TREE)
    new = _image(tmp_path / "new.bin", NEW_TREE)
    for old_value, options, message, code in (
        (tmp_path / "missing.bin", {}, "is not a file", 2),
        (old, {"old_sha256": "0" * 64}, "does not match", 2),
        (old, {"new_sha256": "xyz"}, "SHA-256 digest", 1),
        ("http://fw.example.test/a.bin", {}, "must use https", 1),
    ):
        with pytest.raises(PatchLensError, match=message) as caught:
            _fetch(tmp_path, old_value, new, **options)
        assert caught.value.exit_code == code

    (tmp_path / "work/new").mkdir(parents=True)
    (tmp_path / "work/new/notes.txt").write_text("mine", encoding="utf-8")
    with pytest.raises(PatchLensError, match="was not written by patchlens fetch"):
        _fetch(tmp_path, old, new)
    assert (tmp_path / "work/new/notes.txt").read_text(encoding="utf-8") == "mine"
    shutil.rmtree(tmp_path / "work/new")
    # A finished fetch replaces its own earlier output.
    _fetch(tmp_path, old, new)
    data = _fetch(tmp_path, new, old)
    assert [item["status"] for item in data["files"]] == ["changed", "removed", "added"]


def test_cli_lists_changed_elf_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = _image(tmp_path / "old.bin", OLD_TREE)
    new = _image(tmp_path / "new.bin", NEW_TREE, exit=1)
    monkeypatch.setenv(UNBLOB_ENV, shlex.join(_unblob(tmp_path)))
    command = [
        "--cache-dir",
        str(tmp_path / "cache"),
        "fetch",
        "firmware",
        "--old",
        str(old),
        "--new",
        str(new),
        "-o",
        str(tmp_path / "work"),
    ]
    runner = CliRunner()
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    manifest = (tmp_path / "work/fetch.json").resolve()
    assert result.stdout.strip() == str(manifest)
    assert "unblob reported errors for new.bin" in result.stderr
    assert "Changed ELF files: 3" in result.stderr
    assert f"changed\t{FS}/bin/httpd" in result.stderr

    result = runner.invoke(app, ["--lang", "zh-CN", *command, "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    Draft202012Validator(SCHEMA).validate(payload)
    assert payload["manifest"] == str(manifest)
    assert "变化的 ELF 文件：3" in result.stderr
    assert f"新增\t{FS}/bin/updated" in result.stderr

    result = runner.invoke(app, ["-q", *command])
    assert result.exit_code == 0 and result.stderr == ""

    result = runner.invoke(app, [*command, "--unblob", str(tmp_path / "missing")])
    assert result.exit_code == 3
    result = runner.invoke(app, [*command, "--old-sha256", "nope"])
    assert result.exit_code == 1


@pytest.mark.unblob
def test_real_unblob_lists_changed_elf_files_in_squashfs_images(
    tmp_path: Path,
) -> None:
    """The committed images hold SquashFS 4 file systems at different offsets."""
    data = fetch_firmware(
        FIRMWARE / "fw-v1.bin",
        FIRMWARE / "fw-v2.bin",
        tmp_path / "work",
        cache_dir=tmp_path / "cache",
    )
    Draft202012Validator(SCHEMA).validate(data.data)
    assert [(item["path"], item["status"]) for item in data.data["files"]] == [
        (f"{FS}/bin/httpd", "changed"),
        (f"{FS}/bin/updated", "added"),
        (f"{FS}/lib/libold.so", "removed"),
    ]
    # bin/same, lib/libcfg.so.1 and etc/motd are unchanged; etc/version and the
    # vendor header changed.
    assert data.data["summary"] == {
        "unchanged": 3,
        "changed": 3,
        "added": 1,
        "removed": 1,
    }
    for side in ("old", "new"):
        assert (tmp_path / "work" / side / FS / "lib/libcfg.so.1").is_file()
