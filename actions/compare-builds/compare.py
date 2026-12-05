"""Compare two workspace builds using a preloaded PatchLens container."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

_SQLITE = b"SQLite format 3\0"
_SESSION = "/work/comparison.pldb"
_DIGEST = r"[0-9a-f]{64}"


def _setting(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value.strip() or any(character in value for character in "\r\n\0"):
        raise ValueError(f"Missing or invalid {name}")
    return value


def _workspace_path(workspace: Path, value: str, *, output: bool = False) -> Path:
    candidate = workspace / value
    if output and candidate.is_symlink():
        raise ValueError("Output must not be a symbolic link")
    path = candidate.resolve(strict=not output)
    if not path.is_relative_to(workspace):
        raise ValueError("Inputs and output must stay inside GITHUB_WORKSPACE")
    if output:
        if path.exists():
            raise ValueError("Output already exists")
    elif not path.is_file():
        raise ValueError("Inputs must be regular files")
    return path


def _kind(path: Path) -> str:
    with path.open("rb") as input_file:
        header = input_file.read(16)
        if path.suffix.lower() == ".plx" and header == _SQLITE:
            return ".plx"
        if header.startswith(b"\x7fELF"):
            return ".elf"
        if header.startswith(b"MZ"):
            input_file.seek(0x3C)
            offset = input_file.read(4)
            if len(offset) == 4:
                input_file.seek(int.from_bytes(offset, "little"))
                if input_file.read(4) == b"PE\0\0":
                    return ".exe"
    raise ValueError("Inputs must be ELF, PE, or PLX files")


def _docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _image_id(image: str) -> str:
    identity = _docker(
        "image", "inspect", "--format", "{{.Id}} {{.Os}}/{{.Architecture}}", "--", image
    )
    match = re.fullmatch(rf"(sha256:{_DIGEST}) linux/amd64", identity)
    if match is None:
        raise ValueError("Expected a preloaded PatchLens linux/amd64 image")
    return match[1]


def compare(env: Mapping[str, str]) -> str:
    workspace = Path(_setting(env, "GITHUB_WORKSPACE")).resolve(strict=True)
    old = _workspace_path(workspace, _setting(env, "PATCHLENS_ACTION_OLD"))
    new = _workspace_path(workspace, _setting(env, "PATCHLENS_ACTION_NEW"))
    output = _workspace_path(
        workspace, _setting(env, "PATCHLENS_ACTION_OUTPUT"), output=True
    )
    relative_output = output.relative_to(workspace).as_posix()
    if any(character in relative_output for character in "\r\n"):
        raise ValueError("Resolved output path contains a line break")
    names = ("old" + _kind(old), "new" + _kind(new))
    image = _image_id(_setting(env, "PATCHLENS_ACTION_IMAGE"))

    output.parent.mkdir(parents=True, exist_ok=True)
    # Keep staging on the output filesystem for an atomic no-clobber publish.
    with tempfile.TemporaryDirectory(
        prefix=".patchlens-compare-", dir=output.parent
    ) as work:
        scratch = Path(work)
        inputs = scratch / "inputs"
        inputs.mkdir()
        inputs.chmod(0o755)
        for source, name in zip((old, new), names, strict=True):
            target = inputs / name
            shutil.copyfile(source, target)
            target.chmod(0o644)

        container = _docker(
            "create",
            "--network",
            "none",
            "--pull",
            "never",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges=true",
            image,
            "diff",
            "/work/inputs/" + names[0],
            "/work/inputs/" + names[1],
            "--symbols",
            "none",
            "--out",
            _SESSION,
        )
        if re.fullmatch(_DIGEST, container) is None:
            raise ValueError("Docker returned an invalid container ID")
        staged = scratch / "comparison.pldb"
        try:
            _docker("cp", str(inputs), f"{container}:/work/inputs")
            _docker("start", "--attach", container)
            _docker("cp", f"{container}:{_SESSION}", str(staged))
        finally:
            _docker("rm", "--force", container)

        if staged.is_symlink() or not staged.is_file():
            raise ValueError("Expected a regular PLDB from the container")
        with staged.open("rb") as result:
            if result.read(16) != _SQLITE:
                raise ValueError("Container did not produce a PLDB")
        os.link(staged, output)
    return relative_output


def main() -> int:
    try:
        outputs = Path(_setting(os.environ, "GITHUB_OUTPUT"))
        with outputs.open("a", encoding="utf-8") as output:
            session = compare(os.environ)
            output.write(f"session={session}\n")
    except subprocess.CalledProcessError as error:
        detail = " ".join(
            (error.stderr or error.stdout or str(error)).splitlines()
        ).strip()
        print(f"Comparison failed / 对比失败: {detail}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Comparison failed / 对比失败: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
