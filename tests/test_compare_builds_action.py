import runpy
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "actions/compare-builds"
IMAGE = "sha256:" + "1" * 64
CONTAINER = "2" * 64
SESSION = f"{CONTAINER}:/work/comparison.pldb"


def _database(path: Path, schema: str) -> None:
    with closing(sqlite3.connect(path)) as database, database:
        database.executescript((ROOT / "schemas" / schema).read_text("utf-8"))
        if schema == "plx-v1.sql":
            database.executescript(
                (ROOT / "testdata/fixtures/plx/minimal.sql").read_text("utf-8")
            )


def _run_action() -> int:
    code = runpy.run_path(str(ACTION / "compare.py"))["main"]()
    assert isinstance(code, int)
    return code


class Docker:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.staged: dict[str, bytes] = {}
        self.platform = "linux/amd64"
        self.fail = False
        self.race: Path | None = None

    def __call__(
        self, argv: list[str], *, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        assert capture_output and text and check
        assert argv[0] == "docker"
        args = argv[1:]
        self.calls.append(args)
        match args:
            case ["image", "inspect", "--format", _, "--", "patchlens:loaded"]:
                return subprocess.CompletedProcess(
                    argv, 0, f"{IMAGE} {self.platform}\n", ""
                )
            case ["create", *_]:
                return subprocess.CompletedProcess(argv, 0, f"{CONTAINER}\n", "")
            case ["cp", source, destination] if (
                destination == f"{CONTAINER}:/work/inputs"
            ):
                self.staged = {
                    entry.name: entry.read_bytes() for entry in Path(source).iterdir()
                }
            case ["start", "--attach", ident] if ident == CONTAINER:
                if self.fail:
                    raise subprocess.CalledProcessError(
                        3, argv, stderr="Synthetic comparison failed"
                    )
                if self.race is not None:
                    self.race.write_bytes(b"concurrent writer")
            case ["cp", source, destination] if source == SESSION:
                _database(Path(destination), "pldb-v1.sql")
            case ["rm", "--force", ident] if ident == CONTAINER:
                pass
            case _:
                pytest.fail(f"Unexpected Docker command: {argv}")
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "work tree"
    root.mkdir()
    _database(root / "old one.plx", "plx-v1.sql")
    _database(root / "new two.plx", "plx-v1.sql")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(root))
    monkeypatch.setenv("GITHUB_OUTPUT", str(root / "github outputs.txt"))
    monkeypatch.setenv("PATCHLENS_ACTION_OLD", "old one.plx")
    monkeypatch.setenv("PATCHLENS_ACTION_NEW", str(root / "new two.plx"))
    monkeypatch.setenv("PATCHLENS_ACTION_OUTPUT", "comparison results/result.pldb")
    monkeypatch.setenv("PATCHLENS_ACTION_IMAGE", "patchlens:loaded")
    return root


@pytest.fixture
def docker(monkeypatch: pytest.MonkeyPatch) -> Docker:
    runner = Docker()
    monkeypatch.setattr(subprocess, "run", runner)
    return runner


def test_composite_action_maps_inputs_without_shell_interpolation() -> None:
    action = yaml.safe_load((ACTION / "action.yml").read_text("utf-8"))
    assert set(action["inputs"]) == {"old", "new", "image", "output"}
    assert all(action["inputs"][name]["required"] for name in ("old", "new", "image"))
    assert action["inputs"]["output"]["default"] == "patchlens-comparison.pldb"
    assert (
        action["outputs"]["session"]["value"] == "${{ steps.compare.outputs.session }}"
    )
    assert action["runs"]["using"] == "composite"
    [step] = action["runs"]["steps"]
    assert step["id"] == "compare"
    assert step["run"] == 'python3 "$GITHUB_ACTION_PATH/compare.py"'
    assert step["env"] == {
        f"PATCHLENS_ACTION_{name.upper()}": f"${{{{ inputs.{name} }}}}"
        for name in action["inputs"]
    }


def test_compares_only_staged_workflow_inputs(workspace: Path, docker: Docker) -> None:
    assert _run_action() == 0
    assert docker.staged == {
        "old.plx": (workspace / "old one.plx").read_bytes(),
        "new.plx": (workspace / "new two.plx").read_bytes(),
    }
    assert docker.calls[1] == [
        "create",
        "--network",
        "none",
        "--pull",
        "never",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges=true",
        IMAGE,
        "diff",
        "/work/inputs/old.plx",
        "/work/inputs/new.plx",
        "--symbols",
        "none",
        "--out",
        "/work/comparison.pldb",
    ]
    assert docker.calls[-1] == ["rm", "--force", CONTAINER]
    result = workspace / "comparison results/result.pldb"
    assert result.is_file()
    assert (workspace / "github outputs.txt").read_text("utf-8") == (
        "session=comparison results/result.pldb\n"
    )
    assert list(result.parent.iterdir()) == [result]


def test_stages_only_build_binary_inputs(
    workspace: Path, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    elf = b"\x7fELF" + bytes(60)
    pe = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0"
    for side, content in [("old", elf), ("new", pe)]:
        artifact = f"{side} build; $(echo ignored).bin"
        (workspace / artifact).write_bytes(content)
        monkeypatch.setenv(f"PATCHLENS_ACTION_{side.upper()}", artifact)
    assert _run_action() == 0
    assert docker.staged == {"old.elf": elf, "new.exe": pe}
    assert "/work/inputs/old.elf" in docker.calls[1]
    assert "/work/inputs/new.exe" in docker.calls[1]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("OLD", ".."),
        ("OLD", "."),
        ("OLD", "missing.plx"),
        ("OUTPUT", "../outside.pldb"),
        ("OUTPUT", "old one.plx"),
        ("OUTPUT", "ignored\nsession=other.pldb"),
    ],
)
def test_rejects_invalid_workspace_paths_before_docker(
    workspace: Path,
    docker: Docker,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
    value: str,
) -> None:
    monkeypatch.setenv(f"PATCHLENS_ACTION_{key}", value)
    assert _run_action() == 1
    assert not docker.calls
    assert not (workspace.parent / "outside.pldb").exists()
    assert (workspace / "github outputs.txt").read_text("utf-8") == ""


@pytest.mark.skipif(sys.platform == "win32", reason="The composite runs on Linux")
def test_rejects_external_input_and_output_symlinks(
    workspace: Path, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    external = workspace.parent / "other.plx"
    _database(external, "plx-v1.sql")
    (workspace / "link.plx").symlink_to(external)
    monkeypatch.setenv("PATCHLENS_ACTION_OLD", "link.plx")
    assert _run_action() == 1

    monkeypatch.setenv("PATCHLENS_ACTION_OLD", "old one.plx")
    (workspace / "linked.pldb").symlink_to(workspace / "new result.pldb")
    monkeypatch.setenv("PATCHLENS_ACTION_OUTPUT", "linked.pldb")
    assert _run_action() == 1
    assert not docker.calls


def test_rejects_an_existing_output_alias(
    workspace: Path, docker: Docker, monkeypatch: pytest.MonkeyPatch
) -> None:
    alias = workspace / "alias.pldb"
    alias.hardlink_to(workspace / "old one.plx")
    monkeypatch.setenv("PATCHLENS_ACTION_OUTPUT", alias.name)
    assert _run_action() == 1
    assert alias.samefile(workspace / "old one.plx")
    assert not docker.calls


def test_requires_preloaded_image_for_supported_platform(
    docker: Docker, workspace: Path
) -> None:
    docker.platform = "linux/arm64"
    assert _run_action() == 1
    assert len(docker.calls) == 1
    assert (workspace / "github outputs.txt").read_text("utf-8") == ""


def test_failed_comparison_leaves_no_output(
    workspace: Path, docker: Docker, capsys: pytest.CaptureFixture[str]
) -> None:
    docker.fail = True
    assert _run_action() == 1
    assert "Synthetic comparison failed" in capsys.readouterr().err
    assert docker.calls[-1] == ["rm", "--force", CONTAINER]
    assert list((workspace / "comparison results").iterdir()) == []
    assert (workspace / "github outputs.txt").read_text("utf-8") == ""


def test_does_not_overwrite_an_output_created_during_comparison(
    workspace: Path, docker: Docker
) -> None:
    result = workspace / "comparison results/result.pldb"
    docker.race = result
    assert _run_action() == 1
    assert result.read_bytes() == b"concurrent writer"
    assert (workspace / "github outputs.txt").read_text("utf-8") == ""
