import re
from pathlib import Path

import pytest
import yaml

from scripts import check_release

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("python", "cargo"),
    [
        ("0.1.0", "0.1.0"),
        ("0.1.0a1", "0.1.0-alpha.1"),
        ("1.2.3b4", "1.2.3-beta.4"),
        ("2.0.0rc10", "2.0.0-rc.10"),
    ],
)
def test_python_versions_map_to_cargo_versions(python: str, cargo: str) -> None:
    assert check_release.cargo_version(python) == cargo
    assert check_release.check(python, cargo, f"v{python}") is (python != cargo)


@pytest.mark.parametrize(
    ("version", "message"),
    [
        ("0.1", "must be X.Y.Z"),
        ("0.1.0.dev1", "must be X.Y.Z"),
        ("0.1.0-alpha.1", "must be X.Y.Z"),
        ("0.01.0", "leading zeros"),
        ("0.1.0a01", "leading zeros"),
    ],
)
def test_unsupported_python_versions_are_rejected(version: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        check_release.cargo_version(version)


def test_mismatched_versions_and_tags_are_rejected() -> None:
    with pytest.raises(ValueError, match="expected '0.1.0-alpha.1'"):
        check_release.check("0.1.0a1", "0.1.0")
    with pytest.raises(ValueError, match="expected '0.1.0-alpha.1'"):
        check_release.check("0.1.0a1", "0.1.0-alpha1")
    with pytest.raises(ValueError, match="expected v0.1.0a1"):
        check_release.check("0.1.0a1", "0.1.0-alpha.1", "v0.1.0-alpha.1")
    with pytest.raises(ValueError, match="expected v0.1.0"):
        check_release.check("0.1.0", "0.1.0", "0.1.0")


def test_repository_versions_agree(capsys: pytest.CaptureFixture[str]) -> None:
    python, cargo = check_release.read_versions()
    check_release.check(python, cargo)

    assert check_release.main([]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"version={python}",
        f"prerelease={str('-' in cargo).lower()}",
    ]
    assert check_release.main(["--tag", "v0.0.0"]) == 1
    assert "Release check failed / 发布检查未通过" in capsys.readouterr().err


def test_release_workflow_builds_four_platforms_and_publishes_tags() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release.yml").read_text("utf-8")
    )
    assert set(workflow[True]) == {"push", "workflow_dispatch"}
    assert workflow[True]["push"] == {"tags": ["v*"]}
    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]

    platforms = {
        entry["platform"]: entry
        for entry in jobs["wheels"]["strategy"]["matrix"]["include"]
    }
    assert {name: entry["target"] for name, entry in platforms.items()} == {
        "linux-x86_64": "x86_64-unknown-linux-gnu",
        "linux-aarch64": "aarch64-unknown-linux-gnu",
        "macos-arm64": "aarch64-apple-darwin",
        "windows-x64": "x86_64-pc-windows-msvc",
    }
    assert platforms["linux-aarch64"]["os"] == "ubuntu-24.04-arm"
    assert {entry.get("manylinux") for entry in platforms.values()} == {"2_28", None}
    build = next(
        step
        for step in jobs["wheels"]["steps"]
        if "maturin-action" in step.get("uses", "")
    )
    constraint = re.search(
        r'build-constraint-dependencies = \["maturin==([^"]+)"\]',
        (ROOT / "pyproject.toml").read_text("utf-8"),
    )
    assert constraint is not None
    assert build["with"]["maturin-version"] == constraint.group(1)
    assert "--locked" in build["with"]["args"]
    sdist = next(
        step
        for step in jobs["sdist"]["steps"]
        if "maturin-action" in step.get("uses", "")
    )
    assert sdist["with"]["command"] == "sdist"
    wheel_smoke = "\n".join(step.get("run", "") for step in jobs["wheels"]["steps"])
    assert "-m venv" in wheel_smoke and "-m pip install" in wheel_smoke
    assert "testdata/synth/release_pair.py --smoke" in wheel_smoke

    for name in ("publish", "github-release"):
        assert (
            jobs[name]["if"]
            == "github.event_name == 'push' && github.ref_type == 'tag'"
        )
    assert jobs["publish"]["environment"]["name"] == "pypi"
    assert jobs["publish"]["permissions"] == {"id-token": "write"}
    assert {"versions", "wheels", "sdist", "docker"} <= set(jobs["publish"]["needs"])
    assert jobs["github-release"]["permissions"] == {"contents": "write"}
    steps = "\n".join(str(step.get("run", "")) for step in jobs["versions"]["steps"])
    assert "scripts/check_release.py" in steps


def test_docs_site_publishes_existing_files_and_deploys_when_enabled() -> None:
    pages = dict(
        re.findall(
            r'^\s*"([^"]+)": "([^"]+)",$',
            (ROOT / "site/pages.mjs").read_text("utf-8"),
            re.MULTILINE,
        )
    )
    assert pages["index.md"] == "README.md"
    assert pages["zh/index.md"] == "README.zh-CN.md"
    for source in pages.values():
        assert (ROOT / source).is_file(), source

    workflow = yaml.safe_load((ROOT / ".github/workflows/docs.yml").read_text("utf-8"))
    assert {"pull_request", "push", "workflow_run", "workflow_dispatch"} == set(
        workflow[True]
    )
    assert workflow[True]["workflow_run"]["workflows"] == ["Nightly benchmark"]
    nightly = yaml.safe_load(
        (ROOT / ".github/workflows/nightly.yml").read_text("utf-8")
    )
    assert nightly["name"] == "Nightly benchmark"
    deploy = workflow["jobs"]["deploy"]
    assert deploy["if"] == (
        "github.event_name != 'pull_request' && vars.PATCHLENS_DOCS_SITE == 'true'"
    )
    assert deploy["permissions"] == {"pages": "write", "id-token": "write"}
    assert deploy["environment"]["name"] == "github-pages"
    steps = "\n".join(
        str(step.get("run", "")) for step in workflow["jobs"]["build"]["steps"]
    )
    assert "bench-results" in steps
    assert (ROOT / "site/no-results.html").is_file()
