from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TAG_PUSH = {("github.event_name", "'push'"), ("github.ref_type", "'tag'")}


@pytest.fixture
def workflow() -> dict[str, Any]:
    path = ROOT / ".github/workflows/release.yml"
    # BaseLoader preserves the GitHub Actions key `on` as a string.
    result = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    assert isinstance(result, dict)
    return result


def _assert_tag_push(condition: str) -> None:
    expression = condition.strip().removeprefix("${{").removesuffix("}}")
    clauses = {
        tuple(part.strip() for part in term.split("==", 1))
        for term in expression.split("&&")
    }
    assert clauses == TAG_PUSH


def _actions(job: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [step for step in job["steps"] if step.get("uses", "").split("@")[0] == name]


def _script(job: dict[str, Any]) -> str:
    return "\n".join(step.get("run", "") for step in job["steps"])


def _artifacts(jobs: dict[str, Any]) -> dict[str, str]:
    platforms = jobs["wheels"]["strategy"]["matrix"]["include"]
    artifacts: dict[str, str] = {}
    for job in jobs.values():
        for step in _actions(job, "actions/upload-artifact"):
            options = step["with"]
            artifact = options["name"]
            if "${{ matrix.platform }}" in artifact:
                names = [
                    artifact.replace("${{ matrix.platform }}", p["platform"])
                    for p in platforms
                ]
            else:
                names = [artifact]
            for name in names:
                assert name not in artifacts, name
                artifacts[name] = options["path"]
    return artifacts


def test_ghcr_publication_requires_a_tag_push(workflow: dict[str, Any]) -> None:
    jobs = workflow["jobs"]
    assert "workflow_dispatch" in workflow["on"]
    (push,) = [
        step
        for step in jobs["docker"]["steps"]
        if "docker image push " in step.get("run", "")
    ]
    _assert_tag_push(push["if"])
    for name in (
        "versions",
        "web",
        "wheels",
        "sdist",
        "plugins",
        "python-sbom",
        "docker",
    ):
        assert not jobs[name].get("if"), f"{name} must run for a rehearsal"
    assert jobs["docker"]["permissions"]["packages"] == "write"


def test_pypi_downloads_only_python_distributions(workflow: dict[str, Any]) -> None:
    jobs = workflow["jobs"]
    publish = jobs["publish"]
    (download,) = _actions(publish, "actions/download-artifact")
    (uploader,) = _actions(publish, "pypa/gh-action-pypi-publish")
    download_options = download["with"]
    assert download_options["path"] == uploader.get("with", {}).get(
        "packages-dir", "dist"
    )
    assert download_options["merge-multiple"] == "true"

    artifacts = _artifacts(jobs)
    wheels = {name for name, path in artifacts.items() if path == "dist/*.whl"}
    sdists = {name for name, path in artifacts.items() if path == "dist/*.tar.gz"}
    selected = {
        name for name in artifacts if fnmatchcase(name, download_options["pattern"])
    }
    assert len(wheels) == 4
    assert len(sdists) == 1
    assert selected == wheels | sdists


def test_github_release_assembles_verified_assets(workflow: dict[str, Any]) -> None:
    jobs = workflow["jobs"]
    assert {"versions", "wheels", "sdist", "plugins", "python-sbom"} <= set(
        jobs["docker"]["needs"]
    )
    assert {"publish", "docker"} <= set(jobs["github-release"]["needs"])
    assert "scripts/package_plugins.py" in _script(jobs["plugins"])
    assert "scripts/extract_wheel_sboms.py" in _script(jobs["wheels"])
    assert "cyclonedx1.5" in _script(jobs["python-sbom"])
    (compare,) = _actions(jobs["docker"], "./actions/compare-builds")
    (scan,) = _actions(jobs["docker"], "anchore/sbom-action")
    assert scan["with"]["image"] == compare["with"]["image"]
    assert scan["with"]["format"] == "spdx-json"

    artifacts = _artifacts(jobs)
    assert artifacts["plugins"].endswith("/*.zip")
    assert artifacts["sbom-python-lock"].endswith(".cdx.json")
    assert scan["with"]["output-file"] in artifacts["sbom-docker"].splitlines()
    wheel_sboms = {name for name in artifacts if name.startswith("sbom-wheel-")}
    assert len(wheel_sboms) == 4

    release = jobs["github-release"]
    downloaded: set[str] = set()
    for step in _actions(release, "actions/download-artifact"):
        options = step["with"]
        assert options["path"] == "release"
        if "pattern" in options:
            downloaded.update(
                name for name in artifacts if fnmatchcase(name, options["pattern"])
            )
        else:
            downloaded.add(options["name"])
    distributions = {
        name
        for name, path in artifacts.items()
        if path in ("dist/*.whl", "dist/*.tar.gz")
    }
    assert downloaded == distributions | wheel_sboms | {
        "plugins",
        "sbom-python-lock",
        "sbom-docker",
    }
    script = _script(release)
    assert "release/patchlens-container.txt" in script
    assert "release/SHA256SUMS" in script
    assert "gh release create" in script
    assert "release/*" in script
