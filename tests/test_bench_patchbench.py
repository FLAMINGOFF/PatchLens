import gzip
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import pytest
from patchlens.bench import patchbench
from patchlens.cli import app
from patchlens.fetch import SYMBOL_SERVER, FetchError, pe, winbindex
from typer.testing import CliRunner

from tests.test_fetch_windows import Replay, _msf, _pe

ROOT = Path(__file__).resolve().parents[1]
DRAFT = ROOT / "bench" / "manifests" / "patchbench-v0.yaml"
MIRROR = f"{winbindex.SOURCES[1]}/fixture.sys.json.gz"


def _world() -> tuple[dict[str, bytes], dict[str, bytes]]:
    images = {
        "old": _pe(0x1111, 0x86000, "fixture.pdb", uuid.UUID(int=1), 1),
        "new": _pe(0x2222, 0x86000, "fixture.pdb", uuid.UUID(int=2), 1),
    }
    responses: dict[str, bytes] = {}
    index: dict[str, Any] = {}
    for side, image_bytes in images.items():
        image = pe.parse(image_bytes)
        digest = hashlib.sha256(image_bytes).hexdigest()
        index[digest] = {
            "fileInfo": {
                "machineType": 0x8664,
                "timestamp": image.timestamp,
                "virtualSize": image.size_of_image,
            }
        }
        key = f"{image.timestamp:08X}{image.size_of_image:x}"
        responses[f"{SYMBOL_SERVER}/fixture.sys/{key}/fixture.sys"] = image_bytes
        assert image.pdb is not None
        responses[f"{SYMBOL_SERVER}/fixture.pdb/{image.pdb.key}/fixture.pdb"] = _msf(
            side
        )
    responses[MIRROR] = gzip.compress(json.dumps(index).encode())
    return responses, images


def _manifest(tmp_path: Path, images: dict[str, bytes], **truth: Any) -> Path:
    digests = {side: hashlib.sha256(body).hexdigest() for side, body in images.items()}
    labeled = truth.get("labeled_by", ["Review A", "Review B"])
    text = f"""schema_version: 0
samples:
  - id: CVE-2099-0001
    platform: windows
    component: fixture.sys
    arch: x64
    os: Synthetic Windows
    old: {{kb: KB1, version: "1.0", sha256: {digests["old"].upper()}}}
    new: {{kb: KB2, version: "1.1", sha256: {digests["new"]}}}
    truth:
      fixed_functions: [FixtureWork]
      sources: ["https://example.invalid/fixture"]
      labeled_by: {json.dumps(labeled)}
    negative: false
  - id: control-linux
    platform: linux
    component: fixture
    arch: aarch64
    old: {{version: "1.0", sha256: {"e" * 64}}}
    new: {{version: "1.1", sha256: {"d" * 64}}}
    truth: null
    negative: true
"""
    path = tmp_path / "manifest.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_draft_manifest_loads_and_reports_unreviewed_truth() -> None:
    samples = patchbench.load_manifest(DRAFT)
    positives = [sample for sample in samples if not sample.negative]
    assert len(samples) >= 30
    assert sum(sample.negative for sample in samples) >= 5
    assert sum(sample.platform == "windows" for sample in positives) >= 20
    # The draft keeps placeholder reviewers until two people confirm the truth.
    assert not any(sample.reviewed for sample in positives)


def test_fetch_downloads_verifies_and_reuses_cache(tmp_path: Path) -> None:
    responses, images = _world()
    manifest = _manifest(tmp_path, images)
    samples = patchbench.load_manifest(manifest)
    replay = Replay(responses)
    cache = tmp_path / "cache"

    outcomes = patchbench.fetch_samples(samples, cache, transport=replay)
    assert [(item.id, item.status) for item in outcomes] == [
        ("CVE-2099-0001", "fetched"),
        ("control-linux", "skipped"),
    ]
    root = patchbench.store_root(cache)
    case = patchbench.case_dir(root, "CVE-2099-0001")
    for side, body in images.items():
        digest = hashlib.sha256(body).hexdigest()
        assert patchbench.object_path(root, digest).read_bytes() == body
        assert (case / side / "fixture.sys").read_bytes() == body
        assert (case / side / "fixture.pdb").read_bytes() == _msf(side)
    record = json.loads((case / "fetch.json").read_text(encoding="utf-8"))
    assert record["schema"] == patchbench.FETCH_SCHEMA
    assert record["new"]["pdb"]["path"] == "new/fixture.pdb"

    calls = len(replay.calls)
    again = patchbench.fetch_samples(samples, cache, transport=replay)
    assert again[0].status == "cached"
    assert len(replay.calls) == calls


def test_fetch_rejects_a_download_with_the_wrong_hash(tmp_path: Path) -> None:
    responses, images = _world()
    manifest = _manifest(tmp_path, images)
    image = pe.parse(images["new"])
    key = f"{image.timestamp:08X}{image.size_of_image:x}"
    responses[f"{SYMBOL_SERVER}/fixture.sys/{key}/fixture.sys"] = images["old"]
    outcomes = patchbench.fetch_samples(
        patchbench.load_manifest(manifest),
        tmp_path / "cache",
        transport=Replay(responses),
    )
    assert outcomes[0].status == "failed"
    assert "does not match" in outcomes[0].detail


def test_fetch_cli_exits_4_when_the_network_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, images = _world()
    manifest = _manifest(tmp_path, images)
    offline = Replay({MIRROR: FetchError("Could not reach the mirror")})

    def fetch(samples: Any, cache_dir: Path, **kwargs: Any) -> Any:
        return original(samples, cache_dir, transport=offline, **kwargs)

    original = patchbench.fetch_samples
    monkeypatch.setattr(patchbench, "fetch_samples", fetch)
    result = CliRunner().invoke(
        app,
        [
            "--cache-dir",
            str(tmp_path / "cache"),
            "bench",
            "fetch",
            str(manifest),
            "--json",
        ],
    )
    assert result.exit_code == 4, result.output
    summary = json.loads(result.stdout)
    assert [item["status"] for item in summary["samples"]] == ["failed", "skipped"]
    assert summary["unreviewed"] == []


def test_resolve_function_matches_plain_and_decorated_names() -> None:
    labels = {
        "Srv2DecompressData": 0x1000,
        "?xxxCreateWindowEx@@YAPEAUtagWND@@XZ": 0x2000,
        "?Process@CBatch@@QEAAJXZ": 0x3000,
        "?Process@COther@@QEAAJXZ": 0x4000,
    }
    assert patchbench.resolve_function("Srv2DecompressData", labels) == {0x1000}
    assert patchbench.resolve_function("xxxCreateWindowEx", labels) == {0x2000}
    assert patchbench.resolve_function("CBatch::Process", labels) == {0x3000}
    assert patchbench.resolve_function("Process", labels) == {0x3000, 0x4000}
    assert patchbench.resolve_function("Missing", labels) == set()


def test_load_pairs_labels_functions_from_pdbs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    responses, images = _world()
    manifest = _manifest(tmp_path, images)
    samples = patchbench.load_manifest(manifest)
    cache = tmp_path / "cache"
    patchbench.fetch_samples(samples, cache, transport=Replay(responses))
    labels = {
        "old": {"FixtureWork": 0x1000, "Helper": 0x1100},
        "new": {"FixtureWork": 0x1200, "Helper": 0x1100, "Added": 0x1300},
    }
    monkeypatch.setattr(
        patchbench,
        "read_label_rvas",
        lambda path, target: labels[path.parent.name],
    )
    windows = patchbench.select(samples, ["CVE-2099-0001"])
    (pair,) = patchbench.load_pairs(windows, cache)
    assert pair.case_id == "CVE-2099-0001"
    assert (pair.target, pair.symbols) == ("pe-x64", "debug")
    assert pair.expected == {(0x1000, 0x1200), (0x1100, 0x1100)}
    assert pair.fixed_new == {0x1200}

    with pytest.raises(ValueError, match="only Windows"):
        patchbench.load_pairs(samples, cache)


def test_load_pairs_requires_reviewed_truth_unless_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    responses, images = _world()
    manifest = _manifest(
        tmp_path, images, labeled_by=["draft:claude", "pending:human-reviewer"]
    )
    samples = patchbench.select(patchbench.load_manifest(manifest), ["CVE-2099-0001"])
    cache = tmp_path / "cache"
    with pytest.raises(ValueError, match="not reviewed"):
        patchbench.load_pairs(samples, cache)
    with pytest.raises(ValueError, match="bench fetch"):
        patchbench.load_pairs(samples, cache, allow_unreviewed=True)
    patchbench.fetch_samples(samples, cache, transport=Replay(responses))
    monkeypatch.setattr(
        patchbench, "read_label_rvas", lambda path, target: {"FixtureWork": 0x10}
    )
    assert patchbench.load_pairs(samples, cache, allow_unreviewed=True)[
        0
    ].fixed_new == {0x10}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (("CVE-2099-0001", "CVE-99"), "must look like"),
        (("platform: windows", "platform: macos"), "platform"),
        (("kb: KB1, ", ""), "KB number"),
        (("[FixtureWork]", "[]"), "fixed functions"),
    ],
)
def test_manifest_reader_rejects_bad_entries(
    tmp_path: Path, change: tuple[str, str], message: str
) -> None:
    _, images = _world()
    manifest = _manifest(tmp_path, images)
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(*change, 1), encoding="utf-8"
    )
    with pytest.raises(patchbench.ManifestError, match=message):
        patchbench.load_manifest(manifest)


def test_validator_counts_placeholder_reviewers(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from scripts import check_patchbench

    assert check_patchbench.main([str(DRAFT)]) == 0
    assert "Ground truth not yet reviewed by two people" in capsys.readouterr().out


def test_manifest_accepts_release_image_as_old_build(tmp_path: Path) -> None:
    _, images = _world()
    manifest = _manifest(tmp_path, images)
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("kb: KB1,", "kb: BASE,", 1),
        encoding="utf-8",
    )
    assert patchbench.load_manifest(manifest)[0].old.kb == "BASE"
