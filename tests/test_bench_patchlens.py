import json
from pathlib import Path
from typing import Any

import pytest
from patchlens.backends.base import BackendError
from patchlens.bench import patchlens as benchmark
from patchlens.bench.metrics import Match, Metrics
from patchlens.bench.synth import SyntheticPair
from patchlens.config import Settings, resolve_settings
from patchlens.plx import create_plx

from scripts.fit_weights import read_features

_FIXTURE = Path(__file__).resolve().parents[1] / "testdata/fixtures/plx/minimal.sql"


def test_patchlens_uses_triage_order_and_shared_label_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pair = SyntheticPair(
        "sample",
        "elf-x86_64-gcc",
        "stripped",
        tmp_path / "old.so",
        tmp_path / "new.so",
        {10, 20, 30},
        {11, 22, 33},
        {(10, 11), (20, 22), (30, 33)},
        {33},
    )
    cache = tmp_path / "cache"
    settings = resolve_settings(
        config={}, cache_dir=cache, symbols=tmp_path / "local-symbols"
    )
    outputs: list[Path] = []

    def run(
        old: Path,
        new: Path,
        output: Path,
        settings: Settings,
        timeout_s: float,
        *,
        features: bool = False,
        llm: object = None,
    ) -> benchmark._Observation:
        assert (old, new) == (pair.old, pair.new)
        assert not features and llm is None
        assert settings.cache_dir == cache
        assert settings.symbols == "none"
        assert settings.analysis_timeout_s == 2
        assert timeout_s == 1.2
        output.parent.mkdir()
        output.write_text("temporary session", encoding="utf-8")
        outputs.append(output)
        return benchmark._Observation(
            [
                Match(10, 11, 0.1),
                Match(20, 22, 0.7),
                Match(30, 999, 0.2),
                Match(800, 900, 0.0),
            ],
            [(800, 900), (20, None), (20, 22), (30, 22), (700, 33)],
        )

    monkeypatch.setattr(benchmark, "_run", run)
    (result,) = benchmark.run_patchlens([pair], timeout_s=1.2, settings=settings)
    assert result.case_id == "sample"
    assert result.symbols == "stripped"
    assert result.metrics == Metrics(2 / 3, False, True, True, 0.25)
    assert result.elapsed_seconds >= 0.0
    assert len(outputs) == 1 and not outputs[0].parent.exists()


@pytest.fixture
def native_pair(tmp_path: Path) -> SyntheticPair:
    old, new = (tmp_path / f"{side}.plx" for side in ("old", "new"))
    for path, immediate in ((old, 1), (new, 2)):
        with create_plx(path) as db:
            db.executescript("BEGIN;\n" + _FIXTURE.read_text(encoding="utf-8"))
            db.execute("UPDATE function SET name_source = 'dwarf'")
            db.execute(
                """UPDATE insn SET bytes = ?, operands = ?, norm = ?
                   WHERE block_id = 2 AND idx = 0""",
                (
                    bytes((0xB8, immediate, 0, 0, 0)),
                    f"eax, {immediate}",
                    f"mov eax {immediate}",
                ),
            )
    addresses = {0, 4, 16}
    return SyntheticPair(
        "sample",
        "elf-x86_64-gcc",
        "debug",
        old,
        new,
        addresses,
        addresses,
        {(rva, rva) for rva in addresses},
        {4},
    )


def test_patchlens_executes_actual_native_diff_and_triage(
    native_pair: SyntheticPair, tmp_path: Path
) -> None:
    settings = resolve_settings(config={}, cache_dir=tmp_path / "cache")
    first, second = benchmark.run_patchlens(
        [native_pair, native_pair], timeout_s=15.0, settings=settings
    )
    assert first.metrics == second.metrics == Metrics(1.0, True, True, True, 1.0)
    assert first.target == second.target == native_pair.target


def test_patchlens_collects_labeled_fitting_rows(
    native_pair: SyntheticPair, tmp_path: Path
) -> None:
    settings = resolve_settings(config={}, cache_dir=tmp_path / "cache")
    rows: list[dict[str, Any]] = []
    (result,) = benchmark.run_patchlens(
        [native_pair], timeout_s=15.0, settings=settings, features=rows
    )
    assert result.metrics == Metrics(1.0, True, True, True, 1.0)
    source = {"case": "sample", "target": "elf-x86_64-gcc", "symbols": "debug"}
    candidates = [row for row in rows if row["kind"] == "candidate"]
    matches = [row for row in rows if row["kind"] == "match"]
    assert [(row["old_rva"], row["new_rva"], row["label"]) for row in candidates] == [
        (4, 4, True)
    ]
    (changed,) = candidates
    assert changed.items() >= {**source, "rules": 0.0}.items()
    assert set(changed["terms"]) == {"magnitude", "reach", "advisory", "noise"}
    assert 0.0 < changed["terms"]["magnitude"] <= 1.0
    assert changed["terms"]["advisory"] == 0.0
    assert sorted((row["old_rva"], row["new_rva"]) for row in matches) == [
        (0, 0),
        (4, 4),
        (16, 16),
    ]
    for match in matches:
        assert (
            match.items() >= {**source, "label": True, "stage": "anchor_name"}.items()
        )
        assert 0.0 <= match["similarity"] <= 1.0
        assert -1.0 <= match["margin"] <= 1.0
        assert 0.0 <= match["neighbor_agreement"] <= 1.0

    features = tmp_path / "features.jsonl"
    features.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    parsed = read_features([features])
    assert len(parsed.matches) == 3 and len(parsed.rankings) == 1
    assert parsed.cases == ["sample"]


def test_patchlens_reports_a_per_pair_wall_timeout(
    native_pair: SyntheticPair, tmp_path: Path
) -> None:
    settings = resolve_settings(config={}, cache_dir=tmp_path / "cache")
    with pytest.raises(
        BackendError, match=r"sample \(elf-x86_64-gcc, debug\): .*timed out"
    ) as timeout:
        benchmark.run_patchlens([native_pair], timeout_s=0.001, settings=settings)
    assert timeout.value.exit_code == 3


def test_patchlens_requires_a_finite_positive_timeout() -> None:
    with pytest.raises(ValueError, match="finite and positive"):
        benchmark.run_patchlens([], timeout_s=float("inf"))
