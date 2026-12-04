import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SYNTH_DIR = ROOT / "testdata" / "synth" / "out"


@pytest.mark.ghidra
@pytest.mark.network  # A cold Docker build needs to install the prototype tools.
def test_ghidra_and_binexport_prototypes_in_docker(tmp_path: Path) -> None:
    synth_dir = Path(os.environ.get("PATCHLENS_SYNTH_DIR", DEFAULT_SYNTH_DIR))
    assert (synth_dir / "manifest.json").is_file(), "Build the inputs with `just synth`"
    report_path = tmp_path / "report.json"
    subprocess.run(
        [
            sys.executable,
            ROOT / "bench" / "prototypes" / "run_docker.py",
            synth_dir,
            "--output",
            report_path,
        ],
        cwd=ROOT,
        check=True,
    )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 1
    samples = report["samples"]
    assert len(samples) == 4
    assert {(sample["target"], sample["side"]) for sample in samples} == {
        ("elf-x86_64-gcc", "old"),
        ("elf-x86_64-gcc", "new"),
        ("pe-x64", "old"),
        ("pe-x64", "new"),
    }

    for sample in samples:
        assert sample["case_id"] == "added-length-check"
        assert sample["analysis_seconds"] > 0
        ghidra = sample["ghidra"]
        binexport = sample["binexport"]
        assert ghidra["functions"]
        assert ghidra["elapsed_seconds"] > 0
        assert binexport["functions"]
        assert binexport["extraction_seconds"] > 0
        assert binexport["decode_seconds"] > 0
        structure = sample["structure"]
        assert structure["common_entries"] > 0
        assert 0 <= structure["equal_function_ends"] <= structure["common_entries"]
        assert 0 <= structure["equal_block_counts"] <= structure["common_entries"]
        assert structure["ghidra_blocks"] > 0
        assert structure["binexport_blocks"] > 0

        pdb = sample["pdb"]
        if sample["target"] == "elf-x86_64-gcc":
            assert pdb is None
        else:
            assert ghidra["pdb_loaded"] is True
            expected = set(pdb["expected"])
            assert len(expected) == 23
            assert pdb["ghidra_names"]
            assert set(pdb["ghidra_names"]) <= expected
            assert set(pdb["binexport_names"]) <= expected
