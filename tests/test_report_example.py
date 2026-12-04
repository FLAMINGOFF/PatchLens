import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN = ROOT / "docs/design/patchlens-design.md"


@pytest.mark.ghidra
def test_unchanged_python_api_example_emits_a_report(tmp_path: Path) -> None:
    corpus = Path(os.environ.get("PATCHLENS_SYNTH_DIR", ROOT / "testdata/synth/out"))
    target = corpus / "added-length-check" / "elf-x86_64-gcc"
    for side in ("old", "new"):
        binary = target / side / "debug/sample.so"
        assert binary.is_file(), "Build the inputs with `just synth`"
        shutil.copyfile(binary, tmp_path / f"{side}.sys")

    _, opening, remainder = DESIGN.read_text(encoding="utf-8").partition(
        "\nPython API\n"
    )
    example, closing, _ = remainder.partition("\n插件接口\n")
    assert opening and closing and example.strip()
    config = tmp_path / "example.toml"
    config.write_text("", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-c", example],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATCHLENS_CONFIG": str(config),
            "PATCHLENS_CACHE_DIR": str(tmp_path / "cache"),
            "PYTHONIOENCODING": "utf-8",
        },
        check=False,
        capture_output=True,
        encoding="utf-8",
        timeout=180,
    )

    assert result.returncode == 0, result.stderr
    assert re.search(r"^\d+\.\d{2}\s+patchlens_case\b", result.stdout, re.MULTILINE)
    assert re.search(
        r"^\+\s*if\s*\(\w+\s*<\s*(?:0x21|33)\s*\)", result.stdout, re.MULTILINE
    )
    report = (tmp_path / "top1.html").read_text(encoding="utf-8")
    assert "<html" in report.lower()
    assert "patchlens_case" in report
