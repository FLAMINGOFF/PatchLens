import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "local_artifact_receipt.py"
SCHEMA = ROOT / "schemas" / "local-artifact-receipt-v1.schema.json"
FIXTURES = ROOT / "testdata" / "fixtures"


def copy_fixture(name: str, destination: Path) -> None:
    content = (FIXTURES / name).read_text(encoding="utf-8")
    destination.write_bytes(content.encode("utf-8"))


def run_receipt(directory: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *arguments],
        cwd=directory,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize("include_symbols", [False, True])
def test_local_receipt_is_deterministic_and_valid(
    tmp_path: Path, include_symbols: bool
) -> None:
    old = tmp_path / "old fixture.bin"
    new = tmp_path / "新版夹具.bin"
    copy_fixture("plx/minimal.sql", old)
    copy_fixture("bench/ghidriff-report.json", new)
    arguments = ["--old", old.name, "--new", new.name]
    old_symbols = new_symbols = None
    if include_symbols:
        old_symbol_file = tmp_path / "old fixture.symbols"
        new_symbol_file = tmp_path / "new fixture.symbols"
        copy_fixture("bench/bindiff-v8.sql", old_symbol_file)
        copy_fixture("plx/minimal.sql", new_symbol_file)
        arguments.extend(
            [
                "--old-symbols",
                old_symbol_file.name,
                "--new-symbols",
                new_symbol_file.name,
            ]
        )
        old_symbols = {
            "path": str(old_symbol_file.resolve()),
            "sha256": "c40224e47912a3e75b3146e17f885e852fdbba9c7bfe47b136e2974784302e6e",
        }
        new_symbols = {
            "path": str(new_symbol_file.resolve()),
            "sha256": "ff9d27dcef6b665ec32c4daf192ec288551ee0f5c1aa766ba378ab56a41d0a06",
        }

    first = run_receipt(tmp_path, *arguments)
    second = run_receipt(tmp_path, *arguments)
    assert first.returncode == second.returncode == 0, (first.stderr, second.stderr)
    assert first.stdout == second.stdout

    receipt = json.loads(first.stdout.decode("utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(receipt)
    assert receipt == {
        "schema": "patchlens.local-artifact-receipt/v1",
        "old": {
            "binary": {
                "path": str(old.resolve()),
                "sha256": "ff9d27dcef6b665ec32c4daf192ec288551ee0f5c1aa766ba378ab56a41d0a06",
            },
            "symbols": old_symbols,
        },
        "new": {
            "binary": {
                "path": str(new.resolve()),
                "sha256": "51183788c23cf9068c72ed3292a579fbfaa1b0649ec205009c7b2ca5749a212e",
            },
            "symbols": new_symbols,
        },
    }


@pytest.mark.parametrize("missing_option", ["--new", "--old-symbols"])
def test_local_receipt_missing_file_has_no_json(
    tmp_path: Path, missing_option: str
) -> None:
    copy_fixture("plx/minimal.sql", tmp_path / "present.bin")
    arguments = {"--old": "present.bin", "--new": "present.bin"}
    arguments[missing_option] = "missing.bin"

    result = run_receipt(
        tmp_path, *(argument for pair in arguments.items() for argument in pair)
    )

    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr
