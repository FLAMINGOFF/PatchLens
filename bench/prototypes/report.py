"""Measure Ghidra and BinExport on the PatchLens synthetic corpus."""

import argparse
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.prototypes.binexport_probe import measure_binexport
from bench.prototypes.compare import compare_structure
from bench.prototypes.ghidra_probe import analyzed_program, measure_ghidra

CASE = "added-length-check"
TARGETS = {"elf-x86_64-gcc": "sample.so", "pe-x64": "sample.dll"}
PDB_SYMBOLS = [
    "patchlens_case",
    *(f"patchlens_shared_{index:02d}" for index in range(22)),
]


def verified_artifact(corpus: Path, relative: str, hashes: dict[str, str]) -> Path:
    path = corpus / relative
    if relative not in hashes:
        raise ValueError(f"Synthetic manifest has no entry for {relative}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != hashes[relative]:
        raise ValueError(f"Synthetic manifest hash mismatch for {relative}")
    return path


def record_samples(corpus: Path, scratch: Path) -> list[dict[str, object]]:
    manifest = json.loads((corpus / "manifest.json").read_text(encoding="utf-8"))
    if manifest["schema_version"] != 1:
        raise ValueError("Unsupported synthetic manifest version")
    hashes = {entry["path"]: entry["sha256"] for entry in manifest["artifacts"]}
    samples: list[dict[str, object]] = []
    for target, binary_name in TARGETS.items():
        for side in ("old", "new"):
            directory = f"{CASE}/{target}/{side}/debug"
            binary = verified_artifact(corpus, f"{directory}/{binary_name}", hashes)
            pdb = (
                verified_artifact(corpus, f"{directory}/sample.pdb", hashes)
                if target == "pe-x64"
                else None
            )
            work = scratch / target / side
            work.mkdir(parents=True)
            symbols = PDB_SYMBOLS if pdb else []
            with analyzed_program(binary, pdb, work) as (program, analysis_seconds):
                ghidra = measure_ghidra(program, symbols)
                exported = measure_binexport(program, work / "sample.BinExport")
            pdb_names = (
                {
                    "expected": symbols,
                    "ghidra_names": ghidra["pdb_symbol_names"],
                    "binexport_names": sorted(
                        {row["name"] for row in exported["functions"]}.intersection(
                            symbols
                        )
                    ),
                }
                if pdb
                else None
            )
            samples.append(
                {
                    "case_id": CASE,
                    "target": target,
                    "side": side,
                    "sha256": hashes[f"{directory}/{binary_name}"],
                    "analysis_seconds": analysis_seconds,
                    "ghidra": ghidra,
                    "binexport": exported,
                    "structure": compare_structure(
                        ghidra["functions"], exported["functions"]
                    ),
                    "pdb": pdb_names,
                }
            )
    return samples


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="patchlens-backend-probe-") as scratch:
        samples = record_samples(args.corpus.resolve(), Path(scratch))
    args.output.write_text(
        json.dumps({"schema_version": 1, "samples": samples}, indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
