"""Load pairs and symbol-derived truth from the generated synthetic corpus."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from patchlens.bench._symbols import binary_code_layout_matches, read_label_rvas
from patchlens.plx.cache import file_sha256

TARGETS = {"elf-x86_64-gcc", "elf-x86_64-clang", "elf-aarch64", "pe-x64"}
CORPUS_FUNCTIONS = {
    "patchlens_case",
    *(f"patchlens_shared_{index:02d}" for index in range(22)),
}
CASE_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class SyntheticPair:
    case_id: str
    target: str
    symbols: str
    old: Path
    new: Path
    old_labels: set[int]
    new_labels: set[int]
    expected: set[tuple[int, int]]
    fixed_new: set[int]


def _read_entries(path: Path, key: str) -> list[dict[str, object]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or type(data.get("schema_version")) is not int:
        raise ValueError(f"Invalid synthetic format in {path}")
    entries = data.get(key)
    if (
        data["schema_version"] != 1
        or not isinstance(entries, list)
        or not entries
        or any(not isinstance(entry, dict) for entry in entries)
    ):
        raise ValueError(f"Expected synthetic v1 {key} in {path}")
    return entries


def _read_truth(path: Path) -> dict[str, set[str]]:
    cases: dict[str, set[str]] = {}
    for entry in _read_entries(path, "cases"):
        case = entry.get("id")
        fixed = entry.get("fixed_functions")
        kind = entry.get("kind")
        if not isinstance(case, str) or not CASE_ID.fullmatch(case) or case in cases:
            raise ValueError(f"Invalid or duplicate synthetic case ID: {case!r}")
        if (
            kind not in ("patch", "noise")
            or not isinstance(fixed, list)
            or any(not isinstance(label, str) or not label for label in fixed)
            or len(set(fixed)) != len(fixed)
            or bool(fixed) != (kind == "patch")
        ):
            raise ValueError(f"Invalid fixed-function labels for synthetic case {case}")
        cases[case] = set(fixed)
    return cases


class _Artifacts:
    def __init__(self, manifest: Path) -> None:
        self.root = manifest.resolve().parent
        self.entries: dict[str, dict[str, object]] = {}
        for entry in _read_entries(manifest, "artifacts"):
            relative = entry.get("path")
            if not isinstance(relative, str) or relative in self.entries:
                raise ValueError(
                    f"Invalid or duplicate synthetic artifact: {relative!r}"
                )
            self.entries[relative] = entry

    def artifact(
        self, case: str, target: str, side: str, symbols: str, ext: str
    ) -> Path:
        relative = f"{case}/{target}/{side}/{symbols}/sample{ext}"
        entry = self.entries.get(relative)
        if entry is None or (case, target, side, symbols) != tuple(
            entry.get(key) for key in ("case_id", "target", "side", "symbols")
        ):
            raise ValueError(
                f"Missing or invalid synthetic artifact record: {relative}"
            )
        expected = entry.get("sha256")
        path = (self.root / relative).resolve(strict=True)
        if (
            not path.is_relative_to(self.root)
            or not path.is_file()
            or not isinstance(expected, str)
            or not SHA256.fullmatch(expected)
            or file_sha256(path) != expected
        ):
            raise ValueError(
                f"Synthetic artifact failed path or SHA-256 checks: {relative}"
            )
        return path


def _sample(
    artifacts: _Artifacts, case: str, target: str, side: str, symbols: str
) -> tuple[Path, dict[str, int]]:
    ext = ".dll" if target == "pe-x64" else ".so"
    debug = artifacts.artifact(case, target, side, "debug", ext)
    if target == "pe-x64":
        pdb = artifacts.artifact(case, target, side, "debug", ".pdb")
        if pdb != debug.with_suffix(".pdb"):
            raise ValueError(f"Expected a same-stem synthetic PDB for {debug}")
    sample = debug
    if symbols == "stripped":
        sample = artifacts.artifact(case, target, side, symbols, ext)
        if not binary_code_layout_matches(debug, sample, target):
            raise ValueError(f"Code layout differs from the debug artifact: {sample}")
    labels = read_label_rvas(debug, target)
    missing = CORPUS_FUNCTIONS - labels.keys()
    if missing:
        raise ValueError(
            f"Missing synthetic function labels in {debug}: {sorted(missing)}"
        )
    return sample, labels


def load_synthetic_pairs(
    manifest: Path,
    truth: Path,
    *,
    target: str,
    symbols: str,
    cases: Sequence[str] | None = None,
) -> list[SyntheticPair]:
    """Resolve benchmark pairs with exact build identity and scope."""
    if target not in TARGETS:
        raise ValueError(f"Expected a synthetic target from {sorted(TARGETS)}")
    if symbols not in ("debug", "stripped"):
        raise ValueError("Expected debug or stripped synthetic samples")
    truth_by_case = _read_truth(truth)
    selected = set(cases or truth_by_case)
    unknown = selected - truth_by_case.keys()
    if unknown:
        raise ValueError(f"Unknown synthetic case IDs: {sorted(unknown)}")
    artifacts = _Artifacts(manifest)
    pairs = []
    for case in sorted(selected):
        old, old_labels = _sample(artifacts, case, target, "old", symbols)
        new, new_labels = _sample(artifacts, case, target, "new", symbols)
        fixed = truth_by_case[case]
        if not fixed <= new_labels.keys():
            raise ValueError(f"Missing fixed-function labels for synthetic case {case}")
        pairs.append(
            SyntheticPair(
                case,
                target,
                symbols,
                old,
                new,
                set(old_labels.values()),
                set(new_labels.values()),
                {
                    (old_labels[name], new_labels[name])
                    for name in old_labels.keys() & new_labels.keys()
                },
                {new_labels[name] for name in fixed},
            )
        )
    return pairs
