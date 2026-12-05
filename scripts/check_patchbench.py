"""Validate a PatchBench v0 manifest and optionally check an existing local cache."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TypedDict, cast

import yaml
from jsonschema import Draft202012Validator
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode

from scripts.patchbench_cache import verify_cache

SCHEMA_PATH = (
    Path(__file__).resolve().parents[1] / "schemas" / "patchbench-v0.schema.json"
)


class SampleSummary(TypedDict, total=False):
    id: str
    platform: str
    negative: bool
    truth: dict[str, list[str]] | None


# Reviewer names that mark ground truth nobody has confirmed yet.
PLACEHOLDER_PREFIXES = ("draft:", "pending:")


def unreviewed(samples: list[SampleSummary]) -> list[str]:
    """List positive samples whose reviewers are still placeholders."""
    return [
        sample["id"]
        for sample in samples
        if not sample["negative"]
        and any(
            name.lower().startswith(PLACEHOLDER_PREFIXES)
            for name in (sample.get("truth") or {}).get("labeled_by", [])
        )
    ]


class Manifest(TypedDict):
    samples: list[SampleSummary]


class ManifestLoader(yaml.SafeLoader):
    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[Any, Any]:
        self.flatten_mapping(node)
        values: dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                problem = "mapping keys must be strings"
            elif key in values:
                problem = f"duplicate key {key!r}"
            else:
                values[key] = self.construct_object(value_node, deep=deep)
                continue
            raise ConstructorError(
                "while reading a manifest mapping",
                node.start_mark,
                problem,
                key_node.start_mark,
            )
        return values


def validation_errors(document: object) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(
        schema, format_checker=Draft202012Validator.FORMAT_CHECKER
    )
    errors = sorted(
        f"{error.json_path}: {error.message}"
        for error in validator.iter_errors(document)
    )
    if errors:
        return errors

    first_index: dict[str, int] = {}
    for index, sample in enumerate(cast(Manifest, document)["samples"]):
        identifier = sample["id"]
        if identifier in first_index:
            errors.append(
                f"$.samples[{index}].id: duplicate ID {identifier!r} "
                f"(first used at $.samples[{first_index[identifier]}].id)"
            )
        else:
            first_index[identifier] = index
    return errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "manifest", type=Path, help="Path to a PatchBench v0 YAML manifest"
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        help="Verify SHA-256 digests in an existing offline cache",
    )
    args = parser.parse_args(argv)

    try:
        with args.manifest.open(encoding="utf-8") as source:
            document = yaml.load(source, Loader=ManifestLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        print(f"{args.manifest}: {error}", file=sys.stderr)
        return 2

    errors = validation_errors(document)
    manifest = cast(Manifest, document)
    if not errors and args.cache_dir is not None:
        errors = verify_cache(manifest, args.cache_dir)
    if errors:
        for issue in errors:
            print(f"{args.manifest}: {issue}", file=sys.stderr)
        return 5

    samples = manifest["samples"]
    positives = [sample for sample in samples if not sample["negative"]]
    windows = sum(sample["platform"] == "windows" for sample in positives)
    print(
        f"PatchBench v0 manifest valid (samples={len(samples)}, CVEs={len(positives)}, "
        f"Windows CVEs={windows}, negative controls={len(samples) - len(positives)})."
    )
    pending = unreviewed(samples)
    if pending:
        print(
            f"Ground truth not yet reviewed by two people: {len(pending)} CVEs "
            "(labeled_by still holds draft:/pending: placeholders)."
        )
    if args.cache_dir is not None:
        print("Local cache SHA-256 checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
