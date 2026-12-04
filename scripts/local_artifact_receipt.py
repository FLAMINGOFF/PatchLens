"""Record an offline SHA-256 receipt for two existing local artifacts."""

import argparse
import hashlib
import json
from pathlib import Path


def describe(path: Path) -> dict[str, str]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"Expected a regular file / 需要普通文件 — {path}")
    with resolved.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return {"path": str(resolved), "sha256": digest}


def version(binary: Path, symbols: Path | None) -> dict[str, dict[str, str] | None]:
    return {
        "binary": describe(binary),
        "symbols": describe(symbols) if symbols is not None else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", required=True, type=Path, help="Existing old artifact")
    parser.add_argument("--new", required=True, type=Path, help="Existing new artifact")
    parser.add_argument(
        "--old-symbols", type=Path, help="Existing symbols for the old artifact"
    )
    parser.add_argument(
        "--new-symbols", type=Path, help="Existing symbols for the new artifact"
    )
    args = parser.parse_args()
    try:
        result = {
            "schema": "patchlens.local-artifact-receipt/v1",
            "old": version(args.old, args.old_symbols),
            "new": version(args.new, args.new_symbols),
        }
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(f"Cannot read the input files / 无法读取输入文件 — {error}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
