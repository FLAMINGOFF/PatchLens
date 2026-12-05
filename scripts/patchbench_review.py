"""Check aggregate review counts without reading individual cases."""

import argparse
import json
import sys
from pathlib import Path
from typing import TypedDict

_PLATFORMS = ("windows", "linux", "firmware")
_COUNT_FIELDS = {"reviewed_patches", "reviewed_controls"}


class _Counts(TypedDict):
    reviewed_patches: int
    reviewed_controls: int


def _unique_fields(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate JSON object field")
        result[key] = value
    return result


def _platform_counts(path: Path) -> dict[str, _Counts]:
    record = json.loads(
        path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields
    )
    if not isinstance(record, dict) or record.keys() != set(_PLATFORMS):
        raise ValueError("Invalid platform fields")
    platforms: dict[str, _Counts] = {}
    for platform in _PLATFORMS:
        counts = record[platform]
        if not isinstance(counts, dict) or counts.keys() != _COUNT_FIELDS:
            raise ValueError("Invalid count fields")
        patches, controls = counts["reviewed_patches"], counts["reviewed_controls"]
        if (
            type(patches) is not int
            or type(controls) is not int
            or min(patches, controls) < 0
        ):
            raise ValueError("Counts must be nonnegative integers")
        platforms[platform] = {
            "reviewed_patches": patches,
            "reviewed_controls": controls,
        }
    return platforms


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check aggregate review counts. 校验汇总审阅计数。"
    )
    parser.add_argument(
        "summary", type=Path, help="Review counts JSON file. 审阅计数 JSON 文件。"
    )
    options = parser.parse_args()
    try:
        platforms = _platform_counts(options.summary)
    except (OSError, ValueError, RecursionError):
        print(
            "Invalid or unreadable review summary. 汇总无效或无法读取。",
            file=sys.stderr,
        )
        return 2

    patches = sum(counts["reviewed_patches"] for counts in platforms.values())
    controls = sum(counts["reviewed_controls"] for counts in platforms.values())
    missing = []
    if patches < 150:
        missing.append("reviewed_patches")
    if controls < 10:
        missing.append("reviewed_controls")
    missing.extend(
        platform
        for platform, counts in platforms.items()
        if counts["reviewed_patches"] == 0
    )
    print(
        json.dumps(
            {
                "platforms": platforms,
                "reviewed_patches": patches,
                "reviewed_controls": controls,
                "missing": missing,
            },
            sort_keys=True,
        )
    )
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
