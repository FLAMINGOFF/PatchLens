#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    printf 'Usage: %s IMAGE SYNTH_OUT\n' "$0" >&2
    exit 2
fi

image=$1
pair=$2/added-length-check/elf-x86_64-gcc
scratch=$(mktemp -d)
volume=

cleanup() {
    rm -rf -- "$scratch"
    if [[ -n "$volume" ]]; then
        docker volume rm "$volume" >/dev/null
    fi
}
trap cleanup EXIT

scratch=$(cd -- "$scratch" && pwd -P)
chmod 711 "$scratch"
mkdir -m 755 "$scratch/inputs"
install -m 644 "$pair/old/debug/sample.so" "$scratch/inputs/old.so"
install -m 644 "$pair/new/debug/sample.so" "$scratch/inputs/new.so"

# The Docker-managed scratch volume inherits /work ownership from the image.
# Both runs use the image's default non-root UID, including under rootless Docker.
volume=$(docker volume create)
run=(
    docker run --rm --network none --pull never
    --mount "type=volume,source=$volume,target=/work"
)
session=/work/synthetic.pldb
"${run[@]}" --mount "type=bind,source=$scratch/inputs,target=/inputs,readonly" \
    "$image" --json diff /inputs/old.so /inputs/new.so -o "$session" >"$scratch/diff.json"
"${run[@]}" "$image" --json triage "$session" >"$scratch/triage.json"

python3 - "$session" "$scratch/diff.json" "$scratch/triage.json" <<'PY'
import json
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(f"Docker smoke test failed: {message}")


session, diff_path, triage_path = sys.argv[1:]
diff = json.loads(Path(diff_path).read_text(encoding="utf-8"))
triage = json.loads(Path(triage_path).read_text(encoding="utf-8"))
for command, result in (("diff", diff), ("triage", triage)):
    require(result["schema"] == f"patchlens.{command}/v1", f"unexpected {command} schema")
    require(result["session"] == session, f"unexpected {command} session path")
    require(
        isinstance(result["patchlens_version"], str) and result["patchlens_version"],
        f"missing {command} version",
    )
require(diff["patchlens_version"] == triage["patchlens_version"], "version mismatch")
require(
    all(diff["summary"][key] > 0 for key in ("old_functions", "new_functions")),
    "diff did not analyze both synthetic inputs",
)

hits = [
    hit
    for candidate in triage["candidates"]
    if candidate["old"]["name"] == candidate["new"]["name"] == "patchlens_case"
    for hit in candidate["rules"]
    if hit["rule_id"] == "generic.added-length-check"
]
require(len(hits) == 1 and hits[0]["strength"] > 0, "missing synthetic length-check result")
require(
    {"check_added", "compare_operands", "branches_to"}
    <= {item["kind"] for item in hits[0]["evidence"]},
    "incomplete evidence for the synthetic length check",
)
print("Docker diff and triage passed with synthetic length-check evidence.")
PY
