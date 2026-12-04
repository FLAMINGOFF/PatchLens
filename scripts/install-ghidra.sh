#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z ${1:-} ]]; then
    printf 'Usage: %s INSTALL_DIR\n' "$0" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/ghidra-version.env
source "$script_dir/ghidra-version.env"

parent=$(dirname -- "$1")
name=$(basename -- "$1")
destination="$parent/$name"
if [[ -e "$destination" || -L "$destination" ]]; then
    printf 'Ghidra installation path already exists: %s\n' "$destination" >&2
    exit 1
fi

mkdir -p -- "$parent"
work=$(mktemp -d "$parent/.patchlens-ghidra.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

release_url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_RELEASE_DATE}.zip"
curl --fail --silent --show-error --location --retry 3 --output "$work/ghidra.zip" "$release_url"
(
    cd -- "$work"
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  ghidra.zip\n' "$GHIDRA_SHA256" | sha256sum --check
    else
        printf '%s  ghidra.zip\n' "$GHIDRA_SHA256" | shasum -a 256 -c
    fi
)

unzip -q "$work/ghidra.zip" -d "$work"
mkdir -- "$work/ready"
mv -- "$work/ghidra_${GHIDRA_VERSION}_PUBLIC" "$work/ready/$name"
# Rename into the parent so a concurrently created destination is never nested into.
mv -n -- "$work/ready/$name" "$parent/"
if [[ -e "$work/ready/$name" ]]; then
    printf 'Ghidra installation path already exists: %s\n' "$destination" >&2
    exit 1
fi
printf 'Installed Ghidra %s in %s\n' "$GHIDRA_VERSION" "$destination"
