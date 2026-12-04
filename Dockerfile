# syntax=docker/dockerfile:1.19.0@sha256:b6afd42430b15f2d2a4c5a02b919e98a525b785b1aaff16747d2f623364e39b6

ARG SOURCE_DATE_EPOCH=1704067200

FROM ghcr.io/astral-sh/uv:0.13.9@sha256:49fe3c925d4b7a84ba2ef19883307bba2bbcf929a22040afb46f2dd092d13aeb AS uv

FROM rust:1.100.0-slim-bookworm@sha256:5d3170f8660a07782d5ff42abc55601d2df51d49e5397a8f22247341a658e128 AS builder
ARG SOURCE_DATE_EPOCH
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    RUSTUP_TOOLCHAIN=1.100.0-x86_64-unknown-linux-gnu \
    CARGO_TARGET_DIR=/tmp/patchlens-target \
    UV_PYTHON_INSTALL_DIR=/opt/python \
    UV_PROJECT_ENVIRONMENT=/opt/patchlens-venv \
    UV_NO_CACHE=1 \
    UV_LINK_MODE=copy \
    PYTHONHASHSEED=0 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /src
COPY . .
# The pinned uv release verifies its catalog's checksum of the exact CPython distribution.
RUN --mount=type=bind,from=uv,source=/uv,target=/uv,readonly \
    --mount=type=secret,id=patchlens_ca <<'SH'
set -eu
if [ -f /run/secrets/patchlens_ca ]; then
    cat /etc/ssl/certs/ca-certificates.crt /run/secrets/patchlens_ca > /tmp/patchlens-ca.pem
    trap 'rm -f /tmp/patchlens-ca.pem' 0
    export SSL_CERT_FILE=/tmp/patchlens-ca.pem CARGO_HTTP_CAINFO=/tmp/patchlens-ca.pem
fi
cc --version
rustc --version
/uv python install --no-bin 3.12.16
/uv sync --locked --no-dev --no-editable \
    --python /opt/python/cpython-3.12.16-linux-x86_64-gnu/bin/python3.12
/opt/patchlens-venv/bin/python scripts/remove_uv_install_cache.py
rm -rf "$CARGO_TARGET_DIR" "$CARGO_HOME/registry"
SH

FROM eclipse-temurin:21-jdk-noble@sha256:abf9481575ec50158e91bca2e040d1b2084a19d1489a8be3ec5867ecb24dc902
ARG SOURCE_DATE_EPOCH
ENV GHIDRA_INSTALL_DIR=/opt/ghidra \
    HOME=/work \
    PATCHLENS_CACHE_DIR=/work/.cache/patchlens \
    PATH=/opt/patchlens-venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=UTC
COPY --from=builder /opt/python /opt/python
COPY --from=builder /opt/patchlens-venv /opt/patchlens-venv
COPY scripts/ghidra-version.env /opt/patchlens/ghidra-version.env

RUN --mount=type=bind,from=uv,source=/uv,target=/uv,readonly \
    --mount=type=bind,source=scripts/remove_uv_install_cache.py,target=/remove_uv_install_cache.py,readonly \
    --mount=type=secret,id=patchlens_ca <<'SH'
set -eu
if [ -f /run/secrets/patchlens_ca ]; then
    cat /etc/ssl/certs/ca-certificates.crt /run/secrets/patchlens_ca > /tmp/patchlens-ca.pem
    trap 'rm -f /tmp/patchlens-ca.pem' 0
    export SSL_CERT_FILE=/tmp/patchlens-ca.pem
fi
. /opt/patchlens/ghidra-version.env
python - "$GHIDRA_VERSION" "$GHIDRA_RELEASE_DATE" "$GHIDRA_SHA256" "$GHIDRA_INSTALL_DIR" <<'PY'
import hashlib
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

version, date, checksum, destination = sys.argv[1:]
release = f"ghidra_{version}_PUBLIC"
filename = f"{release}_{date}.zip"
url = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
    f"Ghidra_{version}_build/{filename}"
)
with tempfile.TemporaryDirectory(dir="/opt") as temporary:
    directory = Path(temporary)
    archive = directory / filename
    with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as output:
        shutil.copyfileobj(response, output)
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != checksum:
            raise SystemExit("Ghidra archive SHA-256 differs from scripts/ghidra-version.env")
    with zipfile.ZipFile(archive) as zipped:
        for member in zipped.infolist():
            path = Path(zipped.extract(member, directory))
            mode = (member.external_attr >> 16) & 0o777
            if mode and not member.is_dir():
                path.chmod(mode)
    (directory / release).rename(destination)
PY
wheels="$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist"
/uv --no-cache pip install --offline --no-index --no-deps --python /opt/patchlens-venv/bin/python \
    "$wheels"/pyghidra-*.whl \
    "$wheels"/jpype1-*-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
    "$wheels"/packaging-*.whl
/uv --no-cache pip check --python /opt/patchlens-venv/bin/python
/opt/patchlens-venv/bin/python /remove_uv_install_cache.py
# Write fixed identities without useradd's current-date metadata.
printf '%s\n' 'patchlens:x:10001:10001:PatchLens:/work:/bin/sh' >> /etc/passwd
printf '%s\n' 'patchlens:x:10001:' >> /etc/group
install -d -o 10001 -g 10001 /work /work/.cache "$PATCHLENS_CACHE_DIR"
SH

WORKDIR /work
USER 10001:10001
ENTRYPOINT ["patchlens"]
