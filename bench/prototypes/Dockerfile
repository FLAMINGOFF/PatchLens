# syntax=docker/dockerfile:1
FROM eclipse-temurin:21-jdk-noble@sha256:a6f73619f3c753f282c0c407c5b9b97ca0885745153883fe9aa3aa1c0ee5b22b AS toolchain

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl protobuf-compiler python3-protobuf python3-venv unzip \
    && rm -rf /var/lib/apt/lists/*

ENV GHIDRA_INSTALL_DIR=/opt/ghidra \
    PYTHONPATH=/opt/patchlens/lib \
    PATH=/opt/patchlens-venv/bin:$PATH
COPY install_toolchain.sh /opt/install_toolchain.sh
RUN --mount=type=secret,id=patchlens_ca sh /opt/install_toolchain.sh ghidra
RUN --mount=type=secret,id=patchlens_ca sh /opt/install_toolchain.sh binexport

FROM toolchain
WORKDIR /opt/patchlens
COPY binexport_probe.py compare.py ghidra_probe.py report.py /opt/patchlens/bench/prototypes/
ENTRYPOINT ["sh", "-c", "python -m bench.prototypes.report /artifacts --output /tmp/report.json >&2 && exec cat /tmp/report.json"]
