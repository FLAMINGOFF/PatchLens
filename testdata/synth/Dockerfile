FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends binutils clang gcc lld llvm python3 \
    && rm -rf /var/lib/apt/lists/*

ENV LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=946684800
WORKDIR /build
COPY build.py common.c truth.json verify.py /src/
COPY cases/ /src/cases/

ENTRYPOINT ["sh", "-c", "python3 /src/build.py /out >&2 && python3 /src/verify.py /out >&2 && exec tar -C /out -cf - ."]
