#!/bin/sh
# Install the tools used only by the M0-05 prototype image.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -f /run/secrets/patchlens_ca ]; then
    CURL_CA_BUNDLE="$work/curl-cacerts.pem"
    export CURL_CA_BUNDLE
    cat /etc/ssl/certs/ca-certificates.crt /run/secrets/patchlens_ca > "$CURL_CA_BUNDLE"
fi

fetch() {
    curl --fail --silent --show-error --location --retry 3 --output "$3" "$1"
    printf '%s  %s\n' "$2" "$3" | sha256sum --check
}

case "$1" in
    ghidra)
        fetch \
            https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip \
            ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db \
            "$work/ghidra.zip"
        unzip -q "$work/ghidra.zip" -d "$work"
        mv "$work/ghidra_12.1.4_PUBLIC" "$GHIDRA_INSTALL_DIR"
        python3 -m venv --system-site-packages /opt/patchlens-venv
        python -m pip install --no-index \
            --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
        ;;
    binexport)
        fetch \
            https://codeload.github.com/google/binexport/tar.gz/964b13f7979e23150b105c9fedcdd0f508028522 \
            864d2af08b758036ad22e0fcc071d67dc90930ce5208b8d527af31a05befd078 \
            "$work/binexport.tar.gz"
        fetch \
            https://downloads.gradle.org/distributions/gradle-8.14.3-bin.zip \
            bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531 \
            "$work/gradle.zip"
        unzip -q "$work/gradle.zip" -d "$work"
        mkdir "$work/binexport"
        tar -xzf "$work/binexport.tar.gz" -C "$work/binexport" --strip-components=1

        # Use upstream Maven Central for the same dependency coordinates.
        sed -i 's|https://maven-central.storage-download.googleapis.com/maven2/|https://repo.maven.apache.org/maven2/|' \
            "$work/binexport/java/build.gradle"
        if [ -f /run/secrets/patchlens_ca ]; then
            cp "$JAVA_HOME/lib/security/cacerts" "$work/java-cacerts"
            keytool -importcert -noprompt -alias patchlens-build-ca -storepass changeit \
                -keystore "$work/java-cacerts" -file /run/secrets/patchlens_ca
            export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djavax.net.ssl.trustStore=$work/java-cacerts"
        fi
        # Gradle's JVM does not pick up the Docker client's HTTPS proxy variables.
        proxy_options=$(python - <<'PY'
import os
from urllib.parse import urlsplit

proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
if proxy:
    address = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    port = address.port or (443 if address.scheme == "https" else 80)
    print(f"-Dhttps.proxyHost={address.hostname} -Dhttps.proxyPort={port}")
PY
        )
        export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} $proxy_options"

        GRADLE_USER_HOME="$work/gradle-home" "$work/gradle-8.14.3/bin/gradle" \
            --no-daemon --project-dir "$work/binexport/java" buildExtension
        unzip -q "$work"/binexport/java/dist/*_BinExport.zip -d "$GHIDRA_INSTALL_DIR/Ghidra/Extensions"
        mkdir -p "$PYTHONPATH"
        protoc --proto_path="$work/binexport" --python_out="$PYTHONPATH" "$work/binexport/binexport2.proto"
        ;;
    *)
        printf 'Unknown prototype toolchain component: %s\n' "$1" >&2
        exit 1
        ;;
esac
