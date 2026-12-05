set windows-shell := ["cmd.exe", "/C"]

default:
    @just --list

setup:
    cargo fetch --locked
    uv sync --locked --python 3.12
    cd web && corepack pnpm install --frozen-lockfile

lint:
    cargo fmt --all -- --check
    uv run --locked --no-sync cargo clippy --workspace --all-targets --locked -- -D warnings
    uv run --locked --no-sync ruff check .
    uv run --locked --no-sync ruff format --check .
    uv run --locked --no-sync mypy python scripts tests testdata/synth plugins/common
    cd web && corepack pnpm lint

test:
    uv run --locked --no-sync cargo test --workspace --locked
    uv run --locked --no-sync pytest
    cd web && corepack pnpm test

test-ghidra:
    uv run --locked --no-sync pytest -m "ghidra and not network"

test-ida:
    uv run --locked --no-sync pytest -m "ida and not network"

test-binja:
    uv run --locked --no-sync pytest -m "binja and not network"

test-unblob:
    uv run --locked --no-sync pytest -m "unblob and not network"

build-web:
    cd web && corepack pnpm build
    cd web && corepack pnpm exec vite build --config vite.report.config.ts

site:
    cd site && corepack pnpm install --frozen-lockfile
    cd site && corepack pnpm build

test-browser: build-web
    uv run --locked --no-sync pytest -m "browser and not network"

synth out="testdata/synth/out" *options:
    uv run --no-project --python 3.12 python scripts/build_synth.py --out "{{out}}" {{options}}

package-plugins out="target/plugins":
    uv run --no-project --python 3.12 python scripts/package_plugins.py --out "{{out}}"
