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
    uv run --locked --no-sync mypy python scripts tests
    cd web && corepack pnpm lint

test:
    uv run --locked --no-sync cargo test --workspace --locked
    uv run --locked --no-sync pytest
    cd web && corepack pnpm test
