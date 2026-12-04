# PatchLens

[简体中文](README.zh-CN.md)

PatchLens is an open-source binary patch diffing project. The M0-01 scaffold includes a Rust workspace, a Python package and a React web shell.

## Development setup

Install Rustup and a native linker, uv, Node.js 26, Corepack and just. On Windows, install the MSVC build tools with the Windows SDK. The repository pins the Rust toolchain and pnpm, and `just setup` uses Python 3.12.

From a fresh checkout, run the commands below. The initial setup can download toolchains and dependencies. The default tests run without network access once setup completes.

```sh
just setup
just lint
just test
uv run --no-sync patchlens --version
uv run --no-sync python -c "import patchlens._core"
```

The web shell has a local development server and a production build.

From `web/`, use `corepack pnpm dev` to start the server or `corepack pnpm build` to build the application.

## Storage formats

PLX stores analysis for one artifact. Python writers can initialize a PLX database with `patchlens.plx.create_plx(path)`. The context manager provides a SQLite connection with foreign key checks enabled. On successful exit, it publishes the database atomically and replaces any existing destination. [PLX v1 schema](schemas/plx-v1.sql)

A session database (`.pldb`) stores the results of a comparison. [Session database v1 schema](schemas/pldb-v1.sql)

## Project resources

- [Design and task list](docs/design/patchlens-design.md)
- [Contribution workflow](AGENTS.md)
- [Apache License 2.0](LICENSE)
