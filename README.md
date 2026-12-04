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

## Synthetic samples

With Docker running, `just synth` builds debug and stripped sample pairs for ELF x86_64 (GCC and Clang), ELF aarch64, and PE x64 with PDBs. It writes the artifacts and their SHA-256 manifest to `testdata/synth/out/`. The toolchain image uses `linux/amd64`, so hosts with other architectures need amd64 emulation enabled in Docker.

Use `just synth <output-directory> --no-cache` for a clean build in a separate directory. Each build verifies the target matrix, debug data, hashes, and the expected behavior and compiled differences in the six noise controls. [Ground truth](testdata/synth/truth.json)

## Ghidra structural export

Install JDK 21 and run `bash scripts/install-ghidra.sh <install-directory>` to install the pinned Ghidra release. Set `GHIDRA_INSTALL_DIR` to that directory, then install the PyGhidra wheels bundled with the release into the environment created by `just setup`. The integration tests use GNU `objcopy` and `readelf` to prepare detached debug fixtures.

```sh
uv pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
just synth
just test-ghidra
```

The Python backend exports structural PLX v1 data. `GhidraBackend(cache_dir).export_cached(binary)` reuses validated results and the corresponding Ghidra project. The cache records the input SHA-256, backend version, analysis options, and local symbol inputs. Pass `SymbolConfig(directory=...)` to select a directory containing a same-stem PDB or a detached ELF debug file.

## Project resources

- [Design and task list](docs/design/patchlens-design.md)
- [Contribution workflow](AGENTS.md)
- [Apache License 2.0](LICENSE)
