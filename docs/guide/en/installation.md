# Installation

Start from a repository checkout for the tutorial, which uses the sample generator shipped in `testdata/synth/`. The Python package supports Python 3.11–3.13. The setup recipe selects Python 3.12.

Install Git, Rustup, a native linker, uv, just, Node.js 26, and Corepack. On Windows, use the MSVC build tools and Windows SDK. The checkout pins the Rust and pnpm versions. The first setup downloads dependencies and toolchains as needed.

```bash
git clone https://github.com/FLAMINGOFF/PatchLens.git
cd PatchLens
just setup
uv run --locked --no-sync patchlens --version
```

Run the remaining commands from the repository root. With setup complete, the [tutorial](./tutorial.md) generates and compares two local PLX analysis files offline. You can also compare your own saved PLX files with `patchlens diff` without a disassembler or JDK.

## Local web workbench

Build the web assets when you want to inspect a session with `patchlens serve` or embed interactive control-flow graphs in an HTML report.

```bash
just build-web
```

## Ghidra for binary inputs

To analyze an ELF or PE binary using the default Ghidra backend, install JDK 21 and set `JAVA_HOME` to its installation directory. The repository installer downloads and verifies the pinned Ghidra release. Use a destination that does not already exist and keep the installation outside the checkout. The commands below use Bash, `curl`, and `unzip`.

```bash
export GHIDRA_INSTALL_DIR="$HOME/.local/opt/patchlens-ghidra"
bash scripts/install-ghidra.sh "$GHIDRA_INSTALL_DIR"
uv pip install --no-index \
  --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
```

For an existing compatible Ghidra installation, set `GHIDRA_INSTALL_DIR` to its path and install its bundled Python packages using the last command. On Windows, use a native filesystem path for `JAVA_HOME` and `GHIDRA_INSTALL_DIR`. Keep these variables set when running PatchLens with Ghidra. [Ghidra version pin](../../../scripts/ghidra-version.env)
