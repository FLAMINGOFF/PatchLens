# PatchLens

[简体中文](README.zh-CN.md)

PatchLens compares two builds of a binary, pairs their functions, shows block and instruction differences, and ranks the changes that look like security fixes. It analyzes ELF and PE files with Ghidra, also reads BinExport2 files, and writes HTML, JSON, Markdown, SARIF and BinDiff reports. A local web workbench supports the review. [Documentation site](https://flamingoff.github.io/PatchLens/)

## Install

Each release publishes abi3 wheels for Linux x86_64 and aarch64, macOS arm64 and Windows x64 to PyPI, covering Python 3.11 to 3.13. Install the latest pre-release with the command below. Analysis with Ghidra also needs JDK 21 and Ghidra, described under [Ghidra structural export](#ghidra-structural-export); the [Docker image](#docker) includes both. Before the first release, build from source as described in the next section.

```sh
pip install --pre patchlens
patchlens --version
```

## Beta testing

To try the Beta, follow the [tester guide](docs/beta/tester-guide.md): install, compare one Windows, Linux or own pair of builds, review the ranking, and send the [Beta feedback](https://github.com/FLAMINGOFF/PatchLens/issues/new?template=beta-feedback.yml) form.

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

Run `just site` to build the documentation site into `site/.vitepress/dist`. It renders these README files and the benchmark docs, and fails on dead links. Use `corepack pnpm dev` in `site/` to preview it while editing.

## Docker

Build the Linux x86-64 image and exercise it on generated samples.

```sh
docker buildx build --platform linux/amd64 --load -t patchlens:local .
just synth
bash scripts/test-docker-image.sh patchlens:local testdata/synth/out
```

The image includes PatchLens, JDK 21, and the pinned Ghidra release. It runs as an unprivileged user and uses `/work` for the session and analysis cache. The smoke test binds the generated inputs read-only and runs `diff` and `triage` with the container network disabled.

Build environments with a custom CA can pass its certificate as `--secret id=patchlens_ca,src=/path/to/ca.pem`.

## Storage formats

PLX stores analysis for one artifact. Python writers can initialize a PLX database with `patchlens.plx.create_plx(path)`. The context manager provides a SQLite connection with foreign key checks enabled. On successful exit, it publishes the database atomically and replaces any existing destination. [PLX v1 schema](schemas/plx-v1.sql)

Rust callers can open PLX with `plx::Plx::open` and read the program, functions, call graph, or a function's details. The detail reader returns the selected function's chunks, blocks, instructions, edges, calls, references, and annotations. Use `Plx::all_details` for whole-file reads and `Plx::with_snapshot` to group read operations in one SQLite snapshot. Run `cargo bench --locked -p plx --bench read_30k` to measure complete reads on a generated database of 30,000 functions.

A session database (`.pldb`) stores the results of a comparison. [Session database v1 schema](schemas/pldb-v1.sql)

Use `pldb::match_and_diff` in Rust or `patchlens._core.match_and_diff(old_plx, new_plx, out_pldb, "{}")` in Python to generate a session from two local PLX files. The changed-function views include both sides' structures and any stored pseudocode. The call returns match counts and timings. [Session JSON schema](schemas/pldb-v1.schema.json)

## Compare local inputs

```sh
patchlens analyze old.so --backend ghidra
patchlens --json diff old.so new.so -o comparison.pldb --symbols auto
```

Use existing PLX files to compare previously analyzed inputs. `--symbols` accepts `auto`, `none`, or a local symbol directory. Use `--cache-dir` or `PATCHLENS_CACHE_DIR` to choose the analysis cache and `--config` to select a TOML file. [CLI and configuration specification](docs/design/patchlens-design.md)

BinExport2 files from the IDA Pro, Ghidra, or Binary Ninja exporters can be compared directly, for example `patchlens diff old.so.BinExport new.so.BinExport`. If the original binary is next to the file, under its recorded name or the file name without `.BinExport`, PatchLens checks its SHA-256 and code bytes, then reads the image base, format, exports, and debug information from it. Without the binary, the image base comes from the lowest loaded section, and only library and import names can anchor matches. With `--backend binexport`, a binary input uses the `<name>.BinExport` or `<stem>.BinExport` file beside it instead of running Ghidra. BinExport files have no pseudocode, so function views show assembly differences only. The BinDiff report reads analyses cached by binary hash, so it is not available for sessions made from `.BinExport` inputs; open those files in BinDiff directly. [BinExport import conventions](docs/design/patchlens-design.md)

```python
import patchlens

session = patchlens.diff("old.plx", "new.plx", out="comparison.pldb")
print(session.summary())
session = patchlens.open("comparison.pldb")
```

## Fetch a Windows patch

```sh
patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/
patchlens diff work/old/clfs.sys work/new/clfs.sys -o clfs.pldb
```

The command reads the CVE title, impact, CWE and fixing updates from the MSRC CVRF API. It then selects the build first shipped in the fixing update and the latest different build released before it from Winbindex. Both files and their PDBs come from the Microsoft symbol server and are checked against the indexed SHA-256, timestamp and image size. Each PDB is saved beside its file under the file's name, so `diff` finds it with the default `--symbols auto`. `--os` selects a release such as `11-23H2` or `22H2`; the default is the newest affected Windows 11 release. `work/fetch.json` records the paths, hashes, updates and advisory. Responses are cached under `<cache-dir>/fetch/http`, so a repeated request makes no network calls. Use `--refresh` to download again. A network failure exits with code 4. [Fetch manifest schema](schemas/fetch-v1.schema.json)

## Fetch a Linux package update

```sh
patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 \
  --cve CVE-2023-38545 -o work/
patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 \
  work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o curl.pldb
```

`--package` takes a binary package name, not a source package, and `--old` and `--new` take full package versions. Debian packages come from snapshot.debian.org. With `--distro ubuntu`, packages come from Launchpad. Each package is checked against the hash that the archive lists, and each debug file against the build ID. Every ELF file in the package is saved under `work/old/` and `work/new/` at its path inside the package. `--file` keeps only the named files; a shared library whose version suffix changed stays paired with its counterpart. Debug files come from debuginfod, then from the version's `-dbgsym` package. They are saved under `.build-id/` beside each ELF file, so `diff` finds them with the default `--symbols auto`. `--debuginfod` sets other servers and `--no-debuginfod` skips them. Files without debug information are listed on standard error. `--cve` adds the NVD advisory to `work/fetch.json`, which `triage --advisory` accepts. The cache, `--refresh` and exit codes work as for Windows. [Linux fetch conventions](docs/design/patchlens-design.md)

## Unpack a firmware update

```sh
patchlens fetch firmware --old router-1.0.bin --new router-1.1.bin -o work/
```

The command runs [unblob](https://github.com/onekey-sec/unblob) on both images and copies every extracted regular file under `work/old/` and `work/new/`. Install unblob and its extractors, such as sasquatch for SquashFS, as its documentation describes. The command uses `--unblob`, then `PATCHLENS_UNBLOB`, then `unblob` on `PATH`. unblob names carved chunks after their byte ranges, which usually differ between versions, so the ranges are removed from the copied paths and the same file gets the same path in both versions. Links and special files are skipped. `work/fetch.json` counts unchanged, changed, added and removed files by SHA-256 and lists the ELF files that changed or exist in only one version; the command also prints them. The images can be https URLs, which are downloaded through the cache; `--old-sha256` and `--new-sha256` check them. When unblob cannot run or fails, the command exits with code 3. When unblob reports errors but extracts files, that side is marked incomplete. [Firmware conventions](docs/design/patchlens-design.md)

## Compare two directory trees

```sh
patchlens diff-tree work/old work/new -o fw.pldb
patchlens triage fw.pldb --top 10
```

`diff-tree` pairs files by their relative path, for example the two trees that `fetch firmware` or `fetch linux` writes. Files with the same content, and files that exist in only one tree, are recorded but not analyzed. Each changed pair of ELF or PE files is analyzed and compared like `diff`, several pairs at once (`-j` sets how many, 4 at most by default), and all pairs go into one session. Triage then ranks the changes of every file together, and each candidate names its file. Links and special files are ignored. When a pair fails, the command stops and reports that file. [Directory comparison result schema](schemas/diff-tree-v1.schema.json)

```python
session = patchlens.diff_tree("work/old", "work/new", out="fw.pldb")
for candidate in session.candidates(top=5):
    print(candidate.rank, candidate.file, candidate.new.name)
```

## Rank changes in a session

```sh
patchlens triage comparison.pldb --top 10
patchlens --json triage comparison.pldb --top 5 --advisory CVE-2025-29824
```

Triage evaluates the rules against the saved comparison and writes findings, score contributions, and rule evidence to the session. `--top` limits the displayed rows. The Python session exposes the same ranked data. [Triage report schema](schemas/triage-v1.schema.json)

The reach term uses the call distance from attack-surface entries: exports, program entry points, and functions whose names mark IOCTL dispatch, RPC handlers, system calls, or parsers. `--advisory` accepts a CVE ID, a `fetch.json` manifest, or a local advisory file. A CVE ID is read from MSRC, then from NVD, and cached like fetch responses. The advisory term rates agreement between the advisory and each function: CWE and impact against the rules that hit, function names against advisory keywords, and the file name against the component. The session keeps the advisory, and later triage runs reuse it. [Advisory file schema](schemas/advisory-v1.schema.json)

```python
for candidate in session.candidates(top=10):
    print(candidate.rank, candidate.score, candidate.new.name, candidate.breakdown)
```

## Explain top candidates with a model

Model assistance is optional and off by default. Install the extra and point PatchLens at any OpenAI-compatible service, such as a local Ollama, vLLM or llama.cpp server:

```sh
pip install 'patchlens[llm]'
```

```toml
# ~/.config/patchlens/config.toml
[llm]
base_url = "http://localhost:11434/v1"
model = "qwen2.5-coder:14b"
# api_key_env = "MY_MODEL_KEY"   # or api_key = "..."
# top = 5                        # candidates to explain
# rerank_top = 20                # candidates to rerank; 0 turns reranking off
```

`PATCHLENS_LLM_BASE_URL`, `PATCHLENS_LLM_MODEL`, `PATCHLENS_LLM_API_KEY`, `PATCHLENS_LLM_TOP`, `PATCHLENS_LLM_RERANK_TOP` and `PATCHLENS_LLM_TIMEOUT_S` override the table.

```sh
patchlens triage comparison.pldb --llm --preview   # print the requests, send nothing
patchlens triage comparison.pldb --llm --yes       # send and print hypothesis cards
```

Each top candidate becomes one request with only the advisory summary, the rule hits and the numbered pseudocode diff. Without `--yes`, triage asks before sending, and refuses when it cannot ask. The model answers with a hypothesis card: the fix, the root cause, the trigger, a call path, a confidence and CWEs, each claim citing addresses or diff lines. A validator discards claims that cite an address outside the function or a line the request did not show, and marks claims without citations as speculative. Cards are saved in the session; an identical request is not sent again. [Request preview schema](schemas/llm-preview-v1.schema.json)

Before explaining, the model reranks the top 20 candidates in the style of [raink](https://bishopfox.com/blog/raink-llms-document-ranking): several passes over shuffled batches of 10, each batch ordered by the model, positions averaged, and the best half reranked again until one candidate is left. The order is saved as `llm_rank` next to the deterministic `rank`, the table gains a model rank column, and the cards go to the model's top candidates. If the model cannot order a batch after three attempts, triage keeps the deterministic order and says so. `batch_size`, `passes` and `refine_ratio` tune the method. `patchlens bench run --tool patchlens --llm` measures the model order and records the model names the service reports.

```python
session.rerank()
for card in session.explain().hypotheses:
    print(card.match_id, card.validated, card.card.fix)
```

## Use PatchLens from an AI agent

`patchlens mcp` serves a session to AI agents over the Model Context Protocol on stdio. Add it to an MCP client, for example:

```json
{
  "mcpServers": {
    "patchlens": {
      "command": "patchlens",
      "args": ["mcp", "/path/to/comparison.pldb"]
    }
  }
}
```

The agent gets six tools: `get_session`, `open_session`, `list_candidates`, `get_function_diff`, `get_pseudocode_diff` and `explain_candidate`. Every tool declares its input and output schema. `explain_candidate` returns the evidence that PatchLens would send its own model (the advisory summary, rule hits and a numbered pseudocode diff), the card schema and any saved cards, so the agent can write the explanation itself. Only a server started with `patchlens mcp --llm` lets a client ask the configured model for a checked card; otherwise nothing leaves the machine.

## Read a function's pseudocode difference

```python
candidate = session.candidates(top=1)[0]
function = session.function_diff(candidate)
print(function.pseudocode.unified())
```

The first pseudocode request uses the matching local Ghidra analysis project and applies a 30-second timeout per function. Writable sessions save their results for later use. You can pass `cache_dir` to `patchlens.open()` when opening a session created with a custom cache directory. The two pseudocode sides report `ok`, `timeout`, `error`, or `unavailable`.

### Compute saved syntax-tree edits / 计算已保存的语法树编辑

For a pair of local PLX files, use `GhidraBackend.decompile(binary, plx, rvas, timeout_s=30)` with the relevant function entry RVAs on each side. Then call `patchlens._core.diff_pseudocode(str(old_plx), str(new_plx), str(session.path), [match_id])`. It returns the number of function pairs compared. Read their saved edits with this query.

```sql
SELECT op, old_line, new_line, detail FROM ast_edit
WHERE match_id = ? ORDER BY rowid;
```

Each comparison uses the saved trees. A pair with an absent side or missing tree is skipped. A pair with two equivalent trees counts as compared and has zero edits.

对本机两份 PLX，先用 `GhidraBackend.decompile(binary, plx, rvas, timeout_s=30)` 按函数入口 RVA 保存两侧语法树，再调用 `patchlens._core.diff_pseudocode(str(old_plx), str(new_plx), str(session.path), [match_id])`。返回值是已比较的函数对数，编辑保存在 `ast_edit` 表中。缺一侧或缺语法树的函数对会跳过。有两棵等价语法树的函数对会计入比较数量，且没有编辑。

## Export a comparison report

```sh
patchlens report comparison.pldb -f html -o comparison.html
patchlens report comparison.pldb -f json -o comparison.json
patchlens report comparison.pldb -f md -o comparison.md
patchlens report comparison.pldb -f sarif -o comparison.sarif
patchlens report comparison.pldb -f bindiff -o comparison.BinDiff
```

Open the HTML file locally to review candidates and their block, instruction, and pseudocode changes. Use `patchlens.report(session)` to write HTML beside the session from Python, or `function.to_html("function.html")` for one function. `just test-browser` checks the offline report in Playwright Chromium. [JSON report format](schemas/triage-v1.schema.json)

Markdown reports carry the same sections as HTML for review threads and wikis. SARIF 2.1.0 lists each ranked change with its strongest rule, CWE tags, and function address for code scanning dashboards. The BinDiff 8 results database holds the one-to-one function, block, and instruction matches; it reads the cached analysis exports, and BinDiff needs `<filename>.BinExport` files from BinExport beside it to open the diff. [Report conventions](docs/design/patchlens-design.md)

## Test structural rules

From a project checkout, run the 13 built-in rules against their positive and negative examples. Each example compares a pair of small synthetic PLX fixtures through the native matcher and differ.

```sh
patchlens rules test
patchlens --json rules test generic.null-check
```

Use `--rules-dir` to load local YAML definitions and `--project-root` to locate the checkout's examples and fixtures. A malformed rule reports its file and line. The test command exits with code 5 when a definition is invalid or a case disagrees with its expected result. [Rule schema](schemas/rule-v0.schema.json) · [Test report schema](schemas/rules-test-v1.schema.json)

## Function features

Rust callers can run `features::compute(&plx, &FeatureConfig::default())` to compute per-function and per-block signatures, CFG metrics, reference sets, and MinHash sketches. Run `RAYON_NUM_THREADS=8 cargo bench --locked -p features --bench compute_30k` for the Criterion benchmark on 30,000 generated functions.

With features from each PLX, `matcher::match_anchors` finds one-to-one pairs using names, exact hashes, and unique reference signatures. Each anchor records the stage and the evidence used to select it.

`matcher::match_functions` uses those anchors to propagate through resolved calls and assign the remaining candidates by similarity and confidence. It accepts optional known pairs through `MatchConfig::seed_pairs` and returns stable, one-to-one results with their evidence.

`MatchResult::matches` also records probable inlining, extraction, and merging when a changed call and body features support the relation. Remaining standalone changes are recorded as additions or removals. Use `MatchKind::Matched` when you need only the one-to-one pairs.

`differ::diff_function` compares paired functions and returns block alignments, edge changes, normalized instruction and operand edits, and call changes. Its `changed` and `layout_only` flags distinguish edits from a pure layout change. Run `cargo bench --locked -p differ --bench diff_2000` to check the generated 2,000-block comparison.

## Synthetic samples

With Docker running, `just synth` builds debug and stripped sample pairs for ELF x86_64 (GCC and Clang), ELF aarch64, and PE x64 with PDBs. It writes the artifacts and their SHA-256 manifest to `testdata/synth/out/`. The toolchain image uses `linux/amd64`, so hosts with other architectures need amd64 emulation enabled in Docker.

Use `just synth <output-directory> --no-cache` for a clean build in a separate directory. Each build verifies the target matrix, debug data, hashes, and the expected behavior and compiled differences in the six noise controls. [Ground truth](testdata/synth/truth.json)

Stripped samples retain native unwind tables so Ghidra can recover boundaries for the uncalled shared helpers. The corpus test checks their inferred entries against the same-side debug build.

## Ghidra structural export

Install JDK 21 and run `bash scripts/install-ghidra.sh <install-directory>` to install the pinned Ghidra release. Set `GHIDRA_INSTALL_DIR` to that directory, then install the PyGhidra wheels bundled with the release into the environment created by `just setup`. The integration tests use GNU `objcopy` and `readelf` to prepare detached debug fixtures.

```sh
uv pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
just synth
just test-ghidra
```

For end-to-end Rust reader verification, set `PATCHLENS_PLX_CORPUS` to a fresh writable directory when running `just test-ghidra`. Keep that setting for `cargo test --locked -p plx --test generated_corpus -- --ignored`, which checks every file from the generated corpus through the Rust API.

With the same PLX corpus, run `cargo test --locked -p matcher --test generated_corpus -- --ignored --nocapture` to check precision, F1, and determinism. Set `PATCHLENS_MATCHER_PREDICTIONS` to a new TSV path when running this test to save predictions. With `llvm-pdbutil` available, run `uv run --locked --no-sync python scripts/bench_matcher_synth.py <manifest.json> <predictions.tsv>` to measure them using the synthetic baseline's metrics.

The Python backend exports structural PLX v1 data. `GhidraBackend(cache_dir).export_cached(binary)` reuses validated results and the corresponding Ghidra project. The cache records the input SHA-256, backend version, analysis options, and local symbol inputs. Pass `SymbolConfig(directory=...)` to select a directory containing a same-stem PDB or a detached ELF debug file.

For x86_64 and AArch64, PLX preserves the original disassembly and records normalized instruction tokens with symbolic targets and bounded immediates. Its `tag` table records observed compiler instrumentation, feature checks, and thunks alongside the code. The exporter refreshes cached PLX files when the structural export revision changes.

## IDA Pro backend

With IDA Pro 9, `--backend ida` analyzes binaries with idalib instead of Ghidra, for example `patchlens diff old.so new.so --backend ida`. Install the `idapro` package in the PatchLens environment and activate it for your IDA installation, then check the setup:

```sh
uv pip install idapro
uv run --locked --no-sync python "<IDA directory>/idalib/python/py-activate-idalib.py"
uv run --locked --no-sync python -m patchlens.backends.ida.export --version
```

Analysis and decompilation run in separate processes. The IDA database is kept in the cache next to the PLX, so pseudocode is decompiled later from a private copy without analyzing again. With a Hex-Rays license, function views show the Hex-Rays pseudocode and map its lines to blocks; each function has its own time limit. The PLX uses the same addresses and normalization as the Ghidra backend. Run `just test-ida` on a licensed machine to check the backend against the Ghidra results. [IDA backend conventions](docs/design/patchlens-design.md)

## Binary Ninja backend

With a Binary Ninja Commercial or Ultimate license, `--backend binja` analyzes binaries with its headless API, for example `patchlens diff old.so new.so --backend binja`. Install the `binaryninja` Python API into the PatchLens environment with the script that ships with Binary Ninja, then check the setup:

```sh
uv run --locked --no-sync python "<Binary Ninja directory>/scripts/install_api.py"
uv run --locked --no-sync python -m patchlens.backends.binja.export --version
```

Analysis runs in a separate process without your Binary Ninja settings and plugins, symbol servers or debuginfod; only the local PDB or DWARF files that PatchLens finds are loaded. The PLX uses the same addresses and normalization as the Ghidra backend and records Medium Level IL operation counts as its IR summary. This backend exports no pseudocode, so function views compare assembly. Run `just test-binja` on a licensed machine to check the backend against the Ghidra results. [Binary Ninja backend conventions](docs/design/patchlens-design.md)

## Synthetic baselines

Run `just synth` first. Install GhIDriff 1.0.0 in its own Python environment with the PyGhidra wheel bundled with Ghidra 12.1.4. Set `PATCHLENS_GHIDRIFF` to that environment's `ghidriff` executable, or place it on `PATH`. [GhIDriff releases](https://github.com/clearbluejar/ghidriff/releases)

For BinDiff, install the native BinDiff 8 command and the BinExport extension for your Ghidra installation. Set `PATCHLENS_BINDIFF` to the native executable if it is outside `PATH`. The prototype toolchain builds the pinned BinExport source against the repository's Ghidra release. Its Docker build uses `bench/prototypes` as the build context and places the extension under `/opt/ghidra/Ghidra/Extensions/BinExport`. PE benchmarks also use `llvm-pdbutil` to read the reference PDBs. Use `PATCHLENS_LLVM_PDBUTIL` to select its executable. [BinDiff releases](https://github.com/google/bindiff/releases) · [Prototype toolchain](bench/prototypes/Dockerfile)

```sh
uv run --no-sync patchlens bench run testdata/synth/out/manifest.json --tool ghidriff
uv run --no-sync patchlens bench run testdata/synth/out/manifest.json --tool bindiff --json
```

The default compares stripped GCC x86_64 samples. Use `--target`, `--symbols`, and repeatable `--case` to select inputs. Each report includes per-case F1, Top-1/5/25, reciprocal rank, and elapsed comparison time. The summary averages matching F1 across all selected cases and averages ranking metrics across patch cases. For reproducibility, compare those quality metrics across runs and record wall-clock time separately. [Benchmark report schema](schemas/bench-v1.schema.json)

Use `--tool patchlens` to measure PatchLens on the same inputs, then pass the three JSON reports to `patchlens bench compare` to write Markdown. Add `--features <path>` to a PatchLens run to write labeled rows for `scripts/fit_weights.py`, which fits the confidence and score weights shipped in `python/patchlens/data/weights.json`. / 用 `--tool patchlens` 测量同组输入，再将三份 JSON 报告交给 `patchlens bench compare` 生成 Markdown。PatchLens 运行加 `--features <路径>` 可写出带标签的特征，供 `scripts/fit_weights.py` 拟合随包发布的置信度与评分权重。

Each pull request runs 10 synthetic pairs with its base commit and with its own changes, and `patchlens bench gate` fails the check when Match F1, Top-1, Top-5, Top-25 or MRR drops by more than 0.02. A self-hosted machine runs every synthetic pair nightly and publishes the results. / 每个拉取请求分别用基线提交和自身改动运行 10 对合成样本，Match F1、Top-1、Top-5、Top-25 或 MRR 任一项下降超过 0.02 时，`patchlens bench gate` 使检查失败。自托管机器每晚运行全部合成样本并发布结果。[Benchmark commands and results / 基准命令与结果](docs/bench/README.md)

## Local session workbench / 本地会话工作台

Build the Web interface and run triage to save the session's ranked candidates. `serve` binds to `127.0.0.1` and prints the address and a separate access token. Open the address in your browser and enter that token. You can open another local `.pldb` from the page.

先构建 Web 界面，再运行研判保存候选排名。`serve` 只监听 `127.0.0.1`，并分别输出地址和访问令牌。在浏览器打开地址并输入令牌，即可查看会话，也可从页面打开另一份本地 `.pldb`。

```sh
just build-web
uv run --locked --no-sync patchlens triage comparison.pldb
uv run --locked --no-sync patchlens serve comparison.pldb
```

The overview shows the comparison counts and ranked candidates. Sort and filter by function, module, or rule, then expand an individual score for its breakdown. Use `Authorization: Bearer <token>` for direct API calls, including `/openapi.json`. `--port 0` selects an available local port.

总览显示比较统计和候选排名。候选可排序，并按函数名、模块或规则筛选；展开分数可查看评分分解。直接访问 API 时，包括 `/openapi.json`，需传入 `Authorization: Bearer <令牌>`。使用 `--port 0` 可选取空闲的本地端口。

Open a candidate's control-flow graph to compare the two sides. Pan and zoom together, or select a block to highlight its counterpart. After `just build-web`, HTML reports embed the same interactive graph and can be opened offline.

从候选表打开控制流图后，可以同步平移和缩放两侧，也可选中块以高亮对应位置。运行 `just build-web` 后生成的 HTML 报告包含同一套交互图，可断网打开。

The detailed workbench highlights the selected block's instruction and mapped pseudocode lines in the two merge views. It also shows saved call neighborhoods, rule evidence, and review notes and verdicts stored in the session.

在详细工作台中选中块后，两组差异视图会高亮对应的指令和已映射的伪代码行。面板也显示已保存的调用邻域、规则证据，以及保存在会话中的备注和结论。

The workbench and HTML report show the measured noise percentage for the session and each candidate. The JSON report carries the same ratios. They reflect the saved evidence for changes such as compiler instrumentation, telemetry, inlining, and version metadata.

工作台和 HTML 报告会显示会话和各候选函数的噪声比例，JSON 报告也包含相同数值。这些比例来自会话保存的证据，例如编译器插桩、遥测、内联和版本元数据。

To package the built Web interface in a local wheel, run `just build-web` followed by `uv build --wheel`. / 要将构建后的 Web 界面打包进本地 wheel，请先运行 `just build-web`，再运行 `uv build --wheel`。

## Disassembler plugins / 反汇编器插件

The IDA Pro 9, Binary Ninja and Ghidra plugins color the changed, added and removed functions and blocks of a session, and keep the disassembler's cursor in step with the workbench: select a block in the control-flow graph and the disassembler jumps there, move in the disassembler and the workbench selects the matching block. Start `patchlens serve` first, run `just package-plugins` to build the three packages in `target/plugins/`, and follow the [plugin guide](plugins/README.md) to install them.

IDA Pro 9、Binary Ninja 和 Ghidra 插件给会话中有变化、新增和删除的函数与块着色，并让反汇编器的光标与工作台同步：在控制流图中选中块时反汇编器跳到该处，在反汇编器中移动时工作台选中对应的块。先启动 `patchlens serve`，运行 `just package-plugins` 在 `target/plugins/` 生成三个插件包，再按[插件说明](plugins/README.md)安装。

## Project resources

- [Documentation site](https://flamingoff.github.io/PatchLens/)
- [Installation, tutorials and reference](docs/guide/en/index.md)
- [Design and task list](docs/design/patchlens-design.md)
- [Contribution workflow](AGENTS.md)
- [Apache License 2.0](LICENSE)
