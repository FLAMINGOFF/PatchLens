# 基准测试 / Benchmarks

## 缓存分析性能 / Cached-analysis performance

`bench run OLD.plx --tool patchlens --performance NEW.plx --json` 测量缓存输入的对比、研判和 JSON 报告。 / The performance mode measures comparison, triage and JSON reporting on cached inputs. [复现命令与结果 / Reproduction and results](v1-01.md)

## M1 合成样本 / M1 synthetic benchmark

[生成的完整对比表 / Generated comparison table](synthetic-m1.md)

对比覆盖 19 对 x86-64 GCC ELF 去符号样本，其中 13 对有修复标签，6 对为负对照。运行工具使用去符号的二进制；同批次带符号的对应文件仅用来读取真值 RVA。两份文件的代码布局一致时才使用这组标签。

The benchmark covers 19 stripped x86-64 GCC ELF pairs, including 13 labeled patch pairs and six negative controls. The tools compare the stripped binaries. The matching debug builds supply the reference RVAs after the runner confirms that their code layout matches.

`--symbols debug` 选择带调试信息的构建。各工具按自己的配置加载外部符号，GhIDriff 适配器关闭了外部符号加载。

`--symbols debug` selects the debug build. Each tool applies its own external symbol settings. The GhIDriff adapter disables external symbol loading.

先安装 GhIDriff 和 BinDiff 的适配工具，并配置 Ghidra 和 JDK。以下命令使用全新 PatchLens 缓存测量首次分析。用同一缓存复跑可单独测量缓存后的耗时。[环境配置](../../README.md#synthetic-baselines)

Install the GhIDriff and BinDiff adapters and configure Ghidra and the JDK. These commands use a fresh PatchLens cache to include the first analysis. Repeat with the same cache to measure a cached run separately. [Environment setup](../../README.md#synthetic-baselines)

```sh
bench_dir=$(mktemp -d)
just synth "$bench_dir/synth"
for tool in ghidriff bindiff patchlens; do
  uv run --locked --no-sync patchlens --cache-dir "$bench_dir/cache" \
    bench run "$bench_dir/synth/manifest.json" --tool "$tool" \
    --target elf-x86_64-gcc --symbols stripped --json > "$bench_dir/$tool.json"
done
uv run --locked --no-sync patchlens bench compare \
  "$bench_dir/ghidriff.json" "$bench_dir/bindiff.json" "$bench_dir/patchlens.json" \
  -o docs/bench/synthetic-m1.md
```

三种工具都在同一标注范围计算一对一匹配 F1。基线按相似度升序排列；PatchLens 采用研判候选的顺序。匹配指标对所有样本取平均，修复定位指标只对有修复真值的样本取平均。修复函数不在候选列表时，三个 Top-K 均计为未命中，MRR 计为 0。

All three tools calculate one-to-one match F1 over the same labeled scope. Baselines rank ascending by similarity, and PatchLens uses its triage order. Matching is averaged across all cases. Ranking is averaged over cases with reference fixes. A missing fix contributes zero to each Top-K metric and MRR.

耗时为各样本比较耗时之和，包含工具所需的分析和 PatchLens 研判。清单校验、查找标签和表格写入在计时区间外。比较命令核对三份结果的样本编号、目标、符号配置和真值范围；运行者负责用同一清单和真值生成这三份结果。

Time is the sum of comparison wall times per case, including tool analysis and PatchLens triage. Manifest validation, symbol lookup, and table generation happen outside the timed interval. The comparison command checks the case IDs, build targets, symbol profiles, and which cases have fix labels. Use the same manifest and labels for all three reports.

## PatchBench 真实样本 / PatchBench real samples

清单在 [bench/manifests/patchbench-v0.yaml](../../bench/manifests/patchbench-v0.yaml)，只记录版本、KB 和 SHA-256。`patchlens bench fetch <清单>` 按 SHA-256 在 Winbindex 里查出时间戳和映像大小，从微软符号服务器下载二进制和 PDB，核对哈希后放进本地缓存 `<缓存>/patchbench/`，不入库。网络失败的样本记为 failed，命令最后以退出码 4 结束；已缓存且哈希一致的样本不再联网。目前只下载 Windows 样本，Linux 和固件样本标为 skipped。

`patchlens bench run <清单> --tool patchlens` 读取缓存中的文件，用 PDB 公共符号标出函数：匹配 F1 以两侧名称唯一的函数为真值，修复函数按清单中的名称在新版 PDB 里查找，C++ 修饰名也能匹配 `类::方法` 或单独的方法名。真值的 `labeled_by` 仍是 `draft:`/`pending:` 占位时，必须加 `--allow-unreviewed` 才会运行，结果只能作参考。

The manifest at [bench/manifests/patchbench-v0.yaml](../../bench/manifests/patchbench-v0.yaml) records versions, KBs and SHA-256 digests only. `patchlens bench fetch <manifest>` looks up each digest's timestamp and image size in Winbindex, downloads the binary and its PDB from the Microsoft symbol server, checks the hash and stores both under `<cache>/patchbench/`, outside the repository. Samples whose download fails are reported as failed and the command exits with code 4; cached samples with matching hashes need no network. Only Windows samples are downloaded today; Linux and firmware samples are reported as skipped.

`patchlens bench run <manifest> --tool patchlens` reads the cached files and labels functions from PDB public symbols. Matching F1 uses functions whose names are unique on both sides, and fixed functions are looked up by name in the new PDB, where a C++ decorated name also matches `Class::Method` or the bare method name. While `labeled_by` still holds `draft:`/`pending:` placeholders, the run needs `--allow-unreviewed` and its numbers are only indicative.

```sh
# 一条命令：下载并跑 PatchLens / One command: fetch and run PatchLens
just patchbench bench/manifests/patchbench-v0.yaml work/patchbench --allow-unreviewed
# 校验清单与缓存 / Validate the manifest and the cache
uv run --locked --no-sync python -m scripts.check_patchbench bench/manifests/patchbench-v0.yaml --cache-dir ~/.cache/patchlens/patchbench
```

## 权重拟合 / Weight fitting

`--features` 让 PatchLens 运行额外写出带标签的 JSON Lines 特征：标注范围内每个候选的规则得分和四个未加权评分项，以及每个一对一配对的置信度输入。`scripts/fit_weights.py` 按样本划分训练集和测试集，在训练集上交叉验证后拟合置信度系数和评分权重，再在测试集上与手工权重比较。[权重拟合约定](../design/patchlens-design.md)

`--features` makes a PatchLens run also write labeled JSON Lines rows: the rule score and four unweighted score terms of each candidate in the labeled scope, and the confidence inputs of each one-to-one match. `scripts/fit_weights.py` splits cases into training and test sets, cross-validates on the training cases, fits the confidence coefficients and score weights, and compares them with the manual weights on the test cases.

```sh
for symbols in stripped debug; do
  uv run --locked --no-sync patchlens --cache-dir "$bench_dir/cache" \
    bench run "$bench_dir/synth/manifest.json" --tool patchlens \
    --symbols "$symbols" --features "$bench_dir/$symbols.jsonl" --json \
    > "$bench_dir/patchlens-$symbols.json"
done
uv run --locked --no-sync python scripts/fit_weights.py \
  "$bench_dir/stripped.jsonl" "$bench_dir/debug.jsonl" -o "$bench_dir/weights.json"
```

固定种子 `--seed`（默认 20251204）后，相同输入生成逐字节相同的权重文件。合成样本上手工权重已经全部首位命中，拟合结果的 `fit.accepted` 为假，随包权重保持手工值。只有 PatchBench 测试集的 Top-5 高于手工权重时才替换 `python/patchlens/data/weights.json`。[人工待办](../human-todo.md)

With a fixed `--seed` (default 20251204), the same inputs produce a byte-identical weights file. The manual weights already rank every synthetic fix first, so the synthetic fit reports `fit.accepted` as false and the shipped weights stay manual. Replace `python/patchlens/data/weights.json` only when the fitted weights improve Top-5 on the PatchBench test cases. [Manual tasks](../human-todo.md)

## 回归门禁 / Regression gate

每个拉取请求都在 CI 的 “Benchmark gate” 作业中跑 [`bench/suites/pr.toml`](../../bench/suites/pr.toml) 的 10 对合成样本：GCC x86-64 去符号、PE x64 去符号和 AArch64 带符号三组，共 7 对补丁样本和 3 个噪声对照。作业用拉取请求里的构建脚本和真值生成同一批样本，分别安装基线提交和拉取请求的 PatchLens，各用一个新的缓存目录运行，再交给 `patchlens bench gate` 比较。PLX 缓存键不含导出器代码，共享缓存会让导出器的改动看不出来，所以两边不共用缓存。

Every pull request runs the 10 synthetic pairs in [`bench/suites/pr.toml`](../../bench/suites/pr.toml) in the CI job “Benchmark gate”: stripped GCC x86-64, stripped PE x64 and AArch64 with debug information, seven patch cases and three noise controls in all. The job builds one set of samples with the pull request's build script and labels, installs PatchLens from the base commit and from the pull request, runs each with its own fresh cache, and compares the two results with `patchlens bench gate`. The PLX cache key does not cover the exporter code, so a shared cache would hide exporter changes.

`bench gate` 对比 Match F1、Top-1、Top-5、Top-25 和 MRR 五项汇总指标。任一项比基线低超过 `--threshold`（默认 0.02，即 2 个百分点）时退出码为 5，作业失败。两边的样本、构建目标、符号配置或有无修复标签不一致时退出码为 2。耗时只记录，不参与判断。`--markdown` 写出中英文摘要，CI 将它放进作业摘要；`--json` 按 [`bench-gate-v1`](../../schemas/bench-gate-v1.schema.json) 输出。

`bench gate` compares five summary metrics: Match F1, Top-1, Top-5, Top-25 and MRR. When any of them falls more than `--threshold` (default 0.02, two percentage points) below the baseline, it exits with code 5 and the job fails. It exits with code 2 when the two sides differ in cases, build targets, symbol profiles or which cases have fix labels. Elapsed time is reported but not gated. `--markdown` writes a bilingual summary, which CI adds to the job summary, and `--json` follows [`bench-gate-v1`](../../schemas/bench-gate-v1.schema.json).

```sh
bench_dir=$(mktemp -d)
just synth "$bench_dir/synth"
run_suite() {
  uv run --locked --no-sync python scripts/bench_suite.py bench/suites/pr.toml \
    "$bench_dir/synth/manifest.json" --patchlens "$1/.venv/bin/patchlens" \
    --cache-dir "$bench_dir/cache-$2" --out "$bench_dir/$2.json"
}
run_suite ../patchlens-base base  # 已运行 uv sync 的基线提交检出 / a synced checkout of the base commit
run_suite "$PWD" head
uv run --locked --no-sync patchlens bench gate "$bench_dir/head.json" \
  --baseline "$bench_dir/base.json" --markdown "$bench_dir/gate.md"
```

`scripts/bench_suite.py` 只用标准库，可以驱动任意版本的 `patchlens` 命令；它按组调用 `bench run --tool patchlens --json`，把结果写成 [`bench-suite-v1`](../../schemas/bench-suite-v1.schema.json)。`bench gate` 也接受单份 `bench run` 报告，多份输入按构建目标、符号配置和样本合并。

`scripts/bench_suite.py` uses only the standard library, so it can drive any version's `patchlens` command. It calls `bench run --tool patchlens --json` once per group and writes [`bench-suite-v1`](../../schemas/bench-suite-v1.schema.json). `bench gate` also accepts single `bench run` reports and merges several inputs by build target, symbol profile and case.

在本地 10 对样本的首次分析共 189 秒（4 CPU），复用缓存后约 4 秒。同一提交冷缓存和热缓存两次运行的指标完全一致，10 对样本当前全部首位命中，Match F1 均为 1。

On a 4-CPU development machine, the first analysis of the 10 pairs took 189 seconds and a cached run about 4 seconds. A cold and a warm run of the same commit gave identical metrics. All 10 pairs currently rank their fix first with a Match F1 of 1.

## 夜间全量 / Nightly run

`.github/workflows/nightly.yml` 每天 16:17 UTC 在带 `patchlens-bench` 标签的自托管机器上跑 [`bench/suites/nightly.toml`](../../bench/suites/nightly.toml)：四个构建目标、去符号和带符号的全部合成样本，共 152 对，每次用新的缓存。结果与 `bench-results` 分支上的 `baseline.json` 比较，然后连同门禁结果发布到该分支；文档站的 Docs 工作流随后把这些页面放在 [`/bench-results/`](https://flamingoff.github.io/PatchLens/bench-results/) 下。门禁通过时这次运行成为新基线；未通过时基线不变，作业在发布后失败。有意接受的指标下降或样本变化，用手动触发并勾选 `baseline` 把那次运行设为新基线。仓库变量 `PATCHLENS_NIGHTLY_BENCH` 为 `true` 时才运行，拉取请求不会在这台机器上执行。PatchBench 清单和 `bench fetch` 合入后，夜间运行再加入真实 CVE 样本。[人工待办](../human-todo.md)

`.github/workflows/nightly.yml` runs [`bench/suites/nightly.toml`](../../bench/suites/nightly.toml) at 16:17 UTC every day on a self-hosted machine labeled `patchlens-bench`: all 152 synthetic pairs across the four build targets, stripped and with debug information, with a fresh cache each time. It compares the result with `baseline.json` on the `bench-results` branch and publishes both the run and the gate outcome to that branch. The Docs workflow then serves those pages at [`/bench-results/`](https://flamingoff.github.io/PatchLens/bench-results/) on the documentation site. A run that passes becomes the new baseline. A failing run leaves the baseline unchanged and fails the job after publishing. To accept an intended drop or a changed set of cases, start the workflow manually with `baseline` checked. The job runs only when the repository variable `PATCHLENS_NIGHTLY_BENCH` is `true`, and pull requests never run on that machine. Real CVE samples join the nightly run once the PatchBench manifest and `bench fetch` are merged. [Manual tasks](../human-todo.md)

`scripts/bench_publish.py` 写出 `nightly/<日期>-<提交>.json`、`latest.json`、`baseline.json`、按时间倒序的 `history.json`（`patchlens.bench-history/v1`）和中英文 `index.html`。同样的输入生成同样的文件。

`scripts/bench_publish.py` writes `nightly/<date>-<commit>.json`, `latest.json`, `baseline.json`, `history.json` (`patchlens.bench-history/v1`, newest first) and a bilingual `index.html`. The same inputs produce the same files.

## PatchBench 人工复核 / PatchBench manual review

V1-02 材料用于离线核对平台覆盖、已审案例与负对照数量。 / The V1-02 materials provide an offline check of platform coverage and reviewed patch and control counts. [模板与验收步骤 / Template and review steps](patchbench-v1-review.md)

## 已记录的环境 / Recorded environment

- Linux x86-64, AMD EPYC 9V74, 4 CPU quota, 16 GiB memory limit
- PatchLens 0.1.0, Ghidra 12.1.4, Temurin 21.0.13.1+2, PyGhidra 3.1.0
- GhIDriff 1.0.0 and BinDiff 8 (build 568181968)
- Synthetic build manifest SHA-256 `506a74c5410b23468e2d41c6cfacddd9f556641129795d8d6c46e0f47aa9f1a2`
- Reference labels SHA-256 `95212624e6711650e3c42d810c32c9668501d2faa8a1e0f4cb9a88d66c6df943`

三种工具在隔离目录中运行，部分运行时段重叠。表格保留实测耗时，便于复核。独占机器上的性能比较需要逐个执行。

Tools ran in isolated directories with some overlap. The table preserves the recorded wall times. Run the tools sequentially on an otherwise idle machine for a performance comparison.

PatchLens 首次运行记录为 387.008 秒，复用分析缓存后为 3.079 秒。两次运行的逐样本质量指标完全一致。13 对有修复标签的样本中，12 对首位命中；去符号版本的 `safer-api` 没有命中修复函数。

PatchLens recorded 387.008 seconds on the first run and 3.079 seconds with cached analyses. Per-case quality metrics were identical. Twelve of the 13 labeled patch pairs hit at rank one. The stripped `safer-api` pair did not rank its reference fix.

真实 PatchBench v0 的对比由维护者在样本清单和真值齐备后验收。[人工待办](../human-todo.md)

The maintainer reviews the PatchBench v0 comparison after the sample manifest and reference labels are ready. [Manual tasks](../human-todo.md)

## 模型重排 / Model reranking

`bench run --tool patchlens --llm` 在每个样本研判之后，用配置文件 `[llm]` 表里的模型重排前 `rerank_top` 个候选，Top-K 和 MRR 按模型次序计算，匹配 F1 不变。JSON 结果的 `llm` 记录配置的模型、服务端回报的模型名和版本（`served_models`）、请求数、重排失败的样本和重排参数。重排失败的样本沿用研判次序。每次运行都使用新的临时会话库，因此每个样本都会重新询问模型。[LLM 重排约定](../design/patchlens-design.md)

`bench run --tool patchlens --llm` lets the model from the `[llm]` config table rerank the top `rerank_top` candidates of each case after triage. Top-K and MRR use the model order; match F1 does not change. The `llm` object of the JSON result records the configured model, the model names and versions the service reports (`served_models`), the number of requests, the cases whose reranking failed and the reranking settings. A case whose reranking fails keeps the triage order. Each run writes new temporary sessions, so every case asks the model again. [LLM reranking conventions](../design/patchlens-design.md)
