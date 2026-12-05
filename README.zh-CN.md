# PatchLens

[English](README.md)

PatchLens 对比同一二进制的两个版本：配对函数，列出基本块和指令差异，并给像安全修复的改动排序。它用 Ghidra 分析 ELF 和 PE 文件，也能读取 BinExport2 文件，可导出 HTML、JSON、Markdown、SARIF 和 BinDiff 报告，并提供本地 Web 工作台辅助研判。[文档站](https://flamingoff.github.io/PatchLens/zh/)

## 安装

每次发布都会在 PyPI 提供 Linux x86_64 与 aarch64、macOS arm64 和 Windows x64 的 abi3 轮子，支持 Python 3.11 到 3.13。用下面的命令安装最新的预发布版本。用 Ghidra 分析还需要 JDK 21 和 Ghidra，见[Ghidra 结构导出](#ghidra-结构导出)；[Docker 镜像](#docker)已包含两者。首个版本发布前，请按下一节从源码构建。

```sh
pip install --pre patchlens
patchlens --version
```

## Beta 试用

试用 Beta 请按 [试用指南](docs/beta/tester-guide.md)：安装、对比一组 Windows、Linux 或自己的构建、查看排名，然后提交 [Beta 试用反馈](https://github.com/FLAMINGOFF/PatchLens/issues/new?template=beta-feedback.yml) 表单。

## 开发环境

请安装 Rustup、本机链接器、uv、Node.js 26、Corepack 和 just。在 Windows 上，请安装包含 Windows SDK 的 MSVC 生成工具。仓库固定了 Rust 工具链和 pnpm 版本，`just setup` 使用 Python 3.12。

首次克隆后运行以下命令。初始化可能下载工具链和依赖，完成后默认测试可离线运行。

```sh
just setup
just lint
just test
uv run --no-sync patchlens --version
uv run --no-sync python -c "import patchlens._core"
```

在 `web/` 目录下运行 `corepack pnpm dev` 启动本地开发服务器，或运行 `corepack pnpm build` 生成生产构建。

运行 `just site` 把文档站构建到 `site/.vitepress/dist`。文档站直接渲染这两份 README 和基准文档，有死链时构建失败。编辑时可在 `site/` 下运行 `corepack pnpm dev` 预览。

## Docker

构建 Linux x86-64 镜像，然后用项目生成的合成样本验证。

```sh
docker buildx build --platform linux/amd64 --load -t patchlens:local .
just synth
bash scripts/test-docker-image.sh patchlens:local testdata/synth/out
```

镜像内置 PatchLens、JDK 21 和固定版本的 Ghidra，以非特权用户运行，并在 `/work` 中保存会话和分析缓存。冒烟测试以只读方式挂载合成输入，在容器断网状态下运行 `diff` 和 `triage`。

构建环境使用自定义 CA 时，可用 `--secret id=patchlens_ca,src=/path/to/ca.pem` 传入证书。

## 存储格式

PLX 保存单个文件的分析数据。Python 写入器可用 `patchlens.plx.create_plx(path)` 初始化 PLX 数据库。上下文提供启用外键检查的 SQLite 连接，成功退出后原子发布并替换已有的目标文件。[PLX v1 表结构](schemas/plx-v1.sql)

Rust 调用者可用 `plx::Plx::open` 打开 PLX，并读取程序、函数、调用图或单个函数的详细数据。详细数据包含所选函数的分块、基本块、指令、边、调用、引用和标注。可用 `Plx::all_details` 读取整库函数详情，用 `Plx::with_snapshot` 将多次读取放到同一个 SQLite 快照。运行 `cargo bench --locked -p plx --bench read_30k` 可测量生成的 3 万函数库的完整读取耗时。

会话库（`.pldb`）保存一次对比的结果。[会话库 v1 表结构](schemas/pldb-v1.sql)

Rust 的 `pldb::match_and_diff` 或 Python 的 `patchlens._core.match_and_diff(old_plx, new_plx, out_pldb, "{}")` 可用两个本地 PLX 生成会话库。变化函数视图包含两侧结构和已有伪代码，调用返回配对计数和阶段耗时。[会话库 JSON Schema](schemas/pldb-v1.schema.json)

## 对比本地文件

```sh
patchlens analyze old.so --backend ghidra
patchlens --json diff old.so new.so -o comparison.pldb --symbols auto
```

可直接对比已有的 PLX。`--symbols` 接受 `auto`、`none` 或本地符号目录。用 `--cache-dir` 或 `PATCHLENS_CACHE_DIR` 选择分析缓存目录，用 `--config` 选择 TOML 配置。[命令行和配置规格](docs/design/patchlens-design.md)

也可直接对比 IDA Pro、Ghidra 或 Binary Ninja 的 BinExport 导出器生成的 BinExport2 文件，例如 `patchlens diff old.so.BinExport new.so.BinExport`。原二进制放在同一目录、名称为文件中记录的名称或去掉 `.BinExport` 后的文件名时，PatchLens 核对它的 SHA-256 和代码字节，并从中读取基址、格式、导出表和调试信息。没有原二进制时，基址取最低的已装载节区，只有库函数和导入名称能作为匹配锚点。`--backend binexport` 让二进制输入改用同目录的 `<文件名>.BinExport` 或 `<主干名>.BinExport`，不运行 Ghidra。BinExport 不含伪代码，函数视图只显示汇编差异。BinDiff 结果库导出读取按二进制哈希缓存的分析结果，暂不支持由 `.BinExport` 输入生成的会话，这时可直接用 BinDiff 打开这两个文件。[BinExport 导入约定](docs/design/patchlens-design.md)

```python
import patchlens

session = patchlens.diff("old.plx", "new.plx", out="comparison.pldb")
print(session.summary())
session = patchlens.open("comparison.pldb")
```

## 获取 Windows 补丁

```sh
patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/
patchlens diff work/old/clfs.sys work/new/clfs.sys -o clfs.pldb
```

命令从 MSRC CVRF 接口读取 CVE 的标题、影响类型、CWE 和修复更新，再从 Winbindex 选出修复更新首次携带的版本，以及在它之前发布的最近一个不同版本。两版文件和 PDB 都从微软符号服务器下载，并按索引中的 SHA-256、时间戳和映像大小校验。PDB 以文件名命名并与文件放在一起，`diff` 使用默认的 `--symbols auto` 即可找到。`--os` 指定 `11-23H2`、`22H2` 等版本，默认取受影响的最新 Windows 11 版本。`work/fetch.json` 记录路径、哈希、更新编号和公告信息。响应缓存在 `<缓存目录>/fetch/http`，同一请求再次运行不访问网络，`--refresh` 强制重新下载。网络失败时退出码为 4。[fetch.json 结构](schemas/fetch-v1.schema.json)

## 获取 Linux 软件包更新

```sh
patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 \
  --cve CVE-2023-38545 -o work/
patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 \
  work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o curl.pldb
```

`--package` 填二进制包名（不是源码包名），`--old` 和 `--new` 填完整的包版本号。Debian 软件包从 snapshot.debian.org 下载，加 `--distro ubuntu` 时从 Launchpad 下载，每个软件包都按软件源列出的哈希校验，调试文件按 Build ID 校验。包里的每个 ELF 文件按包内路径保存到 `work/old/` 和 `work/new/`。`--file` 只保留指定的文件；版本后缀变了的共享库仍与对应文件配对。调试文件先从 debuginfod 取，再从同版本的 `-dbgsym` 包取，保存在各 ELF 文件同目录的 `.build-id/` 下，`diff` 使用默认的 `--symbols auto` 即可找到。`--debuginfod` 指定其他服务器，`--no-debuginfod` 不查询服务器。找不到调试信息的文件会列在标准错误中。`--cve` 把 NVD 公告写进 `work/fetch.json`，该文件可作为 `triage --advisory` 的输入。缓存、`--refresh` 和退出码与 Windows 获取相同。[Linux 获取约定](docs/design/patchlens-design.md)

## 解包固件更新

```sh
patchlens fetch firmware --old router-1.0.bin --new router-1.1.bin -o work/
```

命令对两个镜像运行 [unblob](https://github.com/onekey-sec/unblob)，把解出的每个普通文件复制到 `work/old/` 和 `work/new/`。请按 unblob 文档安装它和各个解包工具，例如 SquashFS 需要的 sasquatch。命令依次使用 `--unblob`、`PATCHLENS_UNBLOB` 和 `PATH` 上的 `unblob`。unblob 按字节范围命名切出的碎片，而两版的偏移通常不同，所以复制时去掉字节范围，同一文件在两版中得到同一路径。链接和特殊文件会跳过。`work/fetch.json` 按 SHA-256 统计未变、修改、新增和删除的文件数，并列出内容变化或只在一侧出现的 ELF 文件，命令也会打印这些文件。镜像也可以是 https 地址，经缓存下载，`--old-sha256` 和 `--new-sha256` 可校验。unblob 无法运行或失败时退出码为 3；unblob 报错但解出了文件时，该侧记为不完整。[固件获取约定](docs/design/patchlens-design.md)

## 对比两个目录树

```sh
patchlens diff-tree work/old work/new -o fw.pldb
patchlens triage fw.pldb --top 10
```

`diff-tree` 按相对路径配对两个目录中的文件，例如 `fetch firmware` 或 `fetch linux` 写出的两棵目录树。内容相同的文件和只在一侧出现的文件只记录、不分析。每对内容变化的 ELF 或 PE 文件像 `diff` 一样分析和对比，多对同时进行（`-j` 设定并发数，默认最多 4），全部写进同一个会话库。之后研判把所有文件的变化放在一起排序，每个候选都标明所在文件。链接和特殊文件会忽略。某对文件失败时命令停止并报告该文件。[目录对比结果 Schema](schemas/diff-tree-v1.schema.json)

```python
session = patchlens.diff_tree("work/old", "work/new", out="fw.pldb")
for candidate in session.candidates(top=5):
    print(candidate.rank, candidate.file, candidate.new.name)
```

## 会话变更排序

```sh
patchlens triage comparison.pldb --top 10
patchlens --json triage comparison.pldb --top 5 --advisory CVE-2025-29824
```

研判使用会话里已有的对比结果，把候选、分数分解和规则证据写回会话库。`--top` 控制显示条数。Python 会话提供相同的排序结果。[研判报告格式](schemas/triage-v1.schema.json)

可达性项按攻击面入口到函数的调用距离计算。入口包括导出函数、程序入口，以及名称表明是 IOCTL 分发、RPC 接口、系统调用或解析函数的函数。`--advisory` 接受 CVE 编号、`fetch.json` 或本地公告文件。CVE 编号先查 MSRC，再查 NVD，响应与 fetch 共用缓存。公告项衡量函数与公告的吻合度：CWE 和影响类型对照命中的规则，函数名对照公告关键词，文件名对照受影响组件。会话会保存所用公告，之后的研判沿用它。[公告文件格式](schemas/advisory-v1.schema.json)

```python
for candidate in session.candidates(top=10):
    print(candidate.rank, candidate.score, candidate.new.name, candidate.breakdown)
```

## 用模型解释靠前的候选

模型辅助是可选功能，默认关闭。安装可选依赖后，把 PatchLens 指向任何 OpenAI 兼容服务即可，例如本地的 Ollama、vLLM 或 llama.cpp：

```sh
pip install 'patchlens[llm]'
```

```toml
# ~/.config/patchlens/config.toml
[llm]
base_url = "http://localhost:11434/v1"
model = "qwen2.5-coder:14b"
# api_key_env = "MY_MODEL_KEY"   # 或 api_key = "..."
# top = 5                        # 解释的候选数
# rerank_top = 20                # 重排的候选数；0 表示不重排
```

环境变量 `PATCHLENS_LLM_BASE_URL`、`PATCHLENS_LLM_MODEL`、`PATCHLENS_LLM_API_KEY`、`PATCHLENS_LLM_TOP`、`PATCHLENS_LLM_RERANK_TOP` 和 `PATCHLENS_LLM_TIMEOUT_S` 优先于配置表。

```sh
patchlens triage comparison.pldb --llm --preview   # 只打印请求，不发送
patchlens triage comparison.pldb --llm --yes       # 发送并打印假设卡片
```

每个靠前的候选发一个请求，只含公告摘要、规则命中和带行号的伪代码差异。不加 `--yes` 时先询问再发送，无法询问时拒绝发送。模型返回假设卡片：修复点、根因推测、触发条件、调用路径、置信度和 CWE，每条结论引用地址或差异行。校验器丢弃引用了函数以外地址或请求中没有的行的结论，没有引用的结论标为推测。卡片保存在会话库中，相同的请求不会重复发送。[请求预览格式](schemas/llm-preview-v1.schema.json)

写卡片之前，模型先借鉴 [raink](https://bishopfox.com/blog/raink-llms-document-ranking) 的方法重排前 20 个候选：打乱后分成每批 10 个，由模型给每批排序，做多遍后取平均位置，再对靠前的一半重复同样的过程，直到只剩一个。模型次序存为 `llm_rank`，确定性的 `rank` 保留，排序表增加模型名次一列，卡片写给模型排在前面的候选。某一批问三次都排不好时，研判保留确定性次序并给出提示。`batch_size`、`passes` 和 `refine_ratio` 可调整方法。`patchlens bench run --tool patchlens --llm` 按模型次序计算指标，并记录服务端回报的模型名。

```python
session.rerank()
for card in session.explain().hypotheses:
    print(card.match_id, card.validated, card.card.fix)
```

## 让 AI 智能体读取差异

`patchlens mcp` 以 stdio 方式运行 MCP（Model Context Protocol）服务，把会话提供给 AI 智能体。在 MCP 客户端里这样配置：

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

智能体可以用六个工具：`get_session`、`open_session`、`list_candidates`、`get_function_diff`、`get_pseudocode_diff` 和 `explain_candidate`，每个工具都声明了输入和输出格式。`explain_candidate` 返回 PatchLens 会发给自己模型的证据（公告摘要、规则命中和带行号的伪代码差异）、假设卡片的格式和已保存的卡片，智能体可以据此自己写解释。只有以 `patchlens mcp --llm` 启动时，客户端才能请配置的模型生成经过校验的卡片；否则不会向任何地方发送数据。

## 查看函数的伪代码差异

```python
candidate = session.candidates(top=1)[0]
function = session.function_diff(candidate)
print(function.pseudocode.unified())
```

首次请求伪代码时会使用对应的本地 Ghidra 分析工程，单函数超时为 30 秒。可写会话会保存结果，供之后读取。重新打开使用自定义缓存目录创建的会话时，可将 `cache_dir` 传给 `patchlens.open()`。两侧的伪代码状态分别为 `ok`、`timeout`、`error` 或 `unavailable`。

## 导出对比报告

```sh
patchlens report comparison.pldb -f html -o comparison.html
patchlens report comparison.pldb -f json -o comparison.json
patchlens report comparison.pldb -f md -o comparison.md
patchlens report comparison.pldb -f sarif -o comparison.sarif
patchlens report comparison.pldb -f bindiff -o comparison.BinDiff
```

在本地打开 HTML 文件，即可查看候选及其基本块、指令和伪代码变化。可用 `patchlens.report(session)` 在会话旁生成 HTML，也可用 `function.to_html("function.html")` 导出单个函数。`just test-browser` 用 Playwright Chromium 检查离线报告。[JSON 报告格式](schemas/triage-v1.schema.json)

Markdown 报告与 HTML 章节相同，适合贴到评审讨论或知识库。SARIF 2.1.0 为每个排序候选给出最强的规则、CWE 标签和函数地址，可导入代码扫描平台。BinDiff 8 结果库保存一对一的函数、基本块和指令配对，导出时读取缓存中的分析结果；BinDiff 打开时需要同目录下由 BinExport 生成的 `<文件名>.BinExport`。[报告约定](docs/design/patchlens-design.md)

## 测试结构规则

在项目检出目录中运行 13 条内置规则的正例与反例。每个用例都通过原生匹配器和差异计算对比一对小型合成 PLX 夹具。

```sh
patchlens rules test
patchlens --json rules test generic.null-check
```

用 `--rules-dir` 加载本地 YAML 定义，用 `--project-root` 定位含用例和夹具的检出目录。规则写错时会显示文件和行号。规则定义无效或用例结果与预期不符时，命令以退出码 5 结束。[规则格式](schemas/rule-v0.schema.json) · [测试报告格式](schemas/rules-test-v1.schema.json)

## 函数特征

Rust 调用者可用 `features::compute(&plx, &FeatureConfig::default())` 计算函数和基本块签名、CFG 指标、引用集合与 MinHash。运行 `RAYON_NUM_THREADS=8 cargo bench --locked -p features --bench compute_30k` 可对生成的 3 万个函数运行 Criterion 基准。

使用两份 PLX 对应的特征，`matcher::match_anchors` 可根据函数名、精确哈希和唯一引用签名生成一对一锚点。每对锚点记录匹配阶段及所用证据。

`matcher::match_functions` 从锚点沿已解析的调用传播，再根据相似度和置信度指派剩余候选。可通过 `MatchConfig::seed_pairs` 添加已知配对，返回按稳定顺序排列的一对一配对及其证据。

`MatchResult::matches` 还会根据调用变化和代码体特征记录疑似内联、提取和合并关系，其余未配对函数标为新增或删除。只需一对一配对时，筛选 `MatchKind::Matched`。

`differ::diff_function` 对比已配对的函数，返回基本块对齐、边变化、归一化指令与操作数编辑及调用变化。通过 `changed` 和 `layout_only` 判断是否只有布局变化。运行 `cargo bench --locked -p differ --bench diff_2000` 可验证 2,000 块合成函数的对比耗时。

## 合成样本

启动 Docker 后运行 `just synth`，可构建 ELF x86_64（GCC 和 Clang）、ELF aarch64 和带 PDB 的 PE x64 样本。各目标均有带符号和去符号版本，产物与 SHA-256 清单写入 `testdata/synth/out/`。工具链镜像使用 `linux/amd64`，其他架构的主机需要在 Docker 中启用 amd64 模拟。

运行 `just synth <输出目录> --no-cache` 可在独立目录中干净构建。每次构建都会验证目标组合、调试信息、哈希，以及六类噪声对照的行为和预期编译差异。[合成样本真值](testdata/synth/truth.json)

去符号样本保留原生展开表，供 Ghidra 恢复未被调用的公共辅助函数边界。语料测试用同侧带符号版本核对这些推断入口。

## Ghidra 结构导出

安装 JDK 21，并运行 `bash scripts/install-ghidra.sh <安装目录>` 安装固定版本的 Ghidra。将 `GHIDRA_INSTALL_DIR` 设为该目录，再把发行包内置的 PyGhidra wheel 安装到 `just setup` 创建的环境中。集成测试使用 GNU `objcopy` 和 `readelf` 生成独立调试信息夹具。

```sh
uv pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
just synth
just test-ghidra
```

验证导出和 Rust 读取链路时，将 `PATCHLENS_PLX_CORPUS` 指向新的可写目录，再运行 `just test-ghidra`。保持同一设置运行 `cargo test --locked -p plx --test generated_corpus -- --ignored`，可用 Rust API 检查生成语料的每个文件。

使用同一套 PLX 运行 `cargo test --locked -p matcher --test generated_corpus -- --ignored --nocapture`，可检查精确率、F1 和确定性。运行前将 `PATCHLENS_MATCHER_PREDICTIONS` 指向一个新 TSV 路径，测试会保存配对结果。安装 `llvm-pdbutil` 后，可运行 `uv run --locked --no-sync python scripts/bench_matcher_synth.py <manifest.json> <predictions.tsv>`，按合成基线的口径计算指标。

Python 后端导出 PLX v1 结构数据。`GhidraBackend(cache_dir).export_cached(binary)` 会复用已校验的结果和对应的 Ghidra 工程。缓存记录输入文件的 SHA-256、后端版本、分析选项和本地符号输入。可通过 `SymbolConfig(directory=...)` 指定包含同名 PDB 或独立 ELF 调试文件的本地目录。

对 x86_64 和 AArch64，PLX 保留原始反汇编并记录归一化指令 token，其中保留范围内的立即数，并用符号化引用表示目标。`tag` 表记录导出时识别的编译器插桩、功能检查与 thunk。结构导出修订号变化时，导出器重新生成缓存中的 PLX。

## IDA Pro 后端

有 IDA Pro 9 时，`--backend ida` 用 idalib 代替 Ghidra 分析二进制，例如 `patchlens diff old.so new.so --backend ida`。在 PatchLens 环境中安装 `idapro` 包并为本机的 IDA 激活，再检查配置：

```sh
uv pip install idapro
uv run --locked --no-sync python "<IDA 安装目录>/idalib/python/py-activate-idalib.py"
uv run --locked --no-sync python -m patchlens.backends.ida.export --version
```

分析和反编译在独立进程中运行。IDA 数据库保存在缓存中 PLX 的旁边，之后在私有副本上反编译伪代码，无需重新分析。有 Hex-Rays 许可时，函数视图显示 Hex-Rays 伪代码，并把各行映射到基本块；每个函数单独计时。PLX 的地址和归一化与 Ghidra 后端相同。在有授权的机器上运行 `just test-ida`，可对照 Ghidra 的结果检查此后端。[IDA 后端约定](docs/design/patchlens-design.md)

## Binary Ninja 后端

有 Binary Ninja 商业版或 Ultimate 版许可时，`--backend binja` 用其无头 API 分析二进制，例如 `patchlens diff old.so new.so --backend binja`。用 Binary Ninja 自带的脚本把 `binaryninja` Python API 安装到 PatchLens 环境，再检查配置：

```sh
uv run --locked --no-sync python "<Binary Ninja 安装目录>/scripts/install_api.py"
uv run --locked --no-sync python -m patchlens.backends.binja.export --version
```

分析在独立进程中运行，不读取 Binary Ninja 的用户设置和插件，也不访问符号服务器和 debuginfod，只加载 PatchLens 找到的本地 PDB 或 DWARF 文件。PLX 的地址和归一化与 Ghidra 后端相同，并把 MLIL 操作计数记为 IR 摘要。此后端不导出伪代码，函数视图比较汇编。在有授权的机器上运行 `just test-binja`，可对照 Ghidra 的结果检查此后端。[Binary Ninja 后端约定](docs/design/patchlens-design.md)

## 合成样本基线

先运行 `just synth`。将 GhIDriff 1.0.0 安装到独立 Python 环境，并在该环境安装 Ghidra 12.1.4 内置的 PyGhidra wheel。用 `PATCHLENS_GHIDRIFF` 指向该环境的 `ghidriff` 可执行文件，或将它加入 `PATH`。[GhIDriff 发行版](https://github.com/clearbluejar/ghidriff/releases)

使用 BinDiff 时，安装 BinDiff 8 的原生命令和对应 Ghidra 版本的 BinExport 扩展。如果可执行文件位于 `PATH` 之外，用 `PATCHLENS_BINDIFF` 指定它。原型工具链使用仓库固定的 Ghidra 版本构建指定版本的 BinExport。Docker 构建上下文为 `bench/prototypes`，镜像内扩展目录为 `/opt/ghidra/Ghidra/Extensions/BinExport`。PE 基准还需要 `llvm-pdbutil` 读取带符号样本的 PDB，可用 `PATCHLENS_LLVM_PDBUTIL` 指定工具路径。[BinDiff 发行版](https://github.com/google/bindiff/releases) · [原型工具链](bench/prototypes/Dockerfile)

```sh
uv run --no-sync patchlens bench run testdata/synth/out/manifest.json --tool ghidriff
uv run --no-sync patchlens bench run testdata/synth/out/manifest.json --tool bindiff --json
```

默认比较 GCC x86_64 去符号样本。可用 `--target`、`--symbols` 和可重复的 `--case` 选择样本。报告逐样本给出匹配 F1、Top-1/5/25、倒数排名与对比耗时。汇总对所有样本计算平均 F1，对补丁样本计算平均排序指标。复跑时逐项比较质量指标，墙钟耗时单独记录。[基准报告格式](schemas/bench-v1.schema.json)

PatchLens 运行加 `--features <路径>` 可写出带标签的特征，供 `scripts/fit_weights.py` 拟合随包发布在 `python/patchlens/data/weights.json` 的置信度与评分权重。

每个拉取请求分别用基线提交和自身改动运行 10 对合成样本，Match F1、Top-1、Top-5、Top-25 或 MRR 任一项下降超过 0.02 时，`patchlens bench gate` 使检查失败。自托管机器每晚运行全部合成样本并发布结果。[基准命令与结果](docs/bench/README.md)

## 反汇编器插件

IDA Pro 9、Binary Ninja 和 Ghidra 插件给会话中有变化、新增和删除的函数与块着色，并让反汇编器的光标与 Web 工作台同步：在控制流图中选中块时反汇编器跳到该处，在反汇编器中移动时工作台选中对应的块。先启动 `patchlens serve`，运行 `just package-plugins` 在 `target/plugins/` 生成三个插件包，再按[插件说明](plugins/README.md)安装。

## 项目资料

- [文档站](https://flamingoff.github.io/PatchLens/zh/)
- [安装、教程与参考](docs/guide/zh/index.md)
- [设计文档和任务清单](docs/design/patchlens-design.md)
- [贡献流程](AGENTS.md)
- [Apache 2.0 许可证](LICENSE)
