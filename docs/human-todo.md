# 人工待办 / Manual tasks

## V1-03 · 画廊案例抽查 / Gallery spot check

在发布后的文档站任选一个合成变更案例和一个负对照，按页面的命令运行，核对会话与 JSON 报告是否符合页面说明。记录所用版本、案例名与观察结果。

Pick one synthetic change and one negative control on the published documentation site. Run the commands shown and confirm that the session and JSON report agree with the page. Record the version, example names and observations.

## V1-03 后续 · 画廊换成真实 CVE 案例 / Follow-up: real CVE cases in the gallery

维护者于 2026-12-05 决定：V1-03 先以 20 个合成案例合入。PatchBench 真实样本能下载并跑通（M0-06 复核完成、`bench fetch` 在本机成功）后，把画廊换成真实 CVE 的补丁分析案例，并恢复设计文档中“补丁画廊用 PatchLens 复现知名 CVE 的公开分析”的表述。案例只发布命令、哈希和分析结论，不分发微软的二进制或 PDB。

The maintainer decided on 2026-12-05 to merge V1-03 with 20 synthetic cases for now. Once real PatchBench samples download and run (M0-06 reviewed and `bench fetch` succeeding locally), replace the gallery with real CVE patch analyses and restore the design document's wording that the gallery reproduces public analyses of well-known CVEs. The cases publish commands, hashes and findings only, never Microsoft binaries or PDBs.

## M0-02 · 项目名称查重 / Project name review

查询 PyPI、npm、crates.io 和相关商标数据库，把日期、结果和证据链接填写到名称决策记录。确认采用 `PatchLens`，或写下备选名称和理由。[查重材料和决策记录](https://github.com/FLAMINGOFF/PatchLens/pull/2)

Search PyPI, npm, crates.io and the relevant trademark databases. Record the dates, results and evidence links in the name decision record, then record whether to keep `PatchLens` or adopt a replacement. [Name review materials and decision record](https://github.com/FLAMINGOFF/PatchLens/pull/2)

## M0-05 · 后端复核与补测 / Backend review and supplemental checks

复核决策记录中的对比结果。在已有 IDA 或 Binary Ninja 授权的机器上，用同一组四份合成样本补测。记录软件版本、函数边界、基本块数、23 个预期名称的 PDB 覆盖率和各阶段耗时。[后端对比决策](decisions/0002-backend.md)

Review the recorded comparison. On licensed IDA or Binary Ninja installations, run the same four synthetic inputs and record the tool version, function boundaries, block counts, PDB coverage for the 23 expected names, and elapsed times. [Backend decision and method](decisions/0002-backend.md)

## M0-06 · PatchBench v0 标注 / PatchBench v0 labeling

清单草稿 [bench/manifests/patchbench-v0.yaml](../bench/manifests/patchbench-v0.yaml) 已有 46 个 Windows CVE 和 10 个负对照（M2-12 要求 100 个，还差约 44 个正例），版本与哈希取自 Winbindex，修复函数和出处按公开分析起草，每条注释写了依据和置信度。需要两名标注人逐条核对修复函数（可用 `patchlens diff` 打开新旧两版确认），确认后把 `labeled_by` 中的 `draft:claude`、`pending:human-reviewer` 换成真实姓名，再运行 `uv run --locked --no-sync python -m scripts.check_patchbench bench/manifests/patchbench-v0.yaml`，直到不再提示未复核。然后在能访问微软符号服务器的机器上运行一次 `patchlens bench fetch bench/manifests/patchbench-v0.yaml`，确认全部样本为 fetched 或 cached。[运行方法](bench/README.md#patchbench-真实样本--patchbench-real-samples)

The draft [bench/manifests/patchbench-v0.yaml](../bench/manifests/patchbench-v0.yaml) holds 46 Windows CVEs and 10 negative controls (M2-12 asks for 100, so about 44 more CVEs are needed). Versions and hashes come from Winbindex, and the fixed functions and sources were drafted from public analyses, with the evidence and confidence in each entry's comment. Two reviewers check every fixed function, for example by opening both builds with `patchlens diff`, then replace `draft:claude` and `pending:human-reviewer` in `labeled_by` with their names and rerun `uv run --locked --no-sync python -m scripts.check_patchbench bench/manifests/patchbench-v0.yaml` until it no longer reports unreviewed entries. Then, on a machine that can reach the Microsoft symbol server, run `patchlens bench fetch bench/manifests/patchbench-v0.yaml` once and confirm that every sample is fetched or cached. [How to run it](bench/README.md#patchbench-真实样本--patchbench-real-samples)

## M0-08 · M0 最终验收 / Final M0 review

在 PatchBench 清单和基线结果齐备后，由维护者复跑并验收。 / The maintainer reruns and reviews the baselines after the PatchBench manifest and baseline results are ready.

## M1-11 · Windows 补丁真实下载 / Real Windows patch download

在能访问 `api.msrc.microsoft.com`、`winbindex.m417z.com` 或 `raw.githubusercontent.com`，以及 `msdl.microsoft.com` 的机器上运行 `uv run pytest -m network tests/test_fetch_windows.py`，再手动运行 `patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/`。确认 `work/fetch.json` 中新版来自 KB5055523，旧版与新版都带 PDB，断开网络后再次运行同一命令仍能完成。开发环境的代理拦截了 MSRC 和微软符号服务器，因此这一步只能在本机完成。[获取约定](design/patchlens-design.md)

On a machine that can reach `api.msrc.microsoft.com`, `winbindex.m417z.com` or `raw.githubusercontent.com`, and `msdl.microsoft.com`, run `uv run pytest -m network tests/test_fetch_windows.py`, then run `patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/`. Confirm that `work/fetch.json` takes the new build from KB5055523, that both builds have PDBs, and that the same command still completes with the network disconnected. The development proxy blocks MSRC and the Microsoft symbol server, so this step needs a local machine. [Fetch conventions](design/patchlens-design.md)

## M2-08 · PatchBench 上的公告与可达性复核 / Advisory and reach check on PatchBench

PatchBench v0 清单齐备后，用 M1 和 M2-08 两个版本分别对同一组样本运行 `bench run --tool patchlens`，确认 Top-5 不低于 M1，并抽查带 `--advisory <CVE>` 的研判结果中 adv 和 reach 项是否合理。合成样本上的对比记录在 M2-08 的 PR 中。[公告关联与可达性约定](design/patchlens-design.md)

Once the PatchBench v0 manifest is ready, run `bench run --tool patchlens` on the same inputs with the M1 and M2-08 versions. Confirm that Top-5 is not lower than M1, and spot-check the advisory and reach terms for triage runs with `--advisory <CVE>`. The synthetic comparison is recorded in the M2-08 pull request. [Advisory and reach conventions](design/patchlens-design.md)

## M2-09 · 在 PatchBench 上拟合权重 / Fit weights on PatchBench

PatchBench v0 清单齐备后，对全部样本运行 `bench run --tool patchlens --features <路径>`（去符号和带符号各一次），再运行 `uv run --locked --no-sync python scripts/fit_weights.py <特征...> -o python/patchlens/data/weights.json`。只有输出中 `fit.accepted` 为真，即拟合权重在测试集上的 Top-5 高于手工权重时，才提交新的权重文件。提交前用新权重复跑 `bench run`，确认匹配 F1 不下降，因为置信度会影响指派顺序。[权重拟合约定](design/patchlens-design.md) · [命令](bench/README.md#权重拟合--weight-fitting)

Once the PatchBench v0 manifest is ready, run `bench run --tool patchlens --features <path>` on every case, once for stripped and once for debug builds. Then run `uv run --locked --no-sync python scripts/fit_weights.py <features...> -o python/patchlens/data/weights.json`. Commit the new weights only when the output reports `fit.accepted` as true, which means the fitted weights rank better than the manual weights by test-set Top-5. Before committing, rerun `bench run` with the new weights and confirm that matching F1 does not drop, because confidence affects the assignment order. [Weight fitting conventions](design/patchlens-design.md) · [Commands](bench/README.md#权重拟合--weight-fitting)

## M2-10 · 用 BinDiff 8 打开导出的结果库 / Open the exported results in BinDiff 8

在装有 BinDiff 8 和 Ghidra BinExport 扩展的机器上，对同一对文件运行 `patchlens diff old.sys new.sys -o pair.pldb` 和 `patchlens report pair.pldb -f bindiff -o work/pair.BinDiff`。用 BinExport 导出两份文件，按 `work/pair.BinDiff` 中 `file.filename` 的名字保存为 `work/<filename>.BinExport`。在 BinDiff 8 中用 Diffs > Add Existing Diff 打开 `work/pair.BinDiff`，确认函数列表、相似度和置信度可见，打开一个修复函数时两侧配对的基本块对齐。记录 BinDiff 版本、Ghidra 版本和结果。[报告格式约定](design/patchlens-design.md)

On a machine with BinDiff 8 and the Ghidra BinExport extension, run `patchlens diff old.sys new.sys -o pair.pldb` and `patchlens report pair.pldb -f bindiff -o work/pair.BinDiff` for one file pair. Export both files with BinExport and save them as `work/<filename>.BinExport`, using the names in the `file.filename` column of `work/pair.BinDiff`. In BinDiff 8, open `work/pair.BinDiff` with Diffs > Add Existing Diff. Confirm that the function list, similarity, and confidence appear, and that matched basic blocks line up when you open a fixed function. Record the BinDiff and Ghidra versions and the result. [Report format conventions](design/patchlens-design.md)

## M2-11 · 复核 IDA Pro 与 Binary Ninja 的 BinExport 导入 / Check BinExport imports from IDA Pro and Binary Ninja

在装有 IDA Pro 或 Binary Ninja 及其 BinExport 插件的机器上，用 `testdata/synth/build.py` 生成合成样本，为每个样本导出 BinExport2 文件，放在 `<工作目录>/<case>/<target>/<symbols>/<old|new>/<样本文件名>.BinExport`。然后运行 `GHIDRA_INSTALL_DIR=<Ghidra 目录> uv run python scripts/binexport_parity.py <manifest.json> --work-dir <工作目录> --existing --output parity.json`，记录导出器版本、每对样本的 F1 和与 Ghidra 后端的差值，超过 0.02 的样本附上导入的 PLX。开发环境只有 Ghidra 版 BinExport，其他导出器的基址、名称和操作数写法尚未实测。[BinExport 导入约定](design/patchlens-design.md)

On a machine with IDA Pro or Binary Ninja and its BinExport plugin, build the synthetic samples with `testdata/synth/build.py` and export a BinExport2 file for each one to `<work-dir>/<case>/<target>/<symbols>/<old|new>/<sample file name>.BinExport`. Then run `GHIDRA_INSTALL_DIR=<Ghidra directory> uv run python scripts/binexport_parity.py <manifest.json> --work-dir <work-dir> --existing --output parity.json`. Record the exporter version, each pair's F1 and its difference from the Ghidra backend, and attach the imported PLX for any pair that differs by more than 0.02. The development environment only has the Ghidra BinExport exporter, so the image base, names and operand text of the other exporters are untested. [BinExport import conventions](design/patchlens-design.md)

## M2-12 · PatchBench 扩到 100 个 CVE，启用夜间机器与门禁 / Expand PatchBench to 100 CVEs and enable the nightly machine and gate

1. 在 M0-06 的清单格式上把 PatchBench 扩到 100 个 CVE，其中至少 10 个负对照，并让清单通过校验器。[M0-06 草稿](https://github.com/FLAMINGOFF/PatchLens/pull/6)
2. 准备一台专用的 Linux x64 机器（建议 8 核 32 GB），装好 Docker（运行账户可直接使用）、rustup、C 编译器、LLVM（提供 `llvm-pdbutil`）、git、curl 和 unzip，在仓库 Settings > Actions > Runners 注册为自托管运行器，附加标签 `patchlens-bench`。GitHub 不建议公开仓库使用自托管运行器，因为拉取请求可以改工作流；请在 Settings > Actions > General 把外部贡献者的工作流设为每次都需要批准，机器上不放其他凭据，最好使用一次性运行器。
3. 在 Settings > Secrets and variables > Actions > Variables 新建仓库变量 `PATCHLENS_NIGHTLY_BENCH`，值为 `true`。然后在 Actions 页手动运行一次 “Nightly benchmark”，生成 `bench-results` 分支和第一份基线。
4. 按 M2-13 第 3 步启用文档站后，夜间结果在 `https://flamingoff.github.io/PatchLens/bench-results/`。
5. 在 `main` 的分支保护或规则集中把 “Benchmark gate” 设为必需的状态检查。
6. 评审 `.github/workflows/ci.yml` 的 “Benchmark gate” 作业和 `.github/workflows/nightly.yml`，确认运行器标签、写权限范围和失败后的处理方式。[门禁与夜间运行说明](bench/README.md#回归门禁--regression-gate)

1. Expand PatchBench to 100 CVEs, including at least 10 negative controls, in the M0-06 manifest format, and make the manifest pass the validator. [M0-06 draft](https://github.com/FLAMINGOFF/PatchLens/pull/6)
2. Prepare a dedicated Linux x64 machine (8 cores and 32 GB suggested) with Docker usable by the runner account, rustup, a C compiler, LLVM (for `llvm-pdbutil`), git, curl and unzip. Register it under Settings > Actions > Runners as a self-hosted runner with the extra label `patchlens-bench`. GitHub advises against self-hosted runners on public repositories because pull requests can change workflows. Under Settings > Actions > General, require approval for workflows from all outside contributors, keep other credentials off the machine, and prefer an ephemeral runner.
3. Under Settings > Secrets and variables > Actions > Variables, add the repository variable `PATCHLENS_NIGHTLY_BENCH` with the value `true`. Then run “Nightly benchmark” once by hand from the Actions page to create the `bench-results` branch and the first baseline.
4. Once the documentation site is enabled in M2-13 step 3, the nightly results are at `https://flamingoff.github.io/PatchLens/bench-results/`.
5. Make “Benchmark gate” a required status check in the branch protection or ruleset for `main`.
6. Review the “Benchmark gate” job in `.github/workflows/ci.yml` and `.github/workflows/nightly.yml`: the runner labels, the scope of the write permission, and what happens after a failure. [Gate and nightly run](bench/README.md#回归门禁--regression-gate)

## V1-04 · 发布验收 / Release acceptance

先按 M2-13 确认 PyPI 可信发布者与发布环境，再对拟发布版本演练 **Release**。正式推送标签后，核对 PyPI、GHCR 和 GitHub Release 产物是否齐全，并在四个平台用新虚拟环境安装已发布 wheel、运行合成对比。首次发布 GHCR 包时复核仓库关联和包可见性。[发布命令与验收步骤](release-v1.md)

Confirm the PyPI trusted publisher and release environment from M2-13, then rehearse **Release** for the candidate version. After the authorized tag push, check the PyPI, GHCR and GitHub Release artifacts. Install the published wheel in a fresh environment and run the synthetic comparison on all four platforms. Review the repository association and visibility of the first GHCR package. [Release commands and review steps](release-v1.md)

## M2-13 · Alpha 验收与发布 / Alpha acceptance and release

1. 先完成 M0-02 的名称查重，确认 PyPI 上的 `patchlens` 可用。[名称查重](https://github.com/FLAMINGOFF/PatchLens/pull/2)
2. PatchBench 扩到 100 个 CVE 后（M2-12 第 1 步），对全部样本运行 `bench run --tool patchlens`，确认 Top-5 命中率不低于 50%，并把版本、输入哈希和各项指标记入 `docs/bench/`。
3. 在 Settings > Pages 把 Source 设为 GitHub Actions，再在 Settings > Secrets and variables > Actions > Variables 新建仓库变量 `PATCHLENS_DOCS_SITE`，值为 `true`，然后手动运行一次 “Docs”。打开 `https://flamingoff.github.io/PatchLens/`，检查中英文首页、基准页和 `/bench-results/`。
4. 在 PyPI 的 Publishing 设置里为项目 `patchlens` 添加可信发布者（pending publisher）：所有者 `FLAMINGOFF`，仓库 `PatchLens`，工作流 `release.yml`，环境 `pypi`。在 GitHub 的 Settings > Environments 新建环境 `pypi`，建议加上必需审批人，并只允许 `v*` 标签部署。
5. 在 Actions 页手动运行 “Release” 做一次演练：四个平台的轮子和源码包都应构建成功并通过安装检查，演练不会发布。
6. 在一个 PR 中把 `pyproject.toml` 的版本改为 `0.1.0a1`、`Cargo.toml` 的工作区版本改为 `0.1.0-alpha.1`（运行 `cargo update --workspace` 更新 `Cargo.lock`，再运行 `uv lock`），合并后在 `main` 上打标签 `v0.1.0a1` 并推送。工作流会核对版本、发布到 PyPI，并建立标为预发布的 GitHub Release。
7. 在 Linux x86_64、Linux aarch64、macOS arm64 和 Windows x64 的干净环境中运行 `pip install --pre patchlens` 和 `patchlens --version`，确认安装成功。[发布约定](design/patchlens-design.md)

1. Finish the M0-02 name review first and confirm that `patchlens` is available on PyPI. [Name review](https://github.com/FLAMINGOFF/PatchLens/pull/2)
2. Once PatchBench has 100 CVEs (M2-12 step 1), run `bench run --tool patchlens` on every case and confirm that Top-5 is at least 50%. Record the version, input hashes and metrics under `docs/bench/`.
3. Under Settings > Pages, set Source to GitHub Actions. Under Settings > Secrets and variables > Actions > Variables, add the repository variable `PATCHLENS_DOCS_SITE` with the value `true`, then run “Docs” once by hand. Open `https://flamingoff.github.io/PatchLens/` and check the English and Chinese home pages, the benchmark page and `/bench-results/`.
4. In the PyPI publishing settings, add a trusted (pending) publisher for the project `patchlens`: owner `FLAMINGOFF`, repository `PatchLens`, workflow `release.yml`, environment `pypi`. Under Settings > Environments on GitHub, create the environment `pypi`, preferably with a required reviewer and deployments limited to `v*` tags.
5. Run “Release” by hand from the Actions page as a rehearsal. The wheels for all four platforms and the source distribution should build and pass the install check. The rehearsal does not publish.
6. In a pull request, set the version in `pyproject.toml` to `0.1.0a1` and the workspace version in `Cargo.toml` to `0.1.0-alpha.1` (run `cargo update --workspace` to update `Cargo.lock`, then `uv lock`). After it merges, tag `v0.1.0a1` on `main` and push the tag. The workflow checks the versions, publishes to PyPI and creates a GitHub release marked as a pre-release.
7. In clean environments on Linux x86_64, Linux aarch64, macOS arm64 and Windows x64, run `pip install --pre patchlens` and `patchlens --version` to confirm the install. [Release conventions](design/patchlens-design.md)

## V1-01 · 中型驱动性能验收 / Medium-driver performance review

合成基准覆盖每侧 30,000 个函数。设计指定的真实驱动和 8 核、32 GB 配置仍需实测。在该配置的 Linux 机器上，用已缓存、获准在本机分析的同一中型驱动两版 PLX 运行 `patchlens bench run OLD.plx --tool patchlens --performance NEW.plx --json`。确认两侧各约 30,000 个函数、`elapsed_seconds.wall ≤ 120`、`peak_rss_bytes ≤ 8000000000`。在 `docs/bench/` 记录工具版本、输入哈希、机器配置、分阶段耗时和峰值，分析文件保存在本机。首次导出预算单独在空缓存中测量两侧的总耗时。[性能基准](bench/v1-01.md)

The synthetic benchmark covers 30,000 functions per side. The specified medium driver and 8-core, 32 GB configuration still need a run. On a Linux machine with that configuration, run `patchlens bench run OLD.plx --tool patchlens --performance NEW.plx --json` on authorized local cached PLXs for two versions of the same driver. Verify around 30,000 functions per side, `elapsed_seconds.wall ≤ 120`, and `peak_rss_bytes ≤ 8000000000`. Record the version, input hashes, machine, phase timings and peak memory in `docs/bench/`. Keep the analysis files local. Measure the first-export budget separately with an empty cache and both sides. [Performance benchmark](bench/v1-01.md)

超大目标另选一组获准在本机分析的模块文件，用 `diff-tree` 记录并发数、各模块函数数、总耗时和峰值内存。单一映像独立选取地址区间的入口仍待实现。当前管线为全局匹配保留索引，分批完成函数体读取、差异和写库。[性能约定](design/patchlens-design.md)

For a very large target, run `diff-tree` on an authorized local set of module files and record the concurrency, function counts per module, elapsed time and peak memory. Selecting an address range of a single image for an independent comparison remains future work. The current pipeline retains global matching indexes and batches function bodies, diffs and database writes. [Performance conventions](design/patchlens-design.md)

## M3-10 · Beta 验收：PatchBench 命中率与 20 名测试者 / Beta acceptance: PatchBench hit rate and 20 testers

1. 基准：M1-17 的 PatchBench 真实输入适配齐备后，按 M3-07 第 1 步对同一份清单各运行一次 `patchlens bench run <清单> --tool patchlens --json > plain.json` 与加 `--llm` 的 `llm.json`。再运行 `uv run --locked --no-sync python scripts/beta_acceptance.py bench plain.json llm.json --out docs/bench/beta-m3.md`。脚本校验两份报告来自同一版本、覆盖同一组样本，退出码 0 表示 Top-5 不开模型不低于 60%、开模型不低于 75%，1 表示未达标。把 `docs/bench/beta-m3.md` 提交到仓库；未达标时记下仍不在前五的样本。
2. Beta 发布：按 M2-13 第 6、7 步，把 `pyproject.toml` 的版本改为 `0.2.0b1`、`Cargo.toml` 的工作区版本改为 `0.2.0-beta.1`，合并后打标签 `v0.2.0b1`，并在四个平台的干净环境中运行 `pip install --pre patchlens`。
3. 反馈渠道：在 Issues > Labels 新建标签 `beta-feedback`（表单会自动加上这个标签），打开 `https://github.com/FLAMINGOFF/PatchLens/issues/new/choose`，确认能看到“Beta 试用反馈 / Beta feedback”表单。
4. 招募至少 20 名维护者以外的测试者，发给他们 [试用指南](beta/tester-guide.md) 和表单链接，建议覆盖 Windows、macOS、Linux 和至少一种商业后端。每人提交一份表单即可。
5. 汇总：逐页保存反馈，`gh api 'repos/FLAMINGOFF/PatchLens/issues?labels=beta-feedback&state=all&per_page=100&page=1' > page-1.json`，页码递增直到返回 `[]`。运行 `uv run --locked --no-sync python scripts/beta_acceptance.py feedback page-*.json --out docs/beta/feedback-m3.md`，用 `--maintainer <登录名>` 排除其他维护者（FLAMINGOFF 总被排除）。退出码 0 表示有至少 20 名不同的外部测试者。把反馈中的问题整理成 issue，再提交汇总；汇总列出公开 issue 的 GitHub 登录名，提交前确认测试者同意公开。[Beta 验收材料](design/patchlens-design.md)

1. Benchmark: once the M1-17 PatchBench real-input adapter is ready, run `patchlens bench run <manifest> --tool patchlens --json > plain.json` and the same with `--llm` into `llm.json` over the same manifest, as in M3-07 step 1. Then run `uv run --locked --no-sync python scripts/beta_acceptance.py bench plain.json llm.json --out docs/bench/beta-m3.md`. The script checks that both reports come from the same version and cover the same cases. Exit code 0 means Top-5 is at least 60% without the model and at least 75% with it; 1 means a bar is missed. Commit `docs/bench/beta-m3.md`, and if a bar is missed, note the cases still outside the top five.
2. Beta release: following M2-13 steps 6 and 7, set the version in `pyproject.toml` to `0.2.0b1` and the workspace version in `Cargo.toml` to `0.2.0-beta.1`. After the merge, tag `v0.2.0b1`, and run `pip install --pre patchlens` in clean environments on the four platforms.
3. Feedback channel: under Issues > Labels, create the label `beta-feedback`, which the form adds automatically. Open `https://github.com/FLAMINGOFF/PatchLens/issues/new/choose` and confirm that the "Beta 试用反馈 / Beta feedback" form is listed.
4. Recruit at least 20 testers who are not maintainers. Send them the [tester guide](beta/tester-guide.md) and the form link, and aim to cover Windows, macOS, Linux and at least one commercial backend. One form per tester is enough.
5. Summary: save the feedback page by page with `gh api 'repos/FLAMINGOFF/PatchLens/issues?labels=beta-feedback&state=all&per_page=100&page=1' > page-1.json`, increasing the page until it returns `[]`. Run `uv run --locked --no-sync python scripts/beta_acceptance.py feedback page-*.json --out docs/beta/feedback-m3.md`, with `--maintainer <login>` for each other maintainer (FLAMINGOFF is always left out). Exit code 0 means at least 20 distinct external testers. Turn the reported problems into issues, then commit the summary. The summary lists the GitHub logins of public issues, so confirm that the testers agree before committing it. [Beta acceptance materials](design/patchlens-design.md)

## M3-03 · Linux 软件包真实下载 / Real Linux package download

1. 在能访问 `snapshot.debian.org`、`api.launchpad.net`、`launchpad.net` 与 `launchpadlibrarian.net`、`debuginfod.debian.net`、`debuginfod.ubuntu.com` 和 `services.nvd.nist.gov` 的机器上运行 `uv run pytest -m network tests/test_fetch_linux.py`。测试用 CVE-2023-38545 的 libcurl4：Debian bookworm 的 `7.88.1-10` 与修复版 `7.88.1-10+deb12u4`，Ubuntu 22.04 的 `7.81.0-1ubuntu1.13` 与修复版 `7.81.0-1ubuntu1.14`。某个版本已从源上删除时，换成相邻的版本并改测试。
2. 手动运行 `patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 --cve CVE-2023-38545 -o work/`，确认 `work/fetch.json` 里两版 `libcurl.so.4.8.0` 的 `dwarf` 都是 `separate`，断开网络后再次运行同一命令仍能完成。
3. 运行 `patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o curl.pldb`，再运行 `patchlens triage curl.pldb --advisory work/fetch.json`，确认分析用上了调试文件里的函数名，修复所在的 `lib/socks.c` SOCKS5 握手函数（`do_SOCKS5`）进入候选。开发环境的代理拦截了以上站点，因此这一步只能在本机完成。[Linux 获取约定](design/patchlens-design.md)

1. On a machine that can reach `snapshot.debian.org`, `api.launchpad.net`, `launchpad.net` and `launchpadlibrarian.net`, `debuginfod.debian.net`, `debuginfod.ubuntu.com` and `services.nvd.nist.gov`, run `uv run pytest -m network tests/test_fetch_linux.py`. The test uses libcurl4 for CVE-2023-38545: Debian bookworm `7.88.1-10` and the fixed `7.88.1-10+deb12u4`, and Ubuntu 22.04 `7.81.0-1ubuntu1.13` and the fixed `7.81.0-1ubuntu1.14`. If an archive has removed one of these versions, use a neighboring version and update the test.
2. Run `patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 --cve CVE-2023-38545 -o work/` by hand. Confirm that `work/fetch.json` lists `dwarf` as `separate` for both `libcurl.so.4.8.0` files, and that the same command still completes with the network disconnected.
3. Run `patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o curl.pldb`, then `patchlens triage curl.pldb --advisory work/fetch.json`. Confirm that the analysis uses the function names from the debug files and that the SOCKS5 handshake function in `lib/socks.c` (`do_SOCKS5`), where the fix lands, is among the candidates. The development proxy blocks these sites, so this step needs a local machine. [Linux fetch conventions](design/patchlens-design.md)

## M3-01 · 用 IDA Pro 运行 IDA 后端测试 / Run the IDA backend tests with IDA Pro

1. 在装有 IDA Pro 9 的机器上运行 `just setup`，再在同一环境中安装 idalib：`uv pip install idapro`，然后运行 `uv run --locked --no-sync python "<IDA 安装目录>/idalib/python/py-activate-idalib.py"`（或设置 `IDADIR`）。确认 `uv run --locked --no-sync python -m patchlens.backends.ida.export --version` 输出 IDA 版本。
2. 运行 `just test-ida`。四对样本的 PLX 都应通过校验，匹配 F1 与 Ghidra 后端相差不超过 0.02。有 x86-64 的 Hex-Rays 许可时，先运行 `just synth`，再加上 `PATCHLENS_IDA_HEXRAYS=1` 重跑，检查伪代码差异和行映射。
3. 记录 IDA 版本、操作系统、每对样本的 F1 和耗时，以及任何失败的输出。超过 0.02 的样本附上 `patchlens analyze <样本> --backend ida` 生成的 PLX。开发环境没有 IDA，后端用模拟的 idalib 测试，真实输出（尤其是操作数、基址和 Hex-Rays 标签）需要人工验证。[IDA 后端约定](design/patchlens-design.md)

1. On a machine with IDA Pro 9, run `just setup`, then install idalib in the same environment: `uv pip install idapro`, then `uv run --locked --no-sync python "<IDA directory>/idalib/python/py-activate-idalib.py"` (or set `IDADIR`). Confirm that `uv run --locked --no-sync python -m patchlens.backends.ida.export --version` prints the IDA version.
2. Run `just test-ida`. The PLX files of all four pairs should validate, and each pair's match F1 should be within 0.02 of the Ghidra backend's. With a Hex-Rays license for x86-64, run `just synth` and run the tests again with `PATCHLENS_IDA_HEXRAYS=1` to check the pseudocode difference and its line mapping.
3. Record the IDA version, the operating system, each pair's F1 and time, and the output of any failure. For a pair that differs by more than 0.02, attach the PLX that `patchlens analyze <sample> --backend ida` writes. The development environment has no IDA, so the backend is tested against a simulated idalib; the real output, above all the operands, image base and Hex-Rays tags, needs a manual check. [IDA backend conventions](design/patchlens-design.md)

## M3-02 · 用 Binary Ninja 运行 Binary Ninja 后端测试 / Run the Binary Ninja backend tests with Binary Ninja

1. 在装有 Binary Ninja 商业版或 Ultimate 版（无头 API 需要这两种许可）的机器上运行 `just setup`，再运行 `uv run --locked --no-sync python "<Binary Ninja 安装目录>/scripts/install_api.py"`。确认 `uv run --locked --no-sync python -m patchlens.backends.binja.export --version` 输出 Binary Ninja 版本。
2. 运行 `just test-binja`。四对样本的 PLX 都应通过校验，`ir_summary` 为 `mlil`，匹配 F1 与 Ghidra 后端相差不超过 0.02。
3. 记录 Binary Ninja 版本、许可类型、操作系统、每对样本的 F1 和耗时，以及任何失败的输出。超过 0.02 的样本附上 `patchlens analyze <样本> --backend binja` 生成的 PLX。开发环境没有 Binary Ninja，后端用模拟的视图和记号测试，真实输出（尤其是指令记号、导入名、基址和 MLIL 计数）需要人工验证。[Binary Ninja 后端约定](design/patchlens-design.md)

1. On a machine with Binary Ninja Commercial or Ultimate (the headless API needs one of these licenses), run `just setup`, then `uv run --locked --no-sync python "<Binary Ninja directory>/scripts/install_api.py"`. Confirm that `uv run --locked --no-sync python -m patchlens.backends.binja.export --version` prints the Binary Ninja version.
2. Run `just test-binja`. The PLX files of all four pairs should validate with `mlil` IR summaries, and each pair's match F1 should be within 0.02 of the Ghidra backend's.
3. Record the Binary Ninja version, the license edition, the operating system, each pair's F1 and time, and the output of any failure. For a pair that differs by more than 0.02, attach the PLX that `patchlens analyze <sample> --backend binja` writes. The development environment has no Binary Ninja, so the backend is tested against a simulated view and simulated tokens; the real output, above all the instruction tokens, import names, image base and MLIL counts, needs a manual check. [Binary Ninja backend conventions](design/patchlens-design.md)

## M3-09 · 在三个反汇编器中验证插件 / Check the plugins in the three disassemblers

1. 运行 `just synth` 和 `just build-web`，再用 `testdata/synth/out/added-length-check/elf-x86_64-gcc/{old,new}/debug/sample.so` 生成会话：`patchlens diff <旧> <新> -o case.pldb`，`patchlens triage case.pldb`，然后 `patchlens serve case.pldb`。运行 `just package-plugins`，在 `target/plugins/` 得到三个插件包。按 [plugins/README.md](../plugins/README.md) 安装。
2. 在 IDA Pro 9、Binary Ninja 4.0 以上和 Ghidra 12.1.4（用 `support/pyghidraRun` 启动）中分别打开新版 `sample.so` 并连接。确认有变化的函数 `patchlens_case` 已着色，其中新增块为绿色、修改块为橙黄；Binary Ninja 的函数标签和 Ghidra 的书签显示“PatchLens #名次”。
3. 在 Web 界面打开 `patchlens_case` 的控制流图并点击各个块，确认反汇编器跳到块首地址。在反汇编器中把光标移到该函数的另一个块，确认 Web 界面选中对应块，且反汇编器的光标没有被拉回。再用另一个反汇编器打开旧版 `sample.so` 并连接，确认在一个反汇编器中移动时，另一个跳到对应地址。
4. Ghidra 跟随期间保存一次程序，确认可以保存；在任务监视器中取消脚本后跟随停止。IDA 和 Binary Ninja 再次运行 PatchLens 后停止跟随。记录三个反汇编器的版本、操作系统和任何报错。自动测试只覆盖着色计算、本地服务接口、共用客户端和 Web 界面，反汇编器中的着色和跳转需要人工验证。[反汇编器插件约定](design/patchlens-design.md)

1. Run `just synth` and `just build-web`, then make a session from `testdata/synth/out/added-length-check/elf-x86_64-gcc/{old,new}/debug/sample.so`: `patchlens diff <old> <new> -o case.pldb`, `patchlens triage case.pldb`, then `patchlens serve case.pldb`. Run `just package-plugins` to get the three plugin archives in `target/plugins/`, and install them as [plugins/README.md](../plugins/README.md) describes.
2. Open the new `sample.so` and connect in IDA Pro 9, Binary Ninja 4.0 or later, and Ghidra 12.1.4 (started with `support/pyghidraRun`). Confirm that the changed function `patchlens_case` is colored, with added blocks in green and modified blocks in orange-yellow, and that the Binary Ninja function tags and Ghidra bookmarks read "PatchLens #rank".
3. In the web workbench, open the control-flow graph of `patchlens_case` and click each block. Confirm that the disassembler jumps to the start of the block. Move the disassembler's cursor to another block of the function, and confirm that the workbench selects the matching block and the disassembler's cursor is not pulled back. Then open the old `sample.so` in a second disassembler and connect it. Confirm that moving in one disassembler makes the other jump to the matching address.
4. Save the program once while Ghidra follows, and confirm that saving works. Cancel the script in the task monitor and confirm that following stops. In IDA and Binary Ninja, run PatchLens again and confirm that following stops. Record the versions of the three disassemblers, the operating system and any errors. The automated tests cover the color computation, the local service routes, the shared client and the web workbench, so coloring and jumping inside the disassemblers need a manual check. [Disassembler plugin conventions](design/patchlens-design.md)

## M3-07 · 带模型的 PatchBench 基准 / PatchBench run with the model

1. 等 M1-17 的 PatchBench v0 清单和真实输入的 `bench run` 适配齐备后，在能访问所选模型服务的机器上配置 `[llm]`（`base_url`、`model`、`api_key_env`），保持默认的 `rerank_top = 20`、`batch_size = 10`、`passes = 5`、`refine_ratio = 0.5`。先运行一次不带 `--llm` 的 `patchlens bench run <清单> --tool patchlens --json > plain.json`，再运行 `patchlens bench run <清单> --tool patchlens --llm --json > llm.json`。
2. 验收标准：`llm.json` 的 `summary.top_5` 不低于 0.75（Top-5 不低于 75%）。把两份结果的 Top-1、Top-5、Top-25 和 MRR，`llm.model` 与 `llm.served_models`（服务端回报的模型名和版本）、`llm.calls`、`llm.failed_cases` 以及运行日期写进 `docs/bench/`。`failed_cases` 不为空时，记下这些样本和失败原因。自动测试只回放录制的回答，因此这一步需要真实模型。[LLM 重排约定](design/patchlens-design.md)

1. Once the M1-17 PatchBench v0 manifest and the real-input `bench run` adapter are ready, configure `[llm]` (`base_url`, `model`, `api_key_env`) on a machine that can reach the chosen model service. Keep the defaults `rerank_top = 20`, `batch_size = 10`, `passes = 5` and `refine_ratio = 0.5`. Run `patchlens bench run <manifest> --tool patchlens --json > plain.json` once without the model, then `patchlens bench run <manifest> --tool patchlens --llm --json > llm.json`.
2. Acceptance: `summary.top_5` in `llm.json` is at least 0.75 (Top-5 of at least 75%). Record Top-1, Top-5, Top-25 and MRR of both results, `llm.model` and `llm.served_models` (the model names and versions the service reports), `llm.calls`, `llm.failed_cases` and the date of the run in `docs/bench/`. If `failed_cases` is not empty, note those cases and the reasons. The automated tests only replay recorded answers, so this step needs a real model. [LLM reranking conventions](design/patchlens-design.md)

## M3-06 · 用本地模型录制回答 / Record answers from a local model

1. 在一台机器上启动 OpenAI 兼容的本地模型服务，例如 `ollama serve` 后 `ollama pull qwen2.5-coder:14b`。在仓库里设置 `PATCHLENS_LLM_BASE_URL=http://localhost:11434/v1` 和 `PATCHLENS_LLM_MODEL=qwen2.5-coder:14b`，运行 `uv run python scripts/record_llm_responses.py testdata/fixtures/llm/recorded`。脚本用测试中的合成会话发出请求，把原始回答写成 JSON 文件。
2. 运行 `uv run pytest tests/test_llm.py`，回放新录制的回答。检查卡片是否通过校验、哪些结论被丢弃，再把文件提交到仓库。录制文件只含模型对合成样本的回答，不含密钥。如果模型服务不支持 `json_schema` 响应格式，记下服务和版本。[LLM 约定](design/patchlens-design.md)

1. Start an OpenAI-compatible local model server, for example `ollama serve` and then `ollama pull qwen2.5-coder:14b`. In the repository, set `PATCHLENS_LLM_BASE_URL=http://localhost:11434/v1` and `PATCHLENS_LLM_MODEL=qwen2.5-coder:14b`, then run `uv run python scripts/record_llm_responses.py testdata/fixtures/llm/recorded`. The script sends the requests of the synthetic test session and writes each raw answer as a JSON file.
2. Run `uv run pytest tests/test_llm.py` to replay the new recordings. Check whether the cards pass validation and which claims were discarded, then commit the files. Recordings hold only the model's answers about synthetic samples and no keys. If the server does not support the `json_schema` response format, note the server and its version. [LLM conventions](design/patchlens-design.md)

## M3-05 · 真实固件的目录树对比 / Directory comparison of a real firmware update

1. 选一个公开的路由器或摄像头固件更新（两个相邻版本，修复了一个已公开的 CVE），在装好 unblob 与 Ghidra 的机器上运行 `patchlens fetch firmware --old <旧镜像> --new <新镜像> -o fw/`，再运行 `patchlens -v diff-tree fw/old fw/new -o fw.pldb`。记录对比的文件对数、总耗时和峰值内存；内存不够时用 `-j 1` 或 `-j 2` 重试，并记下哪个值可用。
2. 运行 `patchlens triage fw.pldb --advisory <CVE 编号> --top 10`，确认修复所在的文件和函数进入前十，并在 `serve` 界面里打开它的伪代码差异。固件多为 MIPS 或 ARM，自动测试只用 x86-64 合成样本，因此这一步要在本机完成。[目录树对比约定](design/patchlens-design.md)

1. Pick a public router or camera firmware update (two neighboring versions that fix a published CVE). On a machine with unblob and Ghidra, run `patchlens fetch firmware --old <old image> --new <new image> -o fw/`, then `patchlens -v diff-tree fw/old fw/new -o fw.pldb`. Record the number of compared pairs, the total time and the peak memory. If memory runs short, retry with `-j 1` or `-j 2` and note which value works.
2. Run `patchlens triage fw.pldb --advisory <CVE ID> --top 10`. Confirm that the file and function with the fix are in the top ten, and open its pseudocode difference in the `serve` workbench. Firmware is mostly MIPS or ARM while the automated tests only use x86-64 synthetic samples, so this step needs a local machine. [Directory comparison conventions](design/patchlens-design.md)

## M1-17 · PatchBench 对比表复核 / PatchBench comparison review

准备可在本机复核的 PatchBench v0 清单与真值标签。当前 `bench run` 读取合成清单，真实输入的适配和复跑等清单齐备后验收。复跑时对三种工具使用同一组输入与标签，记录版本、输入哈希、匹配 F1、Top-1/5/25、MRR 和耗时。[合成样本指标口径](bench/README.md)

Prepare a PatchBench v0 manifest and reference labels for local review. The current `bench run` reads synthetic manifests. Review the real input adapter and replay once the manifest is ready. Use the same inputs and labels for all three runs and record tool versions, input hashes, matching F1, Top-1/5/25, MRR, and elapsed time. [Synthetic benchmark metrics](bench/README.md)

## V1-02 · PatchBench 人工标注与验收 / PatchBench labeling and acceptance

先完成 M2-12 的语料复核，再汇总已经去重且真值通过复核的案例。覆盖 Windows、Linux 和固件三类，补丁案例至少 150 个，负对照单列并沿用至少 10 个的下限。填写汇总模板并运行 `python3 scripts/patchbench_review.py <汇总文件>`。正式清单校验和全量样本可复现性仍待人工验收，按模板记录各自的结论。[模板、命令与验收表](bench/patchbench-v1-review.md)

Complete the M2-12 corpus review, then summarize deduplicated cases with reviewed reference labels. Cover Windows, Linux and firmware, with at least 150 patch cases and the existing minimum of ten separate negative controls. Fill in the summary template and run `python3 scripts/patchbench_review.py <summary-file>`. Manifest validation and full-corpus reproducibility still need independent review. Record their outcomes in the acceptance table. [Template, command and acceptance table](bench/patchbench-v1-review.md)
