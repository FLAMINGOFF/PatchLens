# 人工待办 / Manual tasks

## M0-02 · 项目名称查重 / Project name review

查询 PyPI、npm、crates.io 和相关商标数据库，把日期、结果和证据链接填写到名称决策记录。确认采用 `PatchLens`，或写下备选名称和理由。[查重材料和决策记录](https://github.com/FLAMINGOFF/PatchLens/pull/2)

Search PyPI, npm, crates.io and the relevant trademark databases. Record the dates, results and evidence links in the name decision record, then record whether to keep `PatchLens` or adopt a replacement. [Name review materials and decision record](https://github.com/FLAMINGOFF/PatchLens/pull/2)

## M0-05 · 后端复核与补测 / Backend review and supplemental checks

复核决策记录中的对比结果。在已有 IDA 或 Binary Ninja 授权的机器上，用同一组四份合成样本补测。记录软件版本、函数边界、基本块数、23 个预期名称的 PDB 覆盖率和各阶段耗时。[后端对比决策](decisions/0002-backend.md)

Review the recorded comparison. On licensed IDA or Binary Ninja installations, run the same four synthetic inputs and record the tool version, function boundaries, block counts, PDB coverage for the 23 expected names, and elapsed times. [Backend decision and method](decisions/0002-backend.md)

## M0-06 · PatchBench v0 标注 / PatchBench v0 labeling

按清单模板填写样本和复核结果。草稿 PR 提供离线结构和哈希校验。 / Fill in the sample manifest and review results. The draft provides offline structure and hash checks. [标注材料 / Review materials](https://github.com/FLAMINGOFF/PatchLens/pull/6)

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

## M1-17 · PatchBench 对比表复核 / PatchBench comparison review

准备可在本机复核的 PatchBench v0 清单与真值标签。当前 `bench run` 读取合成清单，真实输入的适配和复跑等清单齐备后验收。复跑时对三种工具使用同一组输入与标签，记录版本、输入哈希、匹配 F1、Top-1/5/25、MRR 和耗时。[合成样本指标口径](bench/README.md)

Prepare a PatchBench v0 manifest and reference labels for local review. The current `bench run` reads synthetic manifests. Review the real input adapter and replay once the manifest is ready. Use the same inputs and labels for all three runs and record tool versions, input hashes, matching F1, Top-1/5/25, MRR, and elapsed time. [Synthetic benchmark metrics](bench/README.md)
