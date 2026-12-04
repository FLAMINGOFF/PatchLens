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

## M1-17 · PatchBench 对比表复核 / PatchBench comparison review

准备可在本机复核的 PatchBench v0 清单与真值标签。当前 `bench run` 读取合成清单，真实输入的适配和复跑等清单齐备后验收。复跑时对三种工具使用同一组输入与标签，记录版本、输入哈希、匹配 F1、Top-1/5/25、MRR 和耗时。[合成样本指标口径](bench/README.md)

Prepare a PatchBench v0 manifest and reference labels for local review. The current `bench run` reads synthetic manifests. Review the real input adapter and replay once the manifest is ready. Use the same inputs and labels for all three runs and record tool versions, input hashes, matching F1, Top-1/5/25, MRR, and elapsed time. [Synthetic benchmark metrics](bench/README.md)
