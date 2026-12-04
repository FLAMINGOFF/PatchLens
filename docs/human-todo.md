# 人工待办 / Manual tasks

## M0-02 · 项目名称查重 / Project name review

查询 PyPI、npm、crates.io 和相关商标数据库，把日期、结果和证据链接填写到名称决策记录。确认采用 `PatchLens`，或写下备选名称和理由。[查重材料和决策记录](https://github.com/FLAMINGOFF/PatchLens/pull/2)

Search PyPI, npm, crates.io and the relevant trademark databases. Record the dates, results and evidence links in the name decision record, then record whether to keep `PatchLens` or adopt a replacement. [Name review materials and decision record](https://github.com/FLAMINGOFF/PatchLens/pull/2)

## M0-05 · 后端复核与补测 / Backend review and supplemental checks

复核决策记录中的对比结果。在已有 IDA 或 Binary Ninja 授权的机器上，用同一组四份合成样本补测。记录软件版本、函数边界、基本块数、23 个预期名称的 PDB 覆盖率和各阶段耗时。[后端对比决策](decisions/0002-backend.md)

Review the recorded comparison. On licensed IDA or Binary Ninja installations, run the same four synthetic inputs and record the tool version, function boundaries, block counts, PDB coverage for the 23 expected names, and elapsed times. [Backend decision and method](decisions/0002-backend.md)

## M0-06 · PatchBench v0 真值标注 / Ground-truth review

选择 30 个有授权样本的 CVE，其中至少 20 个为 Windows，另准备 5 个负对照。填写版本和文件哈希，并为正例记录修复函数名称、证据出处和两位复核人。用清单校验器检查结构，再用本地哈希模式检查缓存中的文件。[清单模板与校验方法](../bench/manifests/README.md)

Choose 30 CVEs with authorized samples, including at least 20 Windows cases, and add five negative controls. Record versions and hashes. For positive cases, record the fixed function names, evidence references, and two reviewers. Validate the manifest and verify the files in the local cache. [Template and validation instructions](../bench/manifests/README.md)
