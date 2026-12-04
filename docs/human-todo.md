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

## M1-11 · 本地文件校验记录 / Local artifact checksums

这条命令读取已在本地的旧版和新版文件，把绝对路径和 SHA-256 哈希以 JSON 格式写到标准输出。用 `--old-symbols PATH` 和 `--new-symbols PATH` 附上相应版本的符号文件。

This command prints a JSON receipt with the absolute paths and SHA-256 hashes of two existing local files. Add `--old-symbols PATH` or `--new-symbols PATH` to include either version's symbol file.

```sh
python scripts/local_artifact_receipt.py --old OLD --new NEW
```

请维护者确认已有的本地文件和来源记录是否足以满足需求。原任务中按 CVE 获取文件、缓存复用和网络故障行为的验收仍待完成。M2-08 对 M1-11 的依赖尚未满足。

The maintainer can confirm whether existing local artifacts and provenance records are sufficient. The original acceptance checks for CVE-based acquisition, cache reuse, and network failure behavior are pending. M2-08 still depends on completion of M1-11.
