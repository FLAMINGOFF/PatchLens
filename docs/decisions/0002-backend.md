# 0002 · 默认分析后端 / Default analysis backend

## 决策 / Decision

选择 Ghidra 12.1 系列和 PyGhidra 作为默认分析后端。本次原型固定 Ghidra 12.1.4，后续由 M1-01 实现正式 PLX 导出器。BinExport 保留为互通格式。Ghidra 提供直接的程序、函数和基本块 API，原型可复用已分析的程序并加载本地 PDB。

Use Ghidra 12.1 with PyGhidra as the default. This prototype pins Ghidra 12.1.4, and M1-01 implements the production PLX exporter. BinExport remains an interchange format. Ghidra exposes program, function, and block APIs directly, allowing the prototype to reuse the analyzed program and load a local PDB.

## 复跑 / Reproduce

用 Docker 构建样本并运行两个原型导出器。第二条命令读取生成的样本清单、校验所选输入的哈希，并将比较结果写入指定文件。

Build the fixtures and run both prototype exporters with Docker. The second command verifies the selected inputs against the generated manifest and writes the comparison to the specified file.

```sh
just synth
uv run --no-project --python 3.12 python bench/prototypes/run_docker.py testdata/synth/out --output backend-report.json
```

## 方法 / Method

输入为 `added-length-check` 对照的 GCC x86_64 ELF 和 x64 PE 带符号版，每个目标各取前后两个版本。每个输入使用一次 Ghidra 分析，随后分别从 PyGhidra API 和 BinExport 文件取数。函数按入口 RVA 对齐，比较函数体末地址（不含）和基本块数。PE 的 PDB 名称分母为构建时确认的 `patchlens_case` 和 22 个共享函数名称。分析、导出和 BinExport 读回耗时分别记录。

The four inputs are the symbol-bearing GCC x86_64 ELF and x64 PE before/after variants of `added-length-check`. Each input is analyzed once in Ghidra. Measurements come from the PyGhidra API and the serialized BinExport file. Functions align by entry RVA, with exclusive end RVA and block counts compared for shared entries. The PE name denominator is the 22 shared names from the PDB plus `patchlens_case`, which is also a PE export. Analysis, export, and BinExport decoding times are recorded separately.

## 实测 / Results

以下数值来自同一次 Linux amd64 Docker 复跑，分别列出 PyGhidra 与 BinExport 的计数。函数按 RVA 比较，四个输入都得到 25 个共同入口，结束地址和每个函数的基本块计数均一致。

The counts below come from one Linux amd64 Docker run. Both paths found the same 25 function entries for each input, with agreement on all exclusive ends and per-function block counts.

| 输入 / Input | 函数数 / Functions | 结束地址一致 / Ends agreeing | 基本块数 / Blocks | PDB 名称 / PDB names |
| --- | ---: | ---: | ---: | --- |
| ELF x86_64 GCC old | 25 / 25 | 25 | 25 / 25 | — |
| ELF x86_64 GCC new | 25 / 25 | 25 | 27 / 27 | — |
| PE x64 old | 25 / 25 | 25 | 27 / 27 | 23 of 23 each |
| PE x64 new | 25 / 25 | 25 | 28 / 28 | 23 of 23 each |

| 输入 / Input | Ghidra 分析 / Analysis (s) | PyGhidra 提取 / Extraction (s) | BinExport 导出 / Export (s) | BinExport 读回 / Decode (s) |
| --- | ---: | ---: | ---: | ---: |
| ELF x86_64 GCC old | 3.0425 | 0.0315 | 0.3260 | 0.2721 |
| ELF x86_64 GCC new | 2.2151 | 0.0025 | 0.0198 | 0.0004 |
| PE x64 old | 5.8868 | 0.0140 | 0.0366 | 0.0008 |
| PE x64 new | 1.6792 | 0.0021 | 0.0127 | 0.0006 |

首次调用包括 JVM 中相关组件的初始化开销。独立的宿主机构建复现了非时间数据。 / First-use timings include JVM component initialization. A separate host build reproduced the structural and symbol measurements.

## 许可和版本 / Licenses and versions

Ghidra 12.1.4 采用 Apache-2.0。原型使用发行包自带的 PyGhidra 3.1.0。[Ghidra 发行包 / Release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build) · [许可证 / License](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.4_build/LICENSE)

BinExport 采用 Apache-2.0。官方预编译扩展面向 Ghidra 11.0.3。本原型从固定上游提交 `964b13f` 构建 Ghidra 12.1.4 扩展。[预编译版本 / Published extension](https://github.com/google/binexport/releases/tag/v12-20240417-ghidra_11.0.3) · [上游源码 / Source revision](https://github.com/google/binexport/tree/964b13f7979e23150b105c9fedcdd0f508028522) · [许可证 / License](https://github.com/google/binexport/blob/964b13f7979e23150b105c9fedcdd0f508028522/LICENSE)

Ghidra 12.1.4 and BinExport use Apache-2.0. The prototype uses the PyGhidra distribution bundled with Ghidra and builds BinExport from pinned upstream source for the same Ghidra version.

IDA 和 Binary Ninja 的补测由具备相应授权的评审者执行。 / Reviewers with the relevant licenses can run the same fixture comparison in IDA and Binary Ninja. [IDA Pro](https://hex-rays.com/ida-pro/) · [Binary Ninja](https://binary.ninja/purchase/)
