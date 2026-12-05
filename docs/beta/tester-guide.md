# PatchLens Beta 试用指南 / PatchLens Beta tester guide

[English](#english)

## 中文

PatchLens 对比同一程序的两个版本，配对函数，显示基本块和指令的差异，并把像安全修复的改动排在前面。Beta 试用大约需要一小时：安装、完成下面任选一项对比、看结果，然后填写一份反馈。

### 需要准备

- Windows x64、macOS arm64 或 Linux（x86_64、aarch64），Python 3.11 到 3.13，建议 16 GB 内存和 10 GB 空闲磁盘。
- JDK 21 和 Ghidra 12.1.4。运行仓库中的 `bash scripts/install-ghidra.sh <安装目录>`，再把 `GHIDRA_INSTALL_DIR` 设为该目录。也可以改用 [Docker 镜像](../../README.zh-CN.md)，其中已包含 JDK 和 Ghidra。
- 可选：IDA Pro 9、Binary Ninja 商业版或 Ultimate 版，或 OpenAI 兼容的模型服务。

### 安装

```sh
pip install --pre patchlens
pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
patchlens --version
```

### 任选一项对比

A. Windows 补丁（需要访问微软的 MSRC、Winbindex 和符号服务器）：

```sh
patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/
patchlens diff work/old/clfs.sys work/new/clfs.sys -o case.pldb
```

B. Linux 软件包（需要访问 snapshot.debian.org 和 debuginfod）：

```sh
patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 \
  --cve CVE-2023-38545 -o work/
patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 \
  work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o case.pldb
```

C. 自己的输入：你能分享的两个构建，或公开的固件更新（`patchlens fetch firmware --old <旧镜像> --new <新镜像> -o work/`，再 `patchlens diff-tree work/old work/new -o case.pldb`）。

### 看结果

```sh
patchlens triage case.pldb --top 10 --advisory work/fetch.json
patchlens serve case.pldb
```

自己的输入没有 `fetch.json` 时，去掉 `--advisory`，或改写 CVE 编号。`serve` 会打开本地 Web 界面：查看排名靠前的候选、它们的控制流图和伪代码差异。对照公开的公告或分析文章，判断修复所在的函数是否在前五；不确定时就如实选择“不确定”。

有兴趣时还可以试试：`--backend ida` 或 `--backend binja`；`patchlens triage case.pldb --llm --preview` 查看会发给模型的内容，配置好 `[llm]` 后用 `--llm --yes` 生成解释；反汇编器插件（见 [plugins/README.md](../../plugins/README.md)）。

### 反馈

在 [Beta 试用反馈](https://github.com/FLAMINGOFF/PatchLens/issues/new?template=beta-feedback.yml) 表单中提交一次反馈，每位测试者提交一份即可，多次对比可以补充评论。请写下版本、平台、后端、用时，以及遇到的报错或看不懂的地方。不要贴出未公开的漏洞细节，也不要附上不能分享的二进制或会话库：会话库包含两个输入的反汇编。

## English

PatchLens compares two builds of a program, pairs their functions, shows block and instruction differences, and ranks the changes that look like security fixes. The Beta trial takes about an hour: install, run one of the comparisons below, review the result, and fill in one feedback form.

### What you need

- Windows x64, macOS arm64 or Linux (x86_64 or aarch64), Python 3.11 to 3.13, and preferably 16 GB of memory and 10 GB of free disk.
- JDK 21 and Ghidra 12.1.4. Run `bash scripts/install-ghidra.sh <install-directory>` from the repository and set `GHIDRA_INSTALL_DIR` to that directory. You can use the [Docker image](../../README.md#docker) instead, which includes the JDK and Ghidra.
- Optional: IDA Pro 9, Binary Ninja Commercial or Ultimate, or an OpenAI-compatible model service.

### Install

```sh
pip install --pre patchlens
pip install --no-index --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
patchlens --version
```

### Pick one comparison

A. A Windows patch (needs access to Microsoft's MSRC, Winbindex and symbol server):

```sh
patchlens fetch windows --cve CVE-2025-29824 --file clfs.sys --arch x64 -o work/
patchlens diff work/old/clfs.sys work/new/clfs.sys -o case.pldb
```

B. A Linux package (needs access to snapshot.debian.org and debuginfod):

```sh
patchlens fetch linux --package libcurl4 --old 7.88.1-10 --new 7.88.1-10+deb12u4 \
  --cve CVE-2023-38545 -o work/
patchlens diff work/old/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 \
  work/new/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0 -o case.pldb
```

C. Your own inputs: two builds that you can share, or a public firmware update (`patchlens fetch firmware --old <old image> --new <new image> -o work/`, then `patchlens diff-tree work/old work/new -o case.pldb`).

### Review the result

```sh
patchlens triage case.pldb --top 10 --advisory work/fetch.json
patchlens serve case.pldb
```

Without a `fetch.json` for your own inputs, leave out `--advisory` or give a CVE ID instead. `serve` opens the local web workbench, where you can look at the top candidates, their control-flow graphs and their pseudocode differences. Check against the public advisory or write-ups whether the function with the fix is in the top five. If you cannot tell, choose "Not sure".

If you are curious, also try `--backend ida` or `--backend binja`; `patchlens triage case.pldb --llm --preview` to see what would be sent to a model, and `--llm --yes` once `[llm]` is configured; and the disassembler plugins in [plugins/README.md](../../plugins/README.md).

### Feedback

Submit the [Beta feedback](https://github.com/FLAMINGOFF/PatchLens/issues/new?template=beta-feedback.yml) form once; one report per tester is enough, and further comparisons can go in comments. Include the version, platform, backend, time taken, and any errors or results you could not read. Do not post undisclosed vulnerability details, and do not attach binaries or sessions that you cannot share: a session contains the disassembly of both inputs.
