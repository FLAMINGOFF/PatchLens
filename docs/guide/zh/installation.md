# 安装

从仓库安装即可运行教程，教程使用 `testdata/synth/` 中的样本生成器。Python 软件包支持 Python 3.11–3.13，安装命令使用 Python 3.12。

先安装 Git、Rustup、本机链接器、uv、just、Node.js 26 和 Corepack。Windows 上请安装 MSVC 生成工具和 Windows SDK。仓库固定了 Rust 和 pnpm 版本。首次安装会按需下载工具链和依赖。

```bash
git clone https://github.com/FLAMINGOFF/PatchLens.git
cd PatchLens
just setup
uv run --locked --no-sync patchlens --version
```

接下来的命令均在仓库根目录运行。安装完成后，可在离线环境中跟随[教程](./tutorial.md)生成并对比两份本地 PLX 分析文件。已有 PLX 时，可以直接用 `patchlens diff` 对比，无需安装反汇编器或 JDK。

## 本地 Web 工作台

要使用 `patchlens serve` 查看会话，或在 HTML 报告中嵌入交互式控制流图，请先构建 Web 界面资源。

```bash
just build-web
```

## 用 Ghidra 分析二进制

要用默认的 Ghidra 后端分析 ELF 或 PE 文件，请安装 JDK 21，并将 `JAVA_HOME` 设为其安装目录。仓库的安装脚本会下载并校验固定的 Ghidra 版本。请在仓库外选择尚不存在的安装路径。以下命令使用 Bash、`curl` 和 `unzip`。

```bash
export GHIDRA_INSTALL_DIR="$HOME/.local/opt/patchlens-ghidra"
bash scripts/install-ghidra.sh "$GHIDRA_INSTALL_DIR"
uv pip install --no-index \
  --find-links "$GHIDRA_INSTALL_DIR/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra
```

若已安装兼容版本，可将 `GHIDRA_INSTALL_DIR` 指向现有目录，只运行最后一条命令来安装随附的 Python 软件包。在 Windows 上，请将 `JAVA_HOME` 和 `GHIDRA_INSTALL_DIR` 设为原生文件系统路径。使用 Ghidra 后端时保留这两个环境变量。[Ghidra 版本记录](../../../scripts/ghidra-version.env)
