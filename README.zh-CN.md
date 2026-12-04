# PatchLens

[English](README.md)

PatchLens 是一个开源的二进制补丁差异分析项目。M0-01 提供 Rust 工作区、Python 包和 React Web 骨架。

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

## 存储格式

PLX 保存单个文件的分析数据。Python 写入器可用 `patchlens.plx.create_plx(path)` 初始化 PLX 数据库。上下文提供启用外键检查的 SQLite 连接，成功退出后原子发布并替换已有的目标文件。[PLX v1 表结构](schemas/plx-v1.sql)

会话库（`.pldb`）保存一次对比的结果。[会话库 v1 表结构](schemas/pldb-v1.sql)

## 合成样本

启动 Docker 后运行 `just synth`，可构建 ELF x86_64（GCC 和 Clang）、ELF aarch64 和带 PDB 的 PE x64 样本。各目标均有带符号和去符号版本，产物与 SHA-256 清单写入 `testdata/synth/out/`。工具链镜像使用 `linux/amd64`，其他架构的主机需要在 Docker 中启用 amd64 模拟。

运行 `just synth <输出目录> --no-cache` 可在独立目录中干净构建。每次构建都会验证目标组合、调试信息、哈希，以及六类噪声对照的行为和预期编译差异。[合成样本真值](testdata/synth/truth.json)

## 项目资料

- [设计文档和任务清单](docs/design/patchlens-design.md)
- [贡献流程](AGENTS.md)
- [Apache 2.0 许可证](LICENSE)
