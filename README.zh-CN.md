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

## 项目资料

- [设计文档和任务清单](docs/design/patchlens-design.md)
- [贡献流程](AGENTS.md)
- [Apache 2.0 许可证](LICENSE)
