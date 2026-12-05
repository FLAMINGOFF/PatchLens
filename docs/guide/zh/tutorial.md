# 第一次对比

本例将合成函数 `sample_value` 的返回值从 4 改为 5。生成器会写出两份本地 PLX 文件，其中保存了指令和基本块。完成[安装](./installation.md)后，在仓库根目录打开 Bash。

## 生成样本并对比

```bash
work="$(mktemp -d)"
uv run --locked --no-sync python testdata/synth/gallery.py constant-update --out "$work"
uv run --locked --no-sync patchlens --lang zh-CN diff \
  "$work/old.plx" "$work/new.plx" -o "$work/comparison.pldb"
```

对比会配对一个函数，并将它标记为有变化。`.pldb` 会话库保存匹配结果和结构差异。

## 排序并导出报告

```bash
uv run --locked --no-sync patchlens --lang zh-CN triage "$work/comparison.pldb" --top 5
uv run --locked --no-sync patchlens --lang zh-CN report \
  "$work/comparison.pldb" -f html -o "$work/report.html"
```

研判会把排名保存到会话库。候选列表应只有 `sample_value`，规则列为空。在本机打开 `$work/report.html`，可查看 `mov` 指令中变化的立即数。若需要结构化报告，可将输出选项换成 `-f json -o "$work/report.json"`。

## 在浏览器中查看会话

构建界面后，在空闲的本地回环端口启动工作台。

```bash
just build-web
uv run --locked --no-sync patchlens --lang zh-CN serve "$work/comparison.pldb" --port 0
```

在浏览器中打开终端输出的 `127.0.0.1` 地址，输入同一终端中的访问令牌。选择候选函数，在两侧视图中查看改变的指令。在终端按 Ctrl+C 可停止服务。

可以换一组样本重复对比，观察不同类型的变化。[案例画廊](../../../site/gallery/zh.md)
