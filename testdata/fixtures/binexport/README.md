# BinExport import fixtures

Each stem is one synthetic pair built by `testdata/synth/build.py`. The files are:

- `<stem>-old.<ext>` and `<stem>-new.<ext>`: the synthetic samples (`.so` or `.dll`), unchanged. Their SHA-256 values are in `<stem>.json` and in the synthetic manifest.
- `<stem>-old.<ext>.BinExport` and `<stem>-new.<ext>.BinExport`: BinExport2 files that Ghidra 12.1.4 wrote with the BinExport extension built from google/binexport commit 964b13f, after analysis with the Ghidra backend's options.
- `<stem>-old-ghidra.sql` and `<stem>-new-ghidra.sql`: the structural rows of the Ghidra backend's PLX for the same samples, with `created_at` fixed.
- `<stem>.json`: the truth labels from `testdata/synth/truth.json` for that pair.

Regenerate them with

```
GHIDRA_INSTALL_DIR=<Ghidra with BinExport> uv run python scripts/binexport_parity.py \
  testdata/synth/out/manifest.json --work-dir work/binexport \
  --case <case> --target <target> --symbols <symbols> --fixtures testdata/fixtures/binexport
```

每组文件来自 `testdata/synth/build.py` 生成的一对合成样本：样本本身、Ghidra 12.1.4 加 BinExport 扩展（google/binexport 提交 964b13f）按 Ghidra 后端分析选项导出的 BinExport2 文件、Ghidra 后端 PLX 的结构行，以及该对样本的真值标签。重新生成的命令见上。
