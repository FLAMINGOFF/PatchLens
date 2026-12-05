# 文件格式

## PLX 分析导出

`.plx` 是保存单个已分析程序的 SQLite 数据库。`program` 行以 SHA-256 标识输入，并记录架构、格式和映像基址。结构表存储函数、函数分块、基本块、指令、控制流边、调用和引用。标签和中间表示摘要保留额外的分析信息。伪代码和语法树记录可选。[PLX v1 SQL 模式](../../../schemas/plx-v1.sql)

RVA 是相对于所在侧映像基址的地址。将基址与 RVA 相加可得到对应的虚拟地址。函数分块和基本块的 `end_rva` 不包含端点。函数 ID 和基本块 ID 的作用域限于各自的 PLX 文件。

可向 `patchlens analyze` 传入已有 PLX 进行校验。向 `patchlens diff` 传入两份 PLX 导出，可直接比较已保存的结构。PatchLens 分析二进制时，默认将 PLX 保存在缓存目录中的 `plx/<SHA-256 的前两位>/<sha256>.plx`。同名 JSON 记录缓存复用所需的分析后端、版本和分析选项。[分析结果模式](../../../schemas/analyze-v1.schema.json)

## PLDB 对比会话

`.pldb` 是保存对比会话的 SQLite 数据库。`pair` 和 `side` 表记录参与对比的输入及其原始 SHA-256。目录对比会话可以包含多个文件对。每个 `function_match.id` 标识会话中的一条对比关系。`old_fid` 和 `new_fid` 分别引用两侧 PLX 导出中的函数。一条关系可以只有一端。[PLDB v1 SQL 模式](../../../schemas/pldb-v1.sql)

会话保存基本块配对、结构编辑以及函数视图中已有的伪代码。排序与规则证据保存在 `finding` 和 `rule_hit`，审阅备注和结论保存在 `annotation`。`function_view.view_zst` 列包含采用 Zstandard 压缩的 JSON，内部模式标识为 `patchlens.function_view/v1`。载荷模式也定义了两侧元数据、匹配证据等 JSON 字段。[PLDB v1 JSON 模式](../../../schemas/pldb-v1.schema.json)

这两种数据库都使用 SQLite 的 `PRAGMA user_version = 1`。PatchLens 会拒绝无法识别的版本。请向命令传入对应的文件类型，直接读取数据库列前先核对模式。在 Python 中可以用 `patchlens.open(path)` 打开 PLDB 会话。[Python API](../../../python/patchlens/__init__.py)

## 报告

导出前运行 `patchlens triage` 保存排序。报告使用已保存的结果。完成[首次对比](./tutorial.md)后，可以用同一份合成会话试跑以下命令。

```sh
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f html -o "$work/report.html"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f json -o "$work/report.json"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f md -o "$work/report.md"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f sarif -o "$work/report.sarif"
```

| `-f` 参数值 | 输出 | 内容 |
| --- | --- | --- |
| `html`（默认） | `.html` | 可独立打开的本地报告，包含排序、结构差异、标注和已有伪代码。 |
| `json` | `.json` | UTF-8 编码的 `patchlens.triage/v1` 数据，包含候选排序、分数、证据、基本块计数和会话概要。存在已保存的标注或唯一关联公告时也会写入。[JSON 模式](../../../schemas/triage-v1.schema.json) |
| `md` 或 `markdown` | `.md` | 包含概要、排序、证据、结构差异和已有伪代码的 Markdown 报告。 |
| `sarif` | `.sarif` | 单个已对比文件对的 SARIF 2.1.0 报告，包含候选位置和分数。[SARIF 校验模式](../../../testdata/fixtures/sarif/sarif-schema-2.1.0.json) |
| `bindiff` | `.BinDiff` | 单个已对比文件对的 BinDiff 8 SQLite 结果库，包含一对一配对。要求配置的缓存中存在两份匹配的 PLX。BinDiff 打开时读取结果库同目录下对应的 `.BinExport` 文件。[导出实现](../../../python/patchlens/reports/_bindiff.py) |

如果有匹配的本地分析工程，HTML 和 Markdown 可以从工程中补齐缺失的伪代码。工程或伪代码不可用时，报告仍会包含已保存的结构差异。

用 `-f json` 选择 JSON 报告文件。用 `--json` 在标准输出打印 `patchlens.report/v1` 命令结果，其中包含已写入文件的路径和格式。读取标准输出时请用其独立的模式。[报告命令结果模式](../../../schemas/report-v1.schema.json)

其他结构化命令结果各有自己的模式标识，包括 `diff` 和 `diff-tree` 的结果。根据载荷中的 `schema` 字段选择读取方式。[对比结果模式](../../../schemas/diff-v1.schema.json) · [目录对比结果模式](../../../schemas/diff-tree-v1.schema.json)
