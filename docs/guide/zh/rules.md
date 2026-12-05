# 编写和测试规则

PatchLens 规则检查本地函数对比中已记录的证据。本例中的审阅规则标记合成程序中新增的 `EnabledMode` 辅助函数调用。SQL 夹具从本仓库构建的程序导出，测试可离线运行，无需分析后端。[合成夹具源码](../../../testdata/synth/cases/feature-flag.c)

## 准备测试目录

完成[安装](./installation.md)后，在 PatchLens 仓库根目录的 POSIX shell 中执行以下命令。新文件都写入临时项目。规则测试命令以该项目为基准解析用例和夹具路径。

```sh
work=$(mktemp -d)
mkdir -p "$work/rules" "$work/testdata/fixtures" \
  "$work/tests/rules/mode-call/pos" "$work/tests/rules/mode-call/neg"
cp testdata/fixtures/rules/feature-flag-old.sql \
  "$work/testdata/fixtures/previous.sql"
cp testdata/fixtures/rules/feature-flag-new.sql \
  "$work/testdata/fixtures/updated.sql"
```

## 编写规则

```sh
cat > "$work/rules/mode-call.yaml" <<'YAML'
id: example.mode-call
title:
  en: New call to EnabledMode
  zh-CN: 新增对 EnabledMode 的调用
cwe: []
weight: 0.2
when:
  calls_added: [EnabledMode]
evidence: [calls_added]
tests:
  positive: tests/rules/mode-call/pos
  negative: tests/rules/mode-call/neg
YAML
```

`id` 应唯一，`weight` 应是 0 到 1 之间的有限数值。规则命中时，该权重参与审阅排序。本例跟踪普通行为变化，`cwe` 留空。[规则模式](../../../schemas/rule-v0.schema.json)

`when` 中的谓词必须全部匹配。可选的 `unless` 中任一谓词匹配时，规则不会命中。`calls_added` 接受一组区分大小写的通配模式，并用它们检查新增的调用目标。本例直接使用函数名。`evidence` 指定命中后保留的证据类型。未知键、重复键等 YAML 错误会标出文件和行号。[规则加载器](../../../python/patchlens/rules/loader.py)

## 运行正例和反例

正例检查 `patchlens_case` 中新增的调用。反例交换同一对输入，此时调用变为删除。运行器从对比结果中选取指定函数，并检查规则结果是否符合 `expect`。每个用例使用一个 `case.yaml` 文件，所引用的 PLX 或 SQL 夹具必须在项目的 `testdata/fixtures` 目录下。[用例模式](../../../schemas/rule-case-v0.schema.json)

```sh
cat > "$work/tests/rules/mode-call/pos/case.yaml" <<'YAML'
old: testdata/fixtures/previous.sql
new: testdata/fixtures/updated.sql
function: patchlens_case
expect: true
YAML
cat > "$work/tests/rules/mode-call/neg/case.yaml" <<'YAML'
old: testdata/fixtures/updated.sql
new: testdata/fixtures/previous.sql
function: patchlens_case
expect: false
YAML

uv run --locked --no-sync patchlens rules test example.mode-call \
  --rules-dir "$work/rules" --project-root "$work"
```

预期执行一条规则，两个用例通过，零失败。加 `--json` 可输出带版本号的测试结果。用例结果与预期不符，或规则和用例的 YAML 无效时，命令以状态码 5 退出。指定 `--rules-dir` 时，本次运行采用该目录中的规则。在仓库根目录运行 `patchlens rules test` 可测试内置规则。[测试结果模式](../../../schemas/rules-test-v1.schema.json)
