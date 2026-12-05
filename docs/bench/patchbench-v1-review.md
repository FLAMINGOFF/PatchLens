# V1-02 PatchBench 人工复核 / PatchBench manual review

将已审核的案例按 Windows、Linux 和固件汇总。`reviewed_patches` 填已去重且真值已复核的补丁案例数。跨平台案例只归入一个主类别。`reviewed_controls` 单独填写已复核的负对照，不计入补丁案例数。

Summarize accepted cases by Windows, Linux and firmware. Use `reviewed_patches` for distinct patch cases with reviewed reference labels. Count a case that covers multiple platforms under one primary category. Enter reviewed negative controls separately in `reviewed_controls`.

从零值模板复制一份本地文件。填写汇总后，在仓库根目录运行离线核对命令。[汇总模板](../../bench/review/patchbench-v1-template.json)

Copy the zero-count template to a local file. After entering the counts, run the offline check from the repository root. [Summary template](../../bench/review/patchbench-v1-template.json)

```sh
review_dir=$(mktemp -d)
cp bench/review/patchbench-v1-template.json "$review_dir/summary.json"
# Enter the reviewed counts in summary.json, then run the check.
python3 scripts/patchbench_review.py "$review_dir/summary.json"
```

| 退出码 / Exit code | 含义 / Meaning |
| --- | --- |
| `0` | 至少 150 个已复核补丁案例，三类各有覆盖，另有至少 10 个负对照。 / At least 150 reviewed patch cases, coverage in all three categories and at least 10 negative controls. |
| `1` | 格式有效，`missing` 列出未达门槛的计数或类别。 / The summary is valid. `missing` lists unmet counts or categories. |
| `2` | 文件无法读取或格式无效。 / The file is unreadable or its format is invalid. |

10 个负对照沿用 M2-12 的下限。脚本验证汇总字段和覆盖门槛。案例去重、真值复核、清单校验以及样本可复现性需要各自的人工验收记录。

The minimum of ten negative controls carries forward from M2-12. The script validates the summary fields and coverage thresholds. Deduplication, reference labels, manifest validation and reproducibility each require an independent review record.

## 验收记录 / Acceptance record

| 检查项 / Check | 记录结果 / Record the result |
| --- | --- |
| 汇总覆盖 / Coverage summary | 填写复核日期和脚本输出中的三类计数。 / Record the review date and the three category counts from the script output. |
| 去重与真值 / Deduplication and reference labels | 记录复核结论及待处理的数量。 / Record the review outcome and the number of outstanding items. |
| 正式清单校验 / Manifest validation | 待正式清单和校验结果齐备后，记录清单修订号和验收结论。 / Record the revision and review outcome when the manifest and its validation results are available. |
| 全量可复现性 / Corpus reproducibility | 记录已验证数、未验证数和验收结论。 / Record verified and unverified totals and the review outcome. |

在公开验收记录中只保留汇总计数和结论。[人工待办](../human-todo.md)

Keep public acceptance records limited to aggregate counts and outcomes. [Manual tasks](../human-todo.md)
