# PatchBench v0 清单 / PatchBench v0 manifest

复制清单模板，每个样本条目记录平台、组件、架构、版本和 SHA-256。计入 v0 的真实样本由评审人选择，真值由两名不同的标注人复核。负对照使用 `control-` 开头的标识，`truth` 留空。[清单模板](patchbench-v0.template.yaml)

Copy the manifest template and record the platform, component, architecture, versions and SHA-256 for each sample. Reviewers select the v0 cases and two distinct reviewers confirm the ground truth for each CVE. Use an ID starting with `control-` and leave `truth` empty for negative controls. [Manifest template](patchbench-v0.template.yaml)

运行下列命令可检查 YAML 结构、条目标识和真值字段。加上 `--cache-dir` 可校验已经准备好的本地文件。清单中的十六进制 SHA-256 大小写均可，本地缓存路径使用小写。缓存下的文件路径为 `sha256/<摘要前两位>/<完整摘要>`。

Run the first command to validate the YAML structure, sample IDs and ground-truth fields. Add `--cache-dir` to verify files already prepared in a local cache. The manifest accepts either case for hexadecimal SHA-256 values. Cache paths use lowercase as `sha256/<first two digest characters>/<full digest>`.

```sh
uv run --locked --no-sync python -m scripts.check_patchbench path/to/manifest.yaml
uv run --locked --no-sync python -m scripts.check_patchbench path/to/manifest.yaml --cache-dir path/to/cache
```

清单和证据引用可提交到仓库。样本文件及其导出保存在本地缓存。取样规模与人工复核要求记在待办中。[人工待办](../../docs/human-todo.md)

Commit the manifest and its evidence references. Keep sample files and derived data in the local cache. The manual task list records the v0 sample counts and review inputs. [Manual tasks](../../docs/human-todo.md)

[patchbench-v0.yaml](patchbench-v0.yaml) 是 v0 清单草稿，真值待两人复核。下载与运行见[基准说明](../../docs/bench/README.md#patchbench-真实样本--patchbench-real-samples)。

[patchbench-v0.yaml](patchbench-v0.yaml) is the v0 draft; its ground truth awaits two reviewers. See the [benchmark guide](../../docs/bench/README.md#patchbench-真实样本--patchbench-real-samples) to download and run it.
