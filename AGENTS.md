# AGENTS.md

## 项目
PatchLens：开源的二进制补丁差异分析工具。docs/design/patchlens-design.md 是唯一的设计依据，
其中“已定决策”“实现规格”“任务清单”三节优先于其他章节。

## 工作方式
- 按任务清单及维护者确认的顺序推进，一次只做一个任务：一个分支、一个 PR。
- 分支名用小写任务编号开头（例如 m1-04-features），PR 标题以任务编号开头（例如 M1-04: Feature extraction）。
- 开工前确认任务依赖列中的前置任务已合并。缺少前置任务时，记录阻塞并继续处理独立任务。
- 标“人工”的任务只准备脚本、模板和材料，在 docs/human-todo.md 记录人工步骤，再继续处理独立任务。
- 人工里程碑验收待办时，可以开发后续里程碑中依赖已满足的任务。验收通过后再确认里程碑完成。
- 非人工任务在验收和 CI 均通过后 squash 合并，再继续下一项。
- 文档没写到的细节自己做合理决定，在 PR 描述里说明；需要改设计时，在同一个 PR 里改 docs/design 并标出。
- PR 描述逐条列出验收标准和验证结果（命令与输出摘要）；做不到的如实写明。

## 命令
- just setup：安装 Rust、Python（uv）和前端依赖
- just lint：rustfmt、clippy、ruff、mypy、eslint
- just test：cargo test 与 pytest；默认跳过 ghidra、network、ida、binja 标记的测试
- just test-ghidra：需要 GHIDRA_INSTALL_DIR 和 JDK 21
- just synth、just fixtures、just bench

## 硬性规则
- 提交的作者和提交者只能是 FLAMINGOFF <117170753+FLAMINGOFF@users.noreply.github.com>。
- 提交信息、PR 标题和描述里不加 Co-authored-by、Signed-off-by、Generated with 等任何署名行。
- 提交信息用英文，格式为 <任务编号>: <简短描述>。
- 不提交任何第三方二进制、PDB，或由它们导出的 PLX 与会话库；测试只用 testdata/synth 生成的样本。
- 不为了通过而跳过、删除或放宽测试。
- 输出必须确定：同样输入两次运行，结果除时间戳外一致。
- 执行阶段可能没有网络：需要网络的测试必须标记 network 并默认跳过；HTTP 用录制的响应回放。
- 代码、注释、日志用英文；用户可见文案同时提供 zh-CN 和 en。
- 不实现自动生成利用代码的功能；LLM 默认关闭，测试不调用在线模型。
