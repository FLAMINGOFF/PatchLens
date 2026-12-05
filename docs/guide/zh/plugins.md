# 开发反汇编器插件

插件适配器把反汇编器窗口连到本地 PatchLens 工作台。`patchlens serve` 打开会话，提供着色数据和光标事件。共用客户端只使用 Python 标准库，兼容 Python 3.9。宿主环境和合成样本的准备步骤见[安装](./installation.md)和[教程](./tutorial.md)。

## 适配器职责

| 组件 | 源码 | 职责 |
| --- | --- | --- |
| 共用客户端 | `plugins/common/patchlens_link.py` | 对本地请求进行认证，安排着色顺序，发布和跟随光标 |
| IDA Pro | `plugins/ida/patchlens/patchlens_ida.py` | 给函数、指令列表和图节点着色。监听屏幕地址变化，通过 `execute_sync` 在界面线程跳转。 |
| Binary Ninja | `plugins/binja/patchlens/__init__.py` | 设置基本块高亮和候选标签。订阅界面地址变化，在主线程导航。 |
| Ghidra | `plugins/ghidra/PatchLens/ghidra_scripts/PatchLensFollow.py` | 给地址范围着色并添加候选书签。先提交着色事务，再在可取消的 PyGhidra 脚本中跟随光标。 |

1. 用已打开文件的 SHA-256 请求对应的会话侧。从宿主读取当前映像基址，用 `address = image_base + rva` 在绝对地址与 RVA 之间转换。
2. 按 `color_plan()` 给出的顺序着色。地址范围不包含结束地址，块颜色覆盖函数颜色。已排名的函数可能带有 `PatchLens #<rank>` 标签。
3. 每次连接用 `new_source()` 生成来源标识，从最新事件之后开始跟随。宿主地址变化时调用 `Publisher.moved()`。跟随事件跳转前调用 `Publisher.suppress()`，避免回发同一地址。界面操作在宿主的界面线程或脚本线程执行。
4. 断开时停止发布和跟随任务。宿主注册了地址回调时一并注销。

## 工作台协议

`Link` 直接连接服务打印的 `http://127.0.0.1:<port>` 地址，并在 Bearer 授权头中传递令牌。URL 和日志不携带令牌。

| 请求 | 结果 |
| --- | --- |
| `GET /api/link/sides` | 列出会话输入。同一摘要出现多次时，服务取第一处匹配。 |
| `GET /api/link/coloring?sha256=<digest>` | 返回有变化、新增或删除的函数和块范围。会话缺少该摘要时返回 HTTP 404。 |
| `POST /api/link/cursor` | 宿主发送 `source`、`sha256` 和 `rva`。工作台发送匹配 ID 和至少一侧的 RVA。响应含序号，以及按文件摘要列出的目标地址。 |
| `GET /api/link/cursor?after=<seq>&wait=<seconds>` | 返回序号大于 `after` 的最近事件，等候超时则返回 HTTP 204。最长等待 30 秒。 |

服务根据块内偏移定位未变化的块，变化的块则跳到对侧配对块的起始地址。当前块缺少配对时，跳到对侧函数入口。服务在内存中仅保留最近一次光标事件，重启后需重新连接以取得新令牌和序号。

## 离线打包和验证

开发环境就绪后，在仓库根目录构建三个 ZIP 包，并用合成会话检查包的内容、可复现性及共用客户端。

```sh
uv run --offline --no-project --python 3.12 python scripts/package_plugins.py --out target/plugins
uv run --offline --locked --no-sync pytest tests/test_link.py tests/test_package_plugins.py
```

`just package-plugins` 调用同一个打包脚本。各包包含客户端和许可证，版本取自 `pyproject.toml`。Ghidra 包默认对应 `scripts/ghidra-version.env` 固定的版本，也可用脚本的 `--ghidra-version` 指定已安装的版本。

已有前端依赖与 Playwright Chromium 时，可用回环服务验证工作台光标交互。

```sh
just build-web
uv run --offline --locked --no-sync pytest -m "browser and not network" tests/test_web_link.py
```

人工验证时，运行 `just synth`，用 `testdata/synth/out/feature-flag/elf-x86_64-gcc/{old,new}/debug/sample.so` 下的一对可执行文件创建单独的会话。在工作台打开这个会话，在反汇编器中打开参与对比的其中一个文件。确认着色，分别从两侧选块验证光标联动，最后断开连接。自动化覆盖客户端、服务和浏览器，宿主界面在各反汇编器中分别验收。
