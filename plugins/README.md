# Disassembler plugins / 反汇编器插件

The IDA Pro, Binary Ninja and Ghidra plugins color the functions and blocks that PatchLens found changed, and keep the disassembler's cursor in step with the web workbench. They read everything from `patchlens serve`, so start it first.

IDA Pro、Binary Ninja 和 Ghidra 插件给 PatchLens 找到的有变化的函数和块着色，并让反汇编器的光标与 Web 界面同步。插件的数据都来自 `patchlens serve`，请先启动它。

## Build the packages / 打包

```sh
just package-plugins
```

This writes `patchlens-ida-<version>.zip`, `patchlens-binja-<version>.zip` and `patchlens-ghidra-<version>-ghidra_<Ghidra version>.zip` to `target/plugins/`. Each package carries its own copy of the shared client `common/patchlens_link.py`.

命令在 `target/plugins/` 生成上面三个包，每个包都带一份共用客户端 `common/patchlens_link.py`。

## Connect / 连接

Run `patchlens triage comparison.pldb` once, then `patchlens serve comparison.pldb`. It prints the address and, separately, the access token. Open the old or new binary of that session in the disassembler and connect; the plugin asks for the address and token. To skip the questions, set `PATCHLENS_URL` and `PATCHLENS_TOKEN` before you start the disassembler. The plugin finds its binary in the session by SHA-256, so open the same file that was compared.

先运行一次 `patchlens triage comparison.pldb`，再运行 `patchlens serve comparison.pldb`，它会输出地址，并单独输出访问令牌。在反汇编器中打开该会话的旧版或新版文件后连接，插件会询问地址和令牌。启动反汇编器前设置 `PATCHLENS_URL` 和 `PATCHLENS_TOKEN` 可跳过询问。插件按 SHA-256 在会话中找到对应文件，所以要打开参与对比的同一个文件。

### IDA Pro 9

Unpack the `patchlens` folder of the IDA package into the IDA user plugins folder: `%APPDATA%\Hex-Rays\IDA Pro\plugins` on Windows, `~/.idapro/plugins` on Linux and macOS. Choose Edit > Plugins > PatchLens to connect, and choose it again to stop following.

把 IDA 包中的 `patchlens` 文件夹解压到 IDA 用户插件目录：Windows 为 `%APPDATA%\Hex-Rays\IDA Pro\plugins`，Linux 和 macOS 为 `~/.idapro/plugins`。选择 Edit > Plugins > PatchLens 连接，再选一次停止跟随。

### Binary Ninja 4.0 or later / Binary Ninja 4.0 及以上

Unpack the `patchlens` folder of the Binary Ninja package into the user plugins folder, which Plugins > Open Plugin Folder opens, and restart Binary Ninja. Choose Plugins > PatchLens > Connect, and choose it again to stop following.

把 Binary Ninja 包中的 `patchlens` 文件夹解压到用户插件目录（Plugins > Open Plugin Folder 可打开），然后重启 Binary Ninja。选择 Plugins > PatchLens > Connect 连接，再选一次停止跟随。

### Ghidra

A Ghidra extension installs only into the Ghidra release in its file name; by default that is the release pinned in `scripts/ghidra-version.env`. For another release, run `python scripts/package_plugins.py --ghidra-version <version>`. Install the package with File > Install Extensions in the project window and restart Ghidra. Start Ghidra with `support/pyghidraRun` so that Python 3 scripts can run. In the CodeBrowser, open Window > Script Manager and run `PatchLensFollow.py` from the PatchLens category. Cancel the script in the task monitor to stop following.

Ghidra 扩展只能装进文件名中的那个 Ghidra 版本，默认为 `scripts/ghidra-version.env` 固定的版本；其他版本运行 `python scripts/package_plugins.py --ghidra-version <版本>`。在项目窗口用 File > Install Extensions 安装后重启 Ghidra。用 `support/pyghidraRun` 启动 Ghidra，才能运行 Python 3 脚本。在 CodeBrowser 中打开 Window > Script Manager，运行 PatchLens 分类下的 `PatchLensFollow.py`。在任务监视器中取消脚本即停止跟随。

## Colors and cursor / 颜色与光标

| Color / 颜色 | Meaning / 含义 |
| --- | --- |
| Light yellow / 浅黄 | Changed function / 有变化的函数 |
| Light green / 浅绿 | Added function / 新增函数 |
| Light red / 浅红 | Removed function / 删除函数 |
| Orange-yellow / 橙黄 | Modified block / 修改的块 |
| Green / 绿 | Added block / 新增块 |
| Red / 红 | Removed block / 删除块 |

Binary Ninja tags and Ghidra bookmarks mark ranked candidates as "PatchLens #rank". Selecting a block in the workbench's control-flow graph moves every connected disassembler to that block; moving in a disassembler selects the matching block while a function is open in the workbench, and moves a disassembler that has the other binary open to the matching address. Plugins jump to their own image base plus the saved RVA, so a rebased program still lines up.

Binary Ninja 标签和 Ghidra 书签用“PatchLens #名次”标出有名次的候选。在 Web 界面的控制流图中选中块时，所有已连接的反汇编器都跳到该块；在反汇编器中移动时，若 Web 界面正打开某个函数，会选中对应块，打开另一侧文件的反汇编器也会跳到对应地址。插件跳到“自身映像基址 + 保存的 RVA”，所以重定基址的程序也能对上。

## Development / 开发

`common/patchlens_link.py` uses only the standard library and Python 3.9 syntax so that it runs inside each disassembler. `uv run pytest tests/test_link.py tests/test_package_plugins.py` tests it against a real local service, and `tests/test_web_link.py` checks the workbench side in a browser. [Plugin conventions / 插件约定](../docs/design/patchlens-design.md)

`common/patchlens_link.py` 只用标准库和 Python 3.9 语法，以便在各个反汇编器内运行。`uv run pytest tests/test_link.py tests/test_package_plugins.py` 用真实的本地服务测试它，`tests/test_web_link.py` 在浏览器中检查 Web 界面一侧。
