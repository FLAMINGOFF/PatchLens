"""PatchLens command-line entry point."""

import json
import os
import sys
from collections.abc import Callable, Sequence
from contextlib import ExitStack, suppress
from dataclasses import asdict
from io import TextIOWrapper
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, TypeVar

import typer
from typer._click.exceptions import ClickException, UsageError
from typer.core import TyperGroup

from patchlens import _core, api
from patchlens.cli._options import GlobalOptions
from patchlens.cli.bench import bench
from patchlens.config import ConfigError, Settings
from patchlens.errors import PatchLensError
from patchlens.reports import report as export_report
from patchlens.reports import report_format, triage_payload
from patchlens.session import open_session

if TYPE_CHECKING:
    from patchlens.fetch import FetchResult

_ERROR_LABELS: dict[int, tuple[str, str]] = {
    1: ("Invalid usage or configuration", "用法或配置有误"),
    2: ("Invalid input", "输入无效"),
    3: ("Analysis backend failed", "分析后端失败"),
    4: ("Network or retrieval failed", "网络请求或获取失败"),
    5: ("Validation failed", "校验失败"),
    10: ("Internal error", "内部错误"),
}
T = TypeVar("T")


def _error(code: int, lang: str | None, detail: object) -> None:
    english, chinese = _ERROR_LABELS.get(code, _ERROR_LABELS[10])
    typer.echo(f"{chinese if lang == 'zh-CN' else english} ({detail})", err=True)


def _restore_stream(stream: TextIOWrapper) -> None:
    with suppress(BrokenPipeError):
        stream.reconfigure(errors="strict")


class _PatchLensGroup(TyperGroup):
    """Use PatchLens's usage code without changing input error code 2."""

    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = True,
        **extra: Any,
    ) -> Any:
        with ExitStack() as streams:
            # Typer renders bilingual help directly to stdout. Retain the
            # caller's encoding and escape text that the stream cannot encode.
            for stream in (sys.stdout, sys.stderr):
                if (
                    isinstance(stream, TextIOWrapper)
                    and stream.errors == "strict"
                    and stream.encoding.lower() != "utf-8"
                ):
                    stream.reconfigure(errors="backslashreplace")
                    streams.callback(_restore_stream, stream)
            if not standalone_mode:
                return super().main(
                    args, prog_name, complete_var, False, windows_expand_args, **extra
                )
            try:
                result = super().main(
                    args, prog_name, complete_var, False, windows_expand_args, **extra
                )
            except UsageError as error:
                lang = os.environ.get("PATCHLENS_LANG")
                if error.ctx is not None:
                    root = error.ctx.find_root()
                    explicit = root.params.get("lang")
                    if isinstance(explicit, str):
                        lang = explicit
                    if (
                        isinstance(root.obj, GlobalOptions)
                        and root.obj.lang is not None
                    ):
                        lang = root.obj.lang
                if lang == "zh-CN":
                    _error(1, lang, error.format_message())
                else:
                    error.show()
                raise SystemExit(1) from error
            except ClickException as error:
                error.show()
                raise SystemExit(error.exit_code) from error
            except typer.Abort as error:
                raise SystemExit(1) from error
            except PatchLensError as error:
                _error(error.exit_code, os.environ.get("PATCHLENS_LANG"), error)
                raise SystemExit(error.exit_code) from error
            except Exception as error:
                _error(10, os.environ.get("PATCHLENS_LANG"), error)
                raise SystemExit(10) from error
            raise SystemExit(result if isinstance(result, int) else 0)


app = typer.Typer(add_completion=False, cls=_PatchLensGroup)
app.add_typer(bench, name="bench")
rules_cli = typer.Typer(help="Inspect and test rules. 查看并测试规则。")
app.add_typer(rules_cli, name="rules")
fetch_cli = typer.Typer(
    help="Download files before and after an update. 下载更新前后的文件。",
    no_args_is_help=True,
)
app.add_typer(fetch_cli, name="fetch")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", help="Show the version and exit. 显示版本并退出。"),
    ] = False,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
    lang: Annotated[
        str | None, typer.Option("--lang", help="Language en or zh-CN. 界面语言。")
    ] = None,
    cache_dir: Annotated[
        Path | None, typer.Option("--cache-dir", help="Cache directory. 缓存目录。")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="TOML settings file. TOML 配置文件。"),
    ] = None,
    verbose: Annotated[
        int,
        typer.Option("-v", "--verbose", count=True, help="Show details. 显示详情。"),
    ] = 0,
    quiet: Annotated[
        bool, typer.Option("-q", "--quiet", help="Suppress progress. 静默进度信息。")
    ] = False,
) -> None:
    if version:
        typer.echo(f"patchlens {_core.version()}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(1)
    if quiet and verbose:
        _error(1, lang or os.environ.get("PATCHLENS_LANG"), "Choose either -v or -q")
        raise typer.Exit(1)
    ctx.obj = GlobalOptions(
        config, cache_dir, lang, json_output, -1 if quiet else verbose or None
    )


def _settings(
    ctx: typer.Context,
    *,
    backend: str | None = None,
    symbols: str | None = None,
    json_output: bool | None = None,
) -> Settings:
    options = ctx.find_root().obj
    if not isinstance(options, GlobalOptions):
        raise RuntimeError("PatchLens command settings are missing")
    try:
        return options.resolve(
            backend=backend, symbols=symbols, json_output=json_output
        )
    except ConfigError as error:
        _error(1, options.lang or os.environ.get("PATCHLENS_LANG"), error)
        raise typer.Exit(1) from error


def _invoke(settings: Settings, action: Callable[[], T]) -> T:
    try:
        return action()
    except (ConfigError, PatchLensError) as error:
        code = error.exit_code if isinstance(error, PatchLensError) else 1
        _error(code, settings.lang, error)
        raise typer.Exit(code) from error
    except Exception as error:
        _error(10, settings.lang, error)
        raise typer.Exit(10) from error


def _emit(
    settings: Settings,
    command: str,
    key: str,
    path: Path,
    summary: dict[str, object] | None = None,
) -> None:
    if settings.verbosity > 0:
        label = "已生成分析数据" if command == "analyze" else "已写入会话库"
        english = "Analysis ready" if command == "analyze" else "Session written"
        typer.echo(f"{label if settings.lang == 'zh-CN' else english} {path}", err=True)
    if settings.json_output:
        payload: dict[str, object] = {
            "schema": f"patchlens.{command}/v1",
            "patchlens_version": _core.version(),
            key: str(path),
        }
        if summary is not None:
            payload["summary"] = summary
        typer.echo(json.dumps(payload, sort_keys=True, allow_nan=False))
    else:
        typer.echo(str(path))


@fetch_cli.command("windows")
def fetch_windows_files(
    ctx: typer.Context,
    cve: Annotated[str, typer.Option("--cve", help="CVE ID. CVE 编号。")],
    file: Annotated[
        str, typer.Option("--file", help="File name, e.g. clfs.sys. 文件名。")
    ],
    out: Annotated[
        Path, typer.Option("-o", "--out", help="Output directory. 输出目录。")
    ],
    arch: Annotated[
        str, typer.Option("--arch", help="x64, arm64 or x86. 架构。")
    ] = "x64",
    os_release: Annotated[
        str | None,
        typer.Option(
            "--os",
            help="Windows release such as 11-24H2. Defaults to the newest affected "
            "Windows 11 release. Windows 版本，默认取受影响的最新 Windows 11。",
        ),
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass cached responses. 不使用已缓存的响应。"),
    ] = False,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Fetch both builds of a Windows file and their PDBs. 获取 Windows 文件补丁前后两版及其 PDB。"""
    from patchlens.fetch import fetch_windows

    settings = _settings(ctx, json_output=json_output)
    result = _invoke(
        settings,
        lambda: fetch_windows(
            cve,
            file,
            arch,
            out,
            cache_dir=settings.cache_dir,
            os_key=os_release,
            refresh=refresh,
        ),
    )
    _emit_fetch(settings, result)


@fetch_cli.command("linux")
def fetch_linux_files(
    ctx: typer.Context,
    package: Annotated[
        str,
        typer.Option("--package", help="Binary package, e.g. libcurl4. 二进制包名。"),
    ],
    old: Annotated[
        str, typer.Option("--old", help="Version before the fix. 修复前的版本。")
    ],
    new: Annotated[
        str, typer.Option("--new", help="Version with the fix. 修复后的版本。")
    ],
    out: Annotated[
        Path, typer.Option("-o", "--out", help="Output directory. 输出目录。")
    ],
    distro: Annotated[
        str,
        typer.Option(
            "--distro",
            help="debian (snapshot.debian.org) or ubuntu (Launchpad). 发行版。",
        ),
    ] = "debian",
    arch: Annotated[
        str, typer.Option("--arch", help="Architecture, e.g. amd64. 架构。")
    ] = "amd64",
    file: Annotated[
        list[str] | None,
        typer.Option(
            "--file",
            help="Keep only this ELF file, by name or package path; repeatable. "
            "只保留该 ELF 文件，可按文件名或包内路径指定，可重复。",
        ),
    ] = None,
    cve: Annotated[
        str | None,
        typer.Option("--cve", help="Record this CVE from NVD. 记录该 CVE 的公告。"),
    ] = None,
    debuginfod: Annotated[
        list[str] | None,
        typer.Option(
            "--debuginfod",
            help="debuginfod server URL instead of the distribution's; repeatable. "
            "替代发行版默认服务器的 debuginfod 地址，可重复。",
        ),
    ] = None,
    no_debuginfod: Annotated[
        bool,
        typer.Option(
            "--no-debuginfod",
            help="Take debug files only from -dbgsym packages. 只从调试符号包取调试文件。",
        ),
    ] = False,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass cached responses. 不使用已缓存的响应。"),
    ] = False,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Fetch the ELF files of two package versions and their DWARF. 获取两个版本软件包中的 ELF 文件及其调试信息。"""
    from patchlens.fetch import fetch_linux

    settings = _settings(ctx, json_output=json_output)
    if no_debuginfod and debuginfod:
        _error(1, settings.lang, "Choose either --debuginfod or --no-debuginfod")
        raise typer.Exit(1)
    result = _invoke(
        settings,
        lambda: fetch_linux(
            package,
            old,
            new,
            out,
            cache_dir=settings.cache_dir,
            distro=distro,
            arch=arch,
            files=file or (),
            cve=cve,
            debuginfod=() if no_debuginfod else debuginfod or None,
            refresh=refresh,
        ),
    )
    if settings.verbosity >= 0:
        for item in result.data["files"]:
            for side in ("old", "new"):
                record = item[side]
                if record is not None and record["dwarf"] == "none":
                    english = f"No debug information for {record['path']}"
                    chinese = f"未找到 {record['path']} 的调试信息"
                    typer.echo(
                        chinese if settings.lang == "zh-CN" else english, err=True
                    )
    _emit_fetch(settings, result)


@fetch_cli.command("firmware")
def fetch_firmware_files(
    ctx: typer.Context,
    old: Annotated[
        str,
        typer.Option(
            "--old",
            help="Old image: a file or https URL. 旧版镜像：文件或 https 地址。",
        ),
    ],
    new: Annotated[
        str,
        typer.Option(
            "--new",
            help="New image: a file or https URL. 新版镜像：文件或 https 地址。",
        ),
    ],
    out: Annotated[
        Path, typer.Option("-o", "--out", help="Output directory. 输出目录。")
    ],
    old_sha256: Annotated[
        str | None,
        typer.Option(
            "--old-sha256",
            help="Expected SHA-256 of the old image. 旧版镜像的 SHA-256。",
        ),
    ] = None,
    new_sha256: Annotated[
        str | None,
        typer.Option(
            "--new-sha256",
            help="Expected SHA-256 of the new image. 新版镜像的 SHA-256。",
        ),
    ] = None,
    unblob: Annotated[
        Path | None,
        typer.Option(
            "--unblob",
            help="unblob executable. Defaults to PATCHLENS_UNBLOB, then PATH. "
            "unblob 可执行文件，默认取 PATCHLENS_UNBLOB，其次是 PATH。",
        ),
    ] = None,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Bypass cached downloads. 不使用已缓存的下载。"),
    ] = False,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Unpack two firmware images and list changed ELF files. 解包两版固件并列出变化的 ELF 文件。"""
    from patchlens.fetch import fetch_firmware

    settings = _settings(ctx, json_output=json_output)
    result = _invoke(
        settings,
        lambda: fetch_firmware(
            old,
            new,
            out,
            cache_dir=settings.cache_dir,
            old_sha256=old_sha256,
            new_sha256=new_sha256,
            unblob=[str(unblob)] if unblob is not None else None,
            refresh=refresh,
        ),
    )
    if settings.verbosity >= 0:
        chinese = settings.lang == "zh-CN"
        for side in ("old", "new"):
            if not result.data[side]["complete"]:
                name = result.data[side]["image"]["name"]
                typer.echo(
                    f"unblob 解包 {name} 时有错误，结果可能不完整"
                    if chinese
                    else f"unblob reported errors for {name}; the files may be incomplete",
                    err=True,
                )
        files = result.data["files"]
        typer.echo(
            f"变化的 ELF 文件：{len(files)}"
            if chinese
            else f"Changed ELF files: {len(files)}",
            err=True,
        )
        labels = {"changed": "修改", "added": "新增", "removed": "删除"}
        for item in files:
            status = labels[item["status"]] if chinese else item["status"]
            typer.echo(f"  {status}\t{item['path']}", err=True)
    _emit_fetch(settings, result)


def _emit_fetch(settings: Settings, result: "FetchResult") -> None:
    if settings.verbosity > 0:
        label = (
            "已写入获取清单" if settings.lang == "zh-CN" else "Fetch manifest written"
        )
        typer.echo(f"{label} {result.manifest}", err=True)
    if settings.json_output:
        payload = {**result.data, "manifest": str(result.manifest)}
        typer.echo(json.dumps(payload, sort_keys=True, allow_nan=False))
    else:
        typer.echo(str(result.manifest))


@app.command()
def analyze(
    ctx: typer.Context,
    binary: Annotated[Path, typer.Argument(help="Input binary. 输入二进制文件。")],
    backend: Annotated[
        str | None, typer.Option("--backend", help="Analysis backend. 分析后端。")
    ] = None,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Export or reuse a PLX analysis. 导出或复用 PLX 分析结果。"""
    settings = _settings(ctx, backend=backend, json_output=json_output)
    path = _invoke(settings, lambda: api.analyze_file(binary, settings))
    _emit(settings, "analyze", "plx", path)


@app.command()
def diff(
    ctx: typer.Context,
    old: Annotated[Path, typer.Argument(help="Old binary or PLX. 旧版二进制或 PLX。")],
    new: Annotated[Path, typer.Argument(help="New binary or PLX. 新版二进制或 PLX。")],
    out: Annotated[
        Path, typer.Option("-o", "--out", help="Session file. 会话库路径。")
    ],
    backend: Annotated[
        str | None, typer.Option("--backend", help="Analysis backend. 分析后端。")
    ] = None,
    symbols: Annotated[
        str | None,
        typer.Option(
            "--symbols",
            help="Auto, none, or a local symbol directory. 自动、不加载或本地符号目录。",
        ),
    ] = None,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Compare two inputs and write a session. 对比两个输入并写入会话库。"""
    settings = _settings(ctx, backend=backend, symbols=symbols, json_output=json_output)
    session, summary = _invoke(
        settings, lambda: api.diff_files(old, new, settings, out=out)
    )
    _emit(settings, "diff", "session", session.path, summary)


@app.command("diff-tree")
def diff_tree(
    ctx: typer.Context,
    old: Annotated[Path, typer.Argument(help="Old directory. 旧版目录。")],
    new: Annotated[Path, typer.Argument(help="New directory. 新版目录。")],
    out: Annotated[
        Path, typer.Option("-o", "--out", help="Session file. 会话库路径。")
    ],
    backend: Annotated[
        str | None, typer.Option("--backend", help="Analysis backend. 分析后端。")
    ] = None,
    symbols: Annotated[
        str | None,
        typer.Option(
            "--symbols",
            help="Auto, none, or a local symbol directory. 自动、不加载或本地符号目录。",
        ),
    ] = None,
    jobs: Annotated[
        int | None,
        typer.Option(
            "-j",
            "--jobs",
            min=1,
            help="File pairs to compare at once, up to 4 by default. "
            "同时对比的文件对数，默认最多 4。",
        ),
    ] = None,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Compare two directory trees and write one session. 对比两个目录树并写入同一个会话库。"""
    from patchlens.tree import TreeFile, diff_tree_files

    settings = _settings(ctx, backend=backend, symbols=symbols, json_output=json_output)
    chinese = settings.lang == "zh-CN"

    def progress(item: TreeFile) -> None:
        if settings.verbosity > 0:
            label = "已对比" if chinese else "Compared"
            typer.echo(f"{label} {item.path}", err=True)

    result = _invoke(
        settings,
        lambda: diff_tree_files(
            old, new, settings, out=out, jobs=jobs, progress=progress
        ),
    )
    counts = result.summary()
    if settings.verbosity >= 0:
        if chinese:
            line = (
                f"变化 {counts['changed']} 个（已对比 {counts['compared']} 个），"
                f"未变 {counts['same']} 个，新增 {counts['added']} 个，"
                f"删除 {counts['removed']} 个"
            )
            if counts["ignored"]:
                line += f"，忽略 {counts['ignored']} 个链接或特殊文件"
        else:
            line = (
                f"Changed {counts['changed']} (compared {counts['compared']}), "
                f"unchanged {counts['same']}, added {counts['added']}, "
                f"removed {counts['removed']}"
            )
            if counts["ignored"]:
                line += f", ignored {counts['ignored']} links or special files"
        typer.echo(line, err=True)
    files = [
        {
            "pair_id": item.pair_id,
            "path": item.path,
            "status": item.status,
            "compared": item.compared,
        }
        for item in result.files
        if item.status != "same"
    ]
    if settings.verbosity > 0:
        label = "已写入会话库" if chinese else "Session written"
        typer.echo(f"{label} {result.session.path}", err=True)
    if settings.json_output:
        payload = {
            "schema": "patchlens.diff-tree/v1",
            "patchlens_version": _core.version(),
            "session": str(result.session.path),
            "summary": counts,
            "files": files,
        }
        typer.echo(json.dumps(payload, sort_keys=True, allow_nan=False))
    else:
        typer.echo(str(result.session.path))


@app.command()
def triage(
    ctx: typer.Context,
    session_path: Annotated[
        Path, typer.Argument(help="Local PLDB session. 本地 PLDB 会话库。")
    ],
    top: Annotated[
        int,
        typer.Option("--top", min=1, help="Maximum results to print. 要显示的结果数。"),
    ] = 10,
    advisory: Annotated[
        str | None,
        typer.Option(
            "--advisory",
            help="CVE ID, advisory JSON or fetch.json. "
            "CVE 编号、公告 JSON 或 fetch.json。",
        ),
    ] = None,
    llm: Annotated[
        bool,
        typer.Option(
            "--llm",
            help="Explain the top candidates with the configured model. "
            "用配置的模型解释排名靠前的候选。",
        ),
    ] = False,
    preview: Annotated[
        bool,
        typer.Option(
            "--preview",
            help="With --llm, print the model requests and send nothing. "
            "与 --llm 同用：只打印将发给模型的内容，不发送。",
        ),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help="With --llm, send without asking. 与 --llm 同用：不再询问，直接发送。",
        ),
    ] = False,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Rank structural changes in a session. 对会话里的结构变化评分排序。"""
    settings = _settings(ctx, json_output=json_output)
    chinese = settings.lang == "zh-CN"
    if (preview or yes) and not llm:
        _error(
            1,
            settings.lang,
            "--preview and --yes need --llm / --preview 和 --yes 需要与 --llm 同用",
        )
        raise typer.Exit(1)
    model = None
    if llm:
        from patchlens.cli import _llm
        from patchlens.llm import llm_order, make_provider

        # Check the model settings before the session changes.
        options = ctx.find_root().obj
        config = options.config if isinstance(options, GlobalOptions) else None
        model = _invoke(settings, lambda: _llm.llm_settings(config, chinese))
        provider = None if preview else _invoke(settings, lambda: make_provider(model))
    session = _invoke(
        settings,
        lambda: open_session(
            session_path,
            cache_dir=settings.cache_dir,
            install_dir=settings.ghidra_install_dir,
        ),
    )
    candidates = _invoke(settings, lambda: session.triage(advisory=advisory))
    outcome = None
    if model is not None:
        outcome = _invoke(
            settings,
            lambda: _llm.run(
                session,
                model,
                provider,
                preview_only=preview,
                yes=yes,
                json_output=settings.json_output,
                verbose=settings.verbosity > 0,
                chinese=chinese,
            ),
        )
        if outcome is None:
            return
        if candidates:
            count = len(candidates)
            candidates = _invoke(settings, lambda: session.candidates(count))
        candidates.sort(key=llm_order)
    visible = candidates[:top]
    if settings.json_output:
        payload = triage_payload(session, visible)
        if outcome is not None:
            payload.update(outcome.json_fields())
        typer.echo(json.dumps(payload, allow_nan=False, sort_keys=True))
        return

    columns = (
        ["名次", "分数", "函数", "规则"]
        if chinese
        else [
            "Rank",
            "Score",
            "Function",
            "Rules",
        ]
    )
    # A model order comes first when the model reranked the candidates.
    reranked = any(candidate.llm_rank is not None for candidate in visible)
    if reranked:
        columns.insert(0, "模型名次" if chinese else "LLM")
    # Sessions from diff-tree hold several files, so name each candidate's file.
    files = any(candidate.file is not None for candidate in visible)
    if files:
        columns.append("文件" if chinese else "File")
    typer.echo("\t".join(columns))
    for candidate in visible:
        endpoint = candidate.new if candidate.new.rva is not None else candidate.old
        name = endpoint.name
        if not name:
            name = "?" if endpoint.rva is None else f"0x{endpoint.rva:x}"
        cells = [
            str(candidate.rank),
            f"{candidate.score:.4f}",
            _printable(name),
            ", ".join(hit.rule_id for hit in candidate.rules),
        ]
        if reranked:
            cells.insert(
                0, "-" if candidate.llm_rank is None else str(candidate.llm_rank)
            )
        if files:
            cells.append(_printable(candidate.file or "-"))
        typer.echo("\t".join(cells))
    if outcome is not None:
        _llm.print_cards(
            outcome.explanation,
            {candidate.match_id: candidate for candidate in candidates},
            chinese=chinese,
        )


def _printable(text: str) -> str:
    return "".join(character if character.isprintable() else " " for character in text)


@app.command()
def report(
    ctx: typer.Context,
    session_path: Annotated[
        Path, typer.Argument(help="Local PLDB session. 本地 PLDB 会话库。")
    ],
    out: Annotated[Path, typer.Option("-o", "--out", help="Report path. 报告路径。")],
    fmt: Annotated[
        str,
        typer.Option(
            "-f",
            "--format",
            help="Report format: html, json, md (Markdown), sarif or bindiff. "
            "报告格式：html、json、md（Markdown）、sarif 或 bindiff。",
        ),
    ] = "html",
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Write an offline report. 写出离线报告。"""
    settings = _settings(ctx, json_output=json_output)
    session = _invoke(
        settings,
        lambda: open_session(
            session_path,
            cache_dir=settings.cache_dir,
            install_dir=settings.ghidra_install_dir,
        ),
    )
    path = _invoke(
        settings, lambda: export_report(session, fmt, out, lang=settings.lang)
    )
    if settings.verbosity > 0:
        label = "已写入报告" if settings.lang == "zh-CN" else "Report written"
        typer.echo(f"{label} {path}", err=True)
    if settings.json_output:
        payload = {
            "schema": "patchlens.report/v1",
            "patchlens_version": _core.version(),
            "report": str(path),
            "format": report_format(fmt),
        }
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        typer.echo(str(path))


@app.command("mcp")
def mcp_command(
    ctx: typer.Context,
    session_path: Annotated[
        Path | None, typer.Argument(help="Local PLDB session. 本地 PLDB 会话库。")
    ] = None,
    llm: Annotated[
        bool,
        typer.Option(
            "--llm",
            help="Let explain_candidate ask the configured model when a client "
            "sets ask_model. 允许 explain_candidate 在客户端要求时询问配置的模型。",
        ),
    ] = False,
) -> None:
    """Serve a session to AI agents over MCP on stdio. 以 stdio 方式启动 MCP 服务。"""
    from patchlens.mcp import create_server, run_stdio

    settings = _settings(ctx)
    model = provider = None
    if llm:
        from patchlens.cli import _llm
        from patchlens.llm import make_provider

        options = ctx.find_root().obj
        config = options.config if isinstance(options, GlobalOptions) else None
        model = _invoke(
            settings, lambda: _llm.llm_settings(config, settings.lang == "zh-CN")
        )
        provider = _invoke(settings, lambda: make_provider(model))
    session = (
        _invoke(
            settings,
            lambda: open_session(
                session_path,
                cache_dir=settings.cache_dir,
                install_dir=settings.ghidra_install_dir,
            ),
        )
        if session_path is not None
        else None
    )
    server = create_server(
        session,
        cache_dir=settings.cache_dir,
        install_dir=settings.ghidra_install_dir,
        llm=model,
        provider=provider,
    )
    # Standard output carries the protocol, so nothing else is printed there.
    _invoke(settings, lambda: run_stdio(server))


@app.command()
def serve(
    ctx: typer.Context,
    session_path: Annotated[
        Path | None, typer.Argument(help="Local PLDB session. 本地 PLDB 会话库。")
    ] = None,
    port: Annotated[
        int,
        typer.Option(
            "--port",
            min=0,
            max=65535,
            help="Loopback port, or 0 to pick one. 回环端口，0 表示自动选择。",
        ),
    ] = 8765,
) -> None:
    """Serve the local API. 启动本地 API。"""
    from patchlens.server.serve import run_server

    settings = _settings(ctx)
    session = (
        _invoke(
            settings,
            lambda: open_session(
                session_path,
                cache_dir=settings.cache_dir,
                install_dir=settings.ghidra_install_dir,
            ),
        )
        if session_path is not None
        else None
    )

    def announce(url: str, token: str) -> None:
        if settings.json_output:
            typer.echo(
                json.dumps(
                    {
                        "schema": "patchlens.serve/v1",
                        "patchlens_version": _core.version(),
                        "url": url,
                    },
                    sort_keys=True,
                )
            )
        else:
            typer.echo(url)
        label = "访问令牌：" if settings.lang == "zh-CN" else "Access token: "
        typer.echo(f"{label}{token}", err=True)

    _invoke(
        settings,
        lambda: run_server(
            session,
            port=port,
            announce=announce,
            cache_dir=settings.cache_dir,
            install_dir=settings.ghidra_install_dir,
        ),
    )


@rules_cli.command("test")
def test_rules(
    ctx: typer.Context,
    rule_id: Annotated[str | None, typer.Argument(help="Rule ID. 规则 ID。")] = None,
    rules_dir: Annotated[
        Path | None,
        typer.Option("--rules-dir", help="YAML definitions directory. YAML 规则目录。"),
    ] = None,
    project_root: Annotated[
        Path | None,
        typer.Option(
            "--project-root", help="Checkout with rule cases. 含规则用例的检出目录。"
        ),
    ] = None,
    json_output: Annotated[
        bool | None, typer.Option("--json/--no-json", help="Output JSON. 输出 JSON。")
    ] = None,
) -> None:
    """Run positive and negative rule cases. 运行规则的正例和反例。"""
    from patchlens.rules import load_rules
    from patchlens.rules.cases import CaseResult, find_case_root, run_cases

    settings = _settings(ctx, json_output=json_output)

    def run() -> list[CaseResult]:
        rules = load_rules(rules_dir)
        if rule_id is not None:
            exact = tuple(rule for rule in rules if rule.id == rule_id)
            rules = exact or tuple(
                rule for rule in rules if rule.id.split(".", 1)[-1] == rule_id
            )
            if len(rules) != 1:
                raise PatchLensError(
                    f"Unknown or ambiguous rule ID {rule_id!r}", exit_code=1
                )
        return run_cases(rules, find_case_root(project_root))

    results = _invoke(settings, run)
    passed = sum(result.actual == result.expected for result in results)
    failed = len(results) - passed
    rule_count = len({result.rule_id for result in results})
    if settings.json_output:
        payload = {
            "schema": "patchlens.rules-test/v1",
            "rules": rule_count,
            "passed": passed,
            "failed": failed,
            "cases": [asdict(result) for result in results],
        }
        typer.echo(json.dumps(payload, sort_keys=True))
    else:
        chinese = settings.lang == "zh-CN"
        for result in results:
            ok = result.actual == result.expected
            if settings.verbosity < 0 and ok:
                continue
            label = (
                ("通过" if ok else "失败") if chinese else ("PASS" if ok else "FAIL")
            )
            typer.echo(f"{label} {result.rule_id} {result.case}")
        if chinese:
            typer.echo(f"{rule_count} 条规则，{passed} 项通过，{failed} 项失败")
        else:
            typer.echo(f"{rule_count} rules, {passed} passed, {failed} failed")
    if failed:
        raise typer.Exit(5)
