"""PatchLens command-line entry point."""

from typing import Annotated

import typer

from patchlens import _core
from patchlens.cli.bench import bench

app = typer.Typer(add_completion=False)
app.add_typer(bench, name="bench")


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[
        bool,
        typer.Option("--version", help="Show the version and exit. 显示版本并退出。"),
    ] = False,
) -> None:
    if version:
        typer.echo(f"patchlens {_core.version()}")
        raise typer.Exit()
