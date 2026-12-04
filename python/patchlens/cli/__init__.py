"""PatchLens command-line entry point."""

from typing import Annotated

import typer

from patchlens import _core

app = typer.Typer(add_completion=False)


@app.command()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", help="Show the version and exit. 显示版本并退出。"),
    ] = False,
) -> None:
    if version:
        typer.echo(f"patchlens {_core.version()}")
