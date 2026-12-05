"""Decompile requested functions with Hex-Rays in a private database copy.

The worker reads a JSON request, opens a copy of a saved IDA database whose
input SHA-256 and analysis options match, and appends one JSON line per
requested RVA, in request order, with the fields the Ghidra decompilation
worker writes. The parent watches the lines to give each function its own
time limit, which Hex-Rays does not have.
"""

import argparse
import json
import shutil
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, TypedDict, cast

from patchlens.backends.ghidra._decompile import FunctionCode
from patchlens.backends.ida._pseudocode import Item, Tags, plain, token_tree
from patchlens.backends.ida.backend import DATABASE_FILE, SIDECAR_FILE
from patchlens.backends.ida.export import open_database

Emit = Callable[[FunctionCode], None]


class IdaDecompileRequest(TypedDict):
    digest: str
    databases: list[str]
    analysis_options: str
    rvas: list[int]
    timeout_s: int
    include_ast: bool


def _code(value: Any, default: int) -> int:
    if isinstance(value, str) and len(value) == 1:
        return ord(value)
    if isinstance(value, int):
        return value
    return default


def _char(value: Any, default: str) -> str:
    if isinstance(value, str) and len(value) == 1:
        return value
    if isinstance(value, int):
        return chr(value)
    return default


def tags() -> Tags:
    """Read the tag characters and colors from this IDA's `ida_lines`."""
    import ida_lines  # type: ignore[import-not-found]

    default = Tags()

    def color(name: str, fallback: int) -> int:
        return _code(getattr(ida_lines, name, None), fallback)

    return Tags(
        on=_char(getattr(ida_lines, "COLOR_ON", None), default.on),
        off=_char(getattr(ida_lines, "COLOR_OFF", None), default.off),
        escape=_char(getattr(ida_lines, "COLOR_ESC", None), default.escape),
        invert=_char(getattr(ida_lines, "COLOR_INV", None), default.invert),
        address=color("COLOR_ADDR", default.address),
        address_size=int(getattr(ida_lines, "COLOR_ADDR_SIZE", default.address_size)),
        keyword=color("COLOR_KEYWORD", default.keyword),
        symbol=color("COLOR_SYMBOL", default.symbol),
        number=color("COLOR_NUMBER", default.number),
        strings=frozenset(
            color(name, fallback)
            for name, fallback in (
                ("COLOR_CHAR", 0x0A),
                ("COLOR_STRING", 0x0B),
                ("COLOR_DSTR", 0x1D),
                ("COLOR_DCHAR", 0x1E),
                ("COLOR_DNUM", 0x1F),
            )
        ),
        local=color("COLOR_LOCNAME", default.local),
        names=frozenset(
            color(name, fallback)
            for name, fallback in (
                ("COLOR_DATNAME", 0x06),
                ("COLOR_DNAME", 0x07),
                ("COLOR_DEMNAME", 0x08),
                ("COLOR_HIDNAME", 0x17),
                ("COLOR_LIBNAME", 0x18),
                ("COLOR_CODNAME", 0x1A),
                ("COLOR_IMPNAME", 0x22),
                ("COLOR_UNKNAME", 0x24),
                ("COLOR_CNAME", 0x25),
                ("COLOR_UNAME", 0x26),
            )
        ),
        comments=frozenset(
            color(name, fallback)
            for name, fallback in (
                ("COLOR_REGCMT", 0x02),
                ("COLOR_RPTCMT", 0x03),
                ("COLOR_AUTOCMT", 0x04),
            )
        ),
    )


class _Resolver:
    """Map Hex-Rays anchors to item kinds and RVAs."""

    def __init__(self, hexrays: Any, cfunc: Any, image_base: int) -> None:
        self.hexrays = hexrays
        self.items = cfunc.treeitems
        self.image_base = image_base
        self.badaddr = (1 << 64) - 1
        self.mask = int(getattr(hexrays, "ANCHOR_MASK", 0xC0000000))
        self.index = int(getattr(hexrays, "ANCHOR_INDEX", 0x1FFFFFFF))
        self.citem = int(getattr(hexrays, "ANCHOR_CITEM", 0))
        self.lvar = int(getattr(hexrays, "ANCHOR_LVAR", 0x40000000))

    def kind(self, item: Any) -> str | None:
        hexrays = self.hexrays
        op = int(item.op)
        if op == hexrays.cot_var:
            return "var"
        if op in (hexrays.cot_num, hexrays.cot_fnum, hexrays.cot_str):
            return "const"
        if op == hexrays.cot_helper:
            return "call"
        if op == hexrays.cot_obj:
            return "global"
        return None

    def __call__(self, anchor: int) -> Item | None:
        kind = anchor & self.mask
        if kind == self.lvar:
            return Item("var", None)
        if kind != self.citem:
            return None
        index = anchor & self.index
        if index >= len(self.items):
            return None
        item = self.items[index]
        ea = int(item.ea)
        rva = ea - self.image_base
        return Item(
            self.kind(item),
            rva if ea != self.badaddr and 0 <= rva < 1 << 63 else None,
        )


def _function(
    hexrays: Any, funcs: Any, marks: Tags, ea: int, image_base: int, ast: bool
) -> FunctionCode:
    row: FunctionCode = {
        "rva": ea - image_base,
        "status": "error",
        "text": None,
        "nodes": [],
    }
    function = funcs.get_func(ea)
    if function is None or int(function.start_ea) != ea:
        return row
    try:
        cfunc = hexrays.decompile(ea, hexrays.hexrays_failure_t())
    except hexrays.DecompilationFailure:
        return row
    if cfunc is None:
        return row
    lines = [str(line.line) for line in cfunc.get_pseudocode()]
    text = "\n".join(plain(line, marks) for line in lines).rstrip() + "\n"
    if not text.strip():
        return row
    if ast:
        row["nodes"] = token_tree(lines, _Resolver(hexrays, cfunc, image_base), marks)
    row["status"] = "ok"
    row["text"] = text
    return row


def _decompile(request: IdaDecompileRequest, image_base: int, emit: Emit) -> None:
    import ida_funcs  # type: ignore[import-not-found]
    import ida_hexrays  # type: ignore[import-not-found]

    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays is not available for this database")
    marks = tags()
    for rva in request["rvas"]:
        emit(
            _function(
                ida_hexrays,
                ida_funcs,
                marks,
                image_base + rva,
                image_base,
                request["include_ast"],
            )
        )


def decompile_saved(request: IdaDecompileRequest, scratch: Path, emit: Emit) -> None:
    """Open only a private copy of a matching saved database."""
    import idapro  # type: ignore[import-not-found]  # noqa: F401 - loads idalib

    for path in request["databases"]:
        with TemporaryDirectory(prefix="database-", dir=scratch) as directory:
            source = Path(path)
            if source.is_symlink() or not source.is_file():
                continue
            try:
                sidecar = json.loads(
                    source.with_name(SIDECAR_FILE).read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                continue
            if not isinstance(sidecar, dict):
                continue
            image_base = sidecar.get("image_base")
            if (
                sidecar.get("analysis_options") != request["analysis_options"]
                or type(image_base) is not int
            ):
                continue
            copy = Path(directory) / DATABASE_FILE
            shutil.copyfile(source, copy)
            open_database(copy, analyze=False)
            try:
                import ida_nalt  # type: ignore[import-not-found]

                digest = bytes(ida_nalt.retrieve_input_file_sha256() or b"").hex()
                if digest != request["digest"]:
                    continue
                _decompile(request, image_base, emit)
                return
            finally:
                idapro.close_database(False)
    raise ValueError(
        "No saved IDA database matches the binary SHA-256 and PLX analysis options"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        request = cast(
            IdaDecompileRequest,
            json.loads(args.request.read_text(encoding="utf-8")),
        )
        with args.out.open("x", encoding="utf-8", newline="\n") as out:

            def emit(row: FunctionCode) -> None:
                out.write(json.dumps(row) + "\n")
                out.flush()

            decompile_saved(request, args.request.parent, emit)
    except (FileNotFoundError, ValueError) as error:
        print(f"Invalid IDA decompilation input: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"IDA decompilation failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
