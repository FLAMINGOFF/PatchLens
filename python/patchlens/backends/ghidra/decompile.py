"""Decompile requested local functions in an isolated saved Ghidra project."""

import argparse
import json
import shutil
import sys
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast

from patchlens.backends.ghidra._decompile import AstRow, DecompileRequest, FunctionCode
from patchlens.backends.ghidra._launcher import start_headless
from patchlens.backends.ghidra.export import _PROGRAM_PATH, _SETTINGS_PROPERTY

_NODE_KIND = {
    "ClangFunction": "function",
    "ClangFuncProto": "prototype",
    "ClangReturnType": "return_type",
    "ClangStatement": "statement",
    "ClangVariableDecl": "declaration",
    "ClangTypeToken": "type",
    "ClangCommentToken": "comment",
    "ClangFieldToken": "field",
    "ClangBitFieldToken": "field",
    "ClangLabelToken": "label",
    "ClangCaseToken": "case",
    "ClangBreak": "line_break",
    "ClangSyntaxToken": "syntax",
}
_KEYWORDS = frozenset(
    {"if", "else", "while", "for", "switch", "return", "break", "continue", "goto"}
)
_ASSIGNMENT = frozenset(
    {"=", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "<<=", ">>="}
)
_BINARY = frozenset(
    {
        "+",
        "-",
        "*",
        "/",
        "%",
        "<",
        "<=",
        ">",
        ">=",
        "==",
        "!=",
        "<<",
        ">>",
        "&",
        "|",
        "^",
        "&&",
        "||",
    }
)


def _rva(address: Any, base: Any) -> int | None:
    if address is None or address.getAddressSpace() != base.getAddressSpace():
        return None
    offset = int(address.subtract(base))
    return offset if 0 <= offset < 1 << 63 else None


def _kind(
    node: Any,
    label: str | None,
    constant_color: int,
    has_children: bool,
    high_function: Any,
) -> str:
    name = str(node.getClass().getSimpleName())
    if name == "ClangFuncNameToken":
        return "call" if node.getPcodeOp() is not None else "function_name"
    if (
        name in {"ClangOpToken", "ClangSyntaxToken"}
        and label is not None
        and label in _KEYWORDS
    ):
        return label
    if name == "ClangOpToken":
        if label in _ASSIGNMENT:
            return "assign"
        return "binop" if label in _BINARY else "operator"
    if name == "ClangVariableToken":
        if node.getSyntaxType() == constant_color:
            return "const"
        symbol = node.getHighSymbol(high_function)
        return "global" if symbol is not None and symbol.isGlobal() else "var"
    return _NODE_KIND.get(name, "group" if has_children else "token")


def _token_tree(
    markup: Any, base: Any, constant_color: int, high_function: Any
) -> list[AstRow]:
    rows: list[AstRow] = []
    pending: list[tuple[Any, int | None]] = [(markup, None)]
    while pending:
        node, parent = pending.pop()
        index = len(rows)
        children = int(node.numChildren())
        raw_text = node.getText() if hasattr(node, "getText") else None
        label = str(raw_text).strip() or None if raw_text is not None else None
        line_parent = node.getLineParent() if hasattr(node, "getLineParent") else None
        line = int(line_parent.getLineNumber()) if line_parent is not None else None
        lower = _rva(node.getMinAddress(), base)
        upper = _rva(node.getMaxAddress(), base)
        rows.append(
            {
                "id": index,
                "parent": parent,
                "kind": _kind(node, label, constant_color, children > 0, high_function),
                "label": label,
                "line": line if line and line > 0 else None,
                "min_rva": lower,
                "max_rva": upper,
            }
        )
        pending.extend(
            (node.Child(child), index) for child in range(children - 1, -1, -1)
        )

    for row in reversed(rows):
        parent = row["parent"]
        line = row["line"]
        if parent is not None and line is not None:
            previous = rows[parent]["line"]
            rows[parent]["line"] = line if previous is None else min(line, previous)
    return rows


def _decompile_functions(
    pyghidra: Any, program: Any, request: DecompileRequest
) -> list[FunctionCode]:
    from ghidra.app.decompiler import ClangToken, DecompInterface  # type: ignore[import-not-found]
    from ghidra.program.model.address import AddressOverflowException  # type: ignore[import-not-found]

    interface = DecompInterface()
    results: list[FunctionCode] = []
    try:
        if not interface.openProgram(program):
            raise RuntimeError(
                f"Cannot initialize Ghidra decompiler: {interface.getLastMessage()}"
            )
        base = program.getImageBase()
        manager = program.getFunctionManager()
        for rva in request["rvas"]:
            row: FunctionCode = {
                "rva": rva,
                "status": "error",
                "text": None,
                "nodes": [],
            }
            results.append(row)
            try:
                address = base.addNoWrap(rva)
            except AddressOverflowException:
                continue
            function = manager.getFunctionAt(address)
            if function is None:
                continue
            # The native timeout has a distinct result status and the same interface
            # can restart its native process for the next function after a timeout.
            result = interface.decompileFunction(
                function, request["timeout_s"], pyghidra.task_monitor()
            )
            if result is None:
                continue
            if result.isTimedOut():
                row["status"] = "timeout"
                continue
            if not result.decompileCompleted():
                continue
            code = result.getDecompiledFunction()
            raw = code.getC() if code is not None else None
            if raw is None or not (text := str(raw)).strip():
                continue
            if request["include_ast"]:
                markup = result.getCCodeMarkup()
                if markup is None:
                    continue
                row["nodes"] = _token_tree(
                    markup, base, int(ClangToken.CONST_COLOR), result.getHighFunction()
                )
            row["status"] = "ok"
            row["text"] = text.replace("\r\n", "\n").replace("\r", "\n")
    finally:
        interface.dispose()
    return results


def _copy_project(source: Path, destination: Path) -> None:
    marker = source / "analysis.gpr"
    repository = source / "analysis.rep"
    if marker.is_symlink() or repository.is_symlink():
        raise ValueError("The saved Ghidra project cannot be a symbolic link")
    shutil.copyfile(marker, destination / marker.name)
    copied = destination / repository.name
    shutil.copytree(repository, copied, symlinks=True)
    if any(path.is_symlink() for path in copied.rglob("*")):
        raise ValueError("The saved Ghidra project contains a symbolic link")


def decompile_saved(request: DecompileRequest, scratch: Path) -> list[FunctionCode]:
    """Open only a private copy of a matching locally analyzed project."""
    pyghidra = import_module("pyghidra")
    start_headless(pyghidra)

    from ghidra.framework import Application  # type: ignore[import-not-found]

    version = str(Application.getApplicationVersion())
    settings = f"{version}\n{request['analysis_options']}"
    for path in request["projects"]:
        with TemporaryDirectory(prefix="project-", dir=scratch) as directory:
            project_dir = Path(directory)
            _copy_project(Path(path), project_dir)
            with (
                pyghidra.open_project(project_dir, "analysis") as project,
                pyghidra.program_context(project, _PROGRAM_PATH) as program,
            ):
                if str(program.getExecutableSHA256()).lower() != request["digest"]:
                    continue
                info = pyghidra.program_info(program)
                if str(info.getString(_SETTINGS_PROPERTY, "")) != settings:
                    continue
                return _decompile_functions(pyghidra, program, request)
    raise ValueError(
        "No saved Ghidra project matches the binary SHA-256 and PLX analysis options"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        request = cast(
            DecompileRequest, json.loads(args.request.read_text(encoding="utf-8"))
        )
        result = decompile_saved(request, args.request.parent)
        args.out.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    except (FileNotFoundError, ValueError) as error:
        print(f"Invalid Ghidra decompilation input: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"Ghidra decompilation failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
