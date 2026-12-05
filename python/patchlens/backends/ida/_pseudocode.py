"""Turn Hex-Rays pseudocode lines into the PLX syntax-token tree.

Hex-Rays prints each line with color tags. An address tag before a piece of
text names the ctree item that printed it, which gives the instruction
address; the color tells what kind of token it is. The tree has the same node
kinds as the Ghidra backend's Clang token tree: one group per line under the
function, with the tokens of that line as leaves.
"""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from patchlens.backends.ghidra._decompile import AstRow

_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "while",
        "for",
        "do",
        "switch",
        "return",
        "break",
        "continue",
        "goto",
    }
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
_OPERATORS = frozenset({"!", "~", "++", "--", "->", ".", "?", ":"})
_LEXEME = re.compile(
    r"""\s+
    | "(?:\\.|[^"\\])*"
    | '(?:\\.|[^'\\])*'
    | 0[xX][0-9A-Fa-f]+[uUlLi0-9]*
    | [0-9][0-9.]*[eE]?[0-9]*[uUlLfi0-9]*
    | [A-Za-z_$@?][A-Za-z0-9_$@?]*(?:::~?[A-Za-z_][A-Za-z0-9_$@?]*)*
    | <<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=
    | .""",
    re.VERBOSE,
)


@dataclass(frozen=True, slots=True)
class Tags:
    """The tag characters and color codes of `ida_lines`."""

    on: str = "\x01"
    off: str = "\x02"
    escape: str = "\x03"
    invert: str = "\x04"
    address: int = 0x28
    address_size: int = 16
    keyword: int = 0x20
    symbol: int = 0x09
    number: int = 0x0C
    strings: frozenset[int] = frozenset({0x0A, 0x0B, 0x1D, 0x1E, 0x1F})
    local: int = 0x19
    names: frozenset[int] = frozenset(
        {0x06, 0x07, 0x08, 0x17, 0x18, 0x1A, 0x22, 0x24, 0x25, 0x26}
    )
    comments: frozenset[int] = frozenset({0x02, 0x03, 0x04})


@dataclass(frozen=True, slots=True)
class Token:
    text: str
    color: int | None
    anchor: int | None


@dataclass(frozen=True, slots=True)
class Item:
    """What a ctree anchor names: its kind (such as ``var``) and RVA."""

    kind: str | None
    rva: int | None


def tokens(line: str, tags: Tags = Tags()) -> list[Token]:
    """Split one tagged line into colored pieces of text."""
    pieces: list[Token] = []
    colors: list[int] = []
    anchor: int | None = None
    text: list[str] = []

    def flush() -> None:
        if text:
            pieces.append(Token("".join(text), colors[-1] if colors else None, anchor))
            text.clear()

    position = 0
    while position < len(line):
        char = line[position]
        if char == tags.on and position + 1 < len(line):
            code = ord(line[position + 1])
            position += 2
            if code == tags.address:
                flush()
                value = line[position : position + tags.address_size]
                position += tags.address_size
                try:
                    anchor = int(value, 16)
                except ValueError:
                    anchor = None
                continue
            flush()
            colors.append(code)
            continue
        if char == tags.off and position + 1 < len(line):
            code = ord(line[position + 1])
            position += 2
            flush()
            if code in colors:
                # Close the innermost color with this code.
                del colors[len(colors) - 1 - colors[::-1].index(code)]
            continue
        if char == tags.escape and position + 1 < len(line):
            text.append(line[position + 1])
            position += 2
            continue
        if char == tags.invert:
            position += 1
            continue
        text.append(char)
        position += 1
    flush()
    return pieces


def plain(line: str, tags: Tags = Tags()) -> str:
    return "".join(token.text for token in tokens(line, tags))


def _kind(
    lexeme: str,
    token: Token,
    following: str | None,
    item: Item | None,
    tags: Tags,
) -> str:
    color = token.color
    if lexeme in _KEYWORDS:
        return lexeme
    if color in tags.comments:
        return "comment"
    if not (lexeme[0].isalnum() or lexeme[0] in "_$@?\"'"):
        # Punctuation keeps its own kind under the item that printed it.
        if lexeme in _ASSIGNMENT:
            return "assign"
        if lexeme in _BINARY:
            return "binop"
        if lexeme in _OPERATORS:
            return "operator"
        return "syntax"
    if item is not None and item.kind is not None:
        if item.kind in ("var", "const"):
            return item.kind
        if item.kind in ("global", "call"):
            return "call" if following == "(" else "global"
    if color == tags.local:
        return "var"
    if color == tags.number or color in tags.strings:
        return "const"
    if color in tags.names:
        return "call" if following == "(" else "global"
    if color == tags.keyword:
        return "type"
    return "token"


def _group(text: str, line: int, prototype_end: int, declarations_end: int) -> str:
    stripped = text.strip()
    if line <= prototype_end:
        return "prototype"
    if stripped in ("{", "}"):
        return "group"
    if line <= declarations_end:
        return "declaration"
    return "statement"


def token_tree(
    lines: Sequence[str],
    resolve: Callable[[int], Item | None],
    tags: Tags = Tags(),
) -> list[AstRow]:
    """Build the token tree of one decompiled function.

    `lines` are the tagged pseudocode lines and `resolve` maps an anchor to the
    ctree item it names. Line numbers start at 1, as in the printed text.
    """
    texts = [plain(line, tags) for line in lines]
    # The prototype runs to the first opening brace; local declarations run
    # from there to the first blank line, as Hex-Rays prints them.
    opening = next(
        (number for number, text in enumerate(texts, 1) if text.strip() == "{"),
        0,
    )
    prototype_end = opening - 1
    declarations_end = opening
    if opening:
        for number in range(opening + 1, len(texts) + 1):
            if not texts[number - 1].strip():
                declarations_end = number
                break

    rows: list[AstRow] = [
        {
            "id": 0,
            "parent": None,
            "kind": "function",
            "label": None,
            "line": None,
            "min_rva": None,
            "max_rva": None,
        }
    ]
    for number, (line, text) in enumerate(zip(lines, texts, strict=True), 1):
        if not text.strip():
            continue
        group = len(rows)
        group_kind = _group(text, number, prototype_end, declarations_end)
        rows.append(
            {
                "id": group,
                "parent": 0,
                "kind": group_kind,
                "label": None,
                "line": number,
                "min_rva": None,
                "max_rva": None,
            }
        )
        # A comment is one token, as in Ghidra's token tree.
        pieces = [
            (lexeme, token)
            for token in tokens(line, tags)
            for lexeme in (
                [token.text.strip()]
                if token.color in tags.comments
                else _LEXEME.findall(token.text)
            )
            if lexeme.strip()
        ]
        for position, (lexeme, token) in enumerate(pieces):
            following = pieces[position + 1][0] if position + 1 < len(pieces) else None
            item = resolve(token.anchor) if token.anchor is not None else None
            rva = item.rva if item is not None else None
            kind = _kind(lexeme, token, following, item, tags)
            if kind == "call" and group_kind == "prototype":
                # The function's own name, as Ghidra marks it.
                kind = "function_name"
            rows.append(
                {
                    "id": len(rows),
                    "parent": group,
                    "kind": kind,
                    "label": lexeme,
                    "line": number,
                    "min_rva": rva,
                    "max_rva": rva,
                }
            )
            if rva is not None:
                lower, upper = rows[group]["min_rva"], rows[group]["max_rva"]
                rows[group]["min_rva"] = rva if lower is None else min(lower, rva)
                rows[group]["max_rva"] = rva if upper is None else max(upper, rva)
    lines_with_text = [row["line"] for row in rows[1:] if row["line"] is not None]
    rows[0]["line"] = min(lines_with_text) if lines_with_text else None
    addresses = [row["min_rva"] for row in rows[1:] if row["min_rva"] is not None]
    if addresses:
        rows[0]["min_rva"] = min(addresses)
        rows[0]["max_rva"] = max(
            row["max_rva"] for row in rows[1:] if row["max_rva"] is not None
        )
    return rows
