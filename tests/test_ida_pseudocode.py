"""Turn tagged Hex-Rays lines into text and the PLX token tree."""

import sys
from types import ModuleType, SimpleNamespace

import pytest
from patchlens.backends.ghidra._decompile import session_code, validate_results
from patchlens.backends.ida import decompile
from patchlens.backends.ida._pseudocode import Item, Tags, plain, token_tree, tokens

ON, OFF, ESC = "\x01", "\x02", "\x03"
KEYWORD, SYMBOL, NUMBER, STRING, LOCAL, NAME, COMMENT = (
    0x20,
    0x09,
    0x0C,
    0x0B,
    0x19,
    0x1A,
    0x04,
)


def color(code: int, text: str) -> str:
    return f"{ON}{chr(code)}{text}{OFF}{chr(code)}"


def anchor(index: int, text: str) -> str:
    """Name the ctree item that printed `text`, as Hex-Rays does."""
    return f"{ON}\x28{index:016X}{text}"


LINES = [
    color(KEYWORD, "__int64")
    + " __fastcall "
    + color(NAME, "check")
    + color(SYMBOL, "(")
    + color(KEYWORD, "int")
    + " "
    + color(LOCAL, "a1")
    + color(SYMBOL, ")"),
    color(SYMBOL, "{"),
    "  "
    + color(KEYWORD, "int")
    + " "
    + color(LOCAL, "v2")
    + color(SYMBOL, ";")
    + " "
    + color(COMMENT, "// [rsp+0h] [rbp-14h]"),
    "",
    "  "
    + anchor(1, color(LOCAL, "v2"))
    + " "
    + anchor(2, color(SYMBOL, "="))
    + " "
    + anchor(3, color(LOCAL, "a1"))
    + " "
    + anchor(4, color(SYMBOL, "+"))
    + " "
    + anchor(5, color(NUMBER, "1"))
    + color(SYMBOL, ";"),
    "  "
    + anchor(6, color(KEYWORD, "if"))
    + " "
    + color(SYMBOL, "(")
    + " "
    + anchor(7, color(LOCAL, "v2"))
    + " "
    + anchor(8, color(SYMBOL, ">"))
    + " "
    + anchor(9, color(NUMBER, "10"))
    + " "
    + color(SYMBOL, ")"),
    "    "
    + anchor(10, color(KEYWORD, "return"))
    + " "
    + anchor(11, color(NAME, "report"))
    + color(SYMBOL, "(")
    + anchor(12, color(STRING, f'"{ESC}\\x01 bad"'))
    + color(SYMBOL, ");"),
    "  " + anchor(13, color(KEYWORD, "return")) + " " + color(NUMBER, "0LL") + ";",
    color(SYMBOL, "}"),
]

TEXT = """__int64 __fastcall check(int a1)
{
  int v2; // [rsp+0h] [rbp-14h]

  v2 = a1 + 1;
  if ( v2 > 10 )
    return report("\\x01 bad");
  return 0LL;
}"""

ITEMS = {
    1: Item("var", 0x1004),
    2: Item(None, 0x1004),
    3: Item("var", 0x1001),
    4: Item(None, 0x1001),
    5: Item("const", 0x1001),
    6: Item(None, 0x1008),
    7: Item("var", 0x1008),
    8: Item(None, 0x1008),
    9: Item("const", 0x1008),
    10: Item(None, 0x1012),
    11: Item("global", 0x100D),
    12: Item("const", 0x100A),
    13: Item(None, None),
}


def test_tags_become_plain_text_with_colors_and_anchors() -> None:
    assert "\n".join(plain(line) for line in LINES) == TEXT
    pieces = tokens(LINES[4])
    assert [(piece.text, piece.color, piece.anchor) for piece in pieces] == [
        ("  ", None, None),
        ("v2", LOCAL, 1),
        (" ", None, 1),
        ("=", SYMBOL, 2),
        (" ", None, 2),
        ("a1", LOCAL, 3),
        (" ", None, 3),
        ("+", SYMBOL, 4),
        (" ", None, 4),
        ("1", NUMBER, 5),
        (";", SYMBOL, 5),
    ]
    # An escaped character is text, even when it is a tag character.
    assert plain(f"{ESC}{ON}{ESC}{OFF}x") == f"{ON}{OFF}x"
    # A malformed address keeps the text and drops the anchor.
    assert [(t.text, t.anchor) for t in tokens(f"{ON}\x28{'z' * 16}name")] == [
        ("name", None)
    ]


def test_token_tree_has_ghidra_kinds_and_instruction_addresses() -> None:
    rows = token_tree(LINES, ITEMS.get)
    groups = [row for row in rows if row["parent"] == 0]
    assert [(row["line"], row["kind"]) for row in groups] == [
        (1, "prototype"),
        (2, "group"),
        (3, "declaration"),
        (5, "statement"),
        (6, "statement"),
        (7, "statement"),
        (8, "statement"),
        (9, "group"),
    ]
    leaves = {
        (row["line"], row["label"]): (row["kind"], row["min_rva"])
        for row in rows
        if row["parent"] not in (None, 0)
    }
    assert leaves[1, "__int64"] == ("type", None)
    assert leaves[1, "check"] == ("function_name", None)
    assert leaves[1, "a1"] == ("var", None)
    assert leaves[3, "// [rsp+0h] [rbp-14h]"] == ("comment", None)
    assert leaves[5, "v2"] == ("var", 0x1004)
    assert leaves[5, "="] == ("assign", 0x1004)
    assert leaves[5, "+"] == ("binop", 0x1001)
    assert leaves[5, "1"] == ("const", 0x1001)
    assert leaves[5, ";"] == ("syntax", 0x1001)
    assert leaves[6, "if"] == ("if", 0x1008)
    assert leaves[6, ">"] == ("binop", 0x1008)
    assert leaves[7, "return"] == ("return", 0x1012)
    assert leaves[7, "report"] == ("call", 0x100D)
    assert leaves[7, '"\\x01 bad"'] == ("const", 0x100A)
    assert leaves[8, "0LL"] == ("const", None)
    root = rows[0]
    assert (root["kind"], root["line"], root["min_rva"], root["max_rva"]) == (
        "function",
        1,
        0x1001,
        0x1012,
    )
    statement = next(row for row in groups if row["line"] == 7)
    assert (statement["min_rva"], statement["max_rva"]) == (0x100A, 0x1012)

    result = validate_results(
        [{"rva": 0x1000, "status": "ok", "text": TEXT + "\n", "nodes": rows}],
        [0x1000],
        include_ast=True,
    )
    assert session_code(result[0])["lines"] == [
        {"line": 5, "min_rva": 0x1001, "max_rva": 0x1001},
        {"line": 5, "min_rva": 0x1004, "max_rva": 0x1004},
        {"line": 6, "min_rva": 0x1008, "max_rva": 0x1008},
        {"line": 7, "min_rva": 0x100A, "max_rva": 0x100A},
        {"line": 7, "min_rva": 0x100D, "max_rva": 0x100D},
        {"line": 7, "min_rva": 0x1012, "max_rva": 0x1012},
    ]


def test_worker_reads_tag_codes_and_resolves_ctree_anchors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lines = ModuleType("ida_lines")
    for name, value in {
        "COLOR_ON": ON,
        "COLOR_OFF": OFF,
        "COLOR_ESC": ESC,
        "COLOR_INV": "\x04",
        "COLOR_ADDR": 0x28,
        "COLOR_ADDR_SIZE": 16,
        "COLOR_KEYWORD": chr(KEYWORD),
        "COLOR_LOCNAME": "\x19",
    }.items():
        setattr(lines, name, value)
    monkeypatch.setitem(sys.modules, "ida_lines", lines)
    assert decompile.tags() == Tags()

    hexrays = SimpleNamespace(
        cot_var=65, cot_num=61, cot_fnum=62, cot_str=63, cot_obj=64, cot_helper=69
    )
    base = 0x180000000
    items = [
        SimpleNamespace(op=65, ea=base + 0x1004),
        SimpleNamespace(op=64, ea=base + 0x1010),
        SimpleNamespace(op=61, ea=(1 << 64) - 1),
        SimpleNamespace(op=70, ea=base - 1),
    ]
    resolve = decompile._Resolver(hexrays, SimpleNamespace(treeitems=items), base)
    assert resolve(0) == Item("var", 0x1004)
    assert resolve(1) == Item("global", 0x1010)
    assert resolve(2) == Item("const", None)
    assert resolve(3) == Item(None, None)
    assert resolve(4) is None
    assert resolve(0x40000003) == Item("var", None)
    assert resolve(0x80000000) is None
