"""Turn Binary Ninja instruction tokens into operand expression trees.

Binary Ninja's architecture plugins describe each instruction as typed text
tokens. Memory operands sit between ``[`` brace tokens and carry memory operand
markers; registers, integers and addresses have their own token types. This
module rebuilds base, index, scale and displacement from those tokens, as the
IDA backend does from decoded operands, so that stack slots and addresses
normalize like the other backends. Anything else keeps its text.
"""

from collections.abc import Callable, Sequence
from typing import Any

from patchlens.backends import _model as m

_SIZES = {
    "byte": 1,
    "word": 2,
    "dword": 4,
    "qword": 8,
    "tword": 10,
    "oword": 16,
    "xmmword": 16,
    "ymmword": 32,
    "zmmword": 64,
}
_VALUES = frozenset(
    {
        "IntegerToken",
        "PossibleAddressToken",
        "CodeRelativeAddressToken",
        "CodeSymbolToken",
        "DataSymbolToken",
        "ImportToken",
        "ExternalSymbolToken",
    }
)
_ADDRESSES = frozenset({"PossibleAddressToken", "CodeRelativeAddressToken"})
_MEMORY = frozenset({"BeginMemoryOperandToken", "EndMemoryOperandToken"})
_SHIFTS = ("lsl", "uxtw", "sxtw", "sxtx", "uxtx")
_MASK64 = (1 << 64) - 1

# The symbol Binary Ninja knows for an address, or "".
Label = Callable[[int], str]


def _no_label(address: int) -> str:
    return ""


def kind(token: Any) -> str:
    """The token type's name, such as ``RegisterToken``."""
    value = token.type
    return str(getattr(value, "name", value))


def _signed(value: int) -> int:
    value &= _MASK64
    return value - (1 << 64) if value >> 63 else value


def split(tokens: Sequence[Any]) -> tuple[str, list[list[Any]]]:
    """Return the mnemonic and the tokens of each operand."""
    position = 0
    mnemonic: list[str] = []
    while position < len(tokens) and kind(tokens[position]) == "InstructionToken":
        mnemonic.append(str(tokens[position].text))
        position += 1
    operands: list[list[Any]] = []
    current: list[Any] = []
    depth = 0
    for token in tokens[position:]:
        name, text = kind(token), str(token.text)
        if name == "BraceToken":
            depth += (
                text.count("[") + text.count("{") - text.count("]") - text.count("}")
            )
        if name == "OperandSeparatorToken" and depth <= 0:
            operands.append(current)
            current = []
            continue
        current.append(token)
    if current or operands:
        operands.append(current)
    return " ".join(mnemonic).strip().lower(), [
        operand for operand in operands if _text(operand)
    ]


def _text(tokens: Sequence[Any]) -> str:
    return "".join(
        str(token.text) for token in tokens if kind(token) not in _MEMORY
    ).strip()


def operand(
    tokens: Sequence[Any], *, lea: bool = False, label: Label = _no_label
) -> tuple[m.Expr, ...]:
    """Build the expression roots of one operand."""
    names = [kind(token) for token in tokens]
    if any(name in _MEMORY for name in names):
        return _memory(tokens, lea=lea, label=label)
    # Padding and AArch64's immediate marker carry no meaning of their own.
    significant = [
        token
        for token in tokens
        if kind(token) != "TextToken" or str(token.text).strip() not in ("", "#")
    ]
    if len(significant) == 1:
        token = significant[0]
        name = kind(token)
        if name == "RegisterToken":
            return (m.register(str(token.text).lower()),)
        if name in _VALUES:
            value = int(token.value) & _MASK64
            return (m.immediate(value, label(value)),)
    return (m.text(_text(tokens)),)


def _memory(tokens: Sequence[Any], *, lea: bool, label: Label) -> tuple[m.Expr, ...]:
    size: int | None = None
    segment: str | None = None
    registers: list[str] = []
    scale = 1
    displacement = 0
    address: int | None = None
    separator = "+"
    sign = 1
    inside = False
    after: list[str] = []
    pending_scale = False
    pending_shift = False
    for position, token in enumerate(tokens):
        name, text = kind(token), str(token.text)
        word = text.strip().lower()
        if name == "BraceToken" and "[" in text:
            inside = True
            continue
        if name == "BraceToken" and "]" in text:
            inside = False
            continue
        if name in _MEMORY or word == ":":
            continue
        following = tokens[position + 1] if position + 1 < len(tokens) else None
        if name == "RegisterToken" and following is not None:
            if str(following.text).strip() == ":":
                segment = text.lower()
                continue
        if not inside:
            if name == "KeywordToken" and word in _SIZES:
                size = _SIZES[word]
            elif word and word not in ("ptr", "rel"):
                after.append(word)
            continue
        if name == "RegisterToken":
            registers.append(text.lower())
            continue
        if name == "OperandSeparatorToken":
            separator = ","
            continue
        if name in ("OperationToken", "TextToken"):
            if word == "-":
                sign = -1
            elif word == "*":
                pending_scale = True
            elif word in _SHIFTS:
                pending_shift = True
            continue
        if name in _VALUES:
            value = int(token.value)
            if pending_scale:
                scale, pending_scale = value, False
            elif pending_shift:
                scale, pending_shift = 1 << (value & 63), False
            elif name in _ADDRESSES and not registers:
                address = value & _MASK64
            elif not registers and segment is not None and separator == "+":
                address = value & _MASK64
            else:
                displacement += sign * _signed(value)
            sign = 1
    if lea:
        size = None
    if not registers:
        if address is None:
            address = displacement & _MASK64
        root = m.memory(
            size=size, address=address, label=label(address), segment=segment
        )
    else:
        root = m.memory(
            size=size,
            base=registers[0],
            index=registers[1] if len(registers) > 1 else None,
            scale=scale if len(registers) > 1 else 1,
            displacement=displacement,
            segment=segment,
            separator=separator,
        )
    # A write-back marker, such as AArch64's pre-index "!", stays as text.
    return (root, *(m.text(word) for word in after))


def instruction(
    tokens: Sequence[Any], label: Label = _no_label
) -> tuple[str, tuple[tuple[m.Expr, ...], ...]]:
    """The mnemonic and the operand expressions of one instruction."""
    mnemonic, operands = split(tokens)
    lea = mnemonic == "lea"
    return mnemonic, tuple(operand(tokens, lea=lea, label=label) for tokens in operands)
