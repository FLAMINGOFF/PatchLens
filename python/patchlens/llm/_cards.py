"""Hypothesis cards: the schema sent to the model and the evidence validator."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal, cast

CARD_SCHEMA = "patchlens.hypothesis/v1"
CLAIMS = ("fix", "root_cause", "trigger")
CONFIDENCE = ("low", "medium", "high")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,8}")
_HEX = re.compile(r"0x[0-9a-f]{1,16}")
_MAX_TEXT = 4000
_MAX_ITEMS = 32

Side = Literal["old", "new"]
Confidence = Literal["low", "medium", "high"]

_EVIDENCE: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["side", "rva", "line"],
    "properties": {
        "side": {"type": "string", "enum": ["old", "new"]},
        "rva": {
            "type": ["string", "null"],
            "description": "Hexadecimal address from the input, such as 0x1a2b",
        },
        "line": {
            "type": ["integer", "null"],
            "description": "Line number from the pseudocode diff for this side",
        },
    },
}
_CLAIM: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["text", "evidence"],
    "properties": {
        "text": {"type": "string"},
        "evidence": {"type": "array", "items": _EVIDENCE},
    },
}
_REQUIRED = (*CLAIMS, "call_path", "confidence", "cwe")
# Sent as the response format. Strict structured output needs every property
# to be required, so an unknown claim has empty text instead of being absent.
RESPONSE_SCHEMA: dict[str, object] = {
    "title": "patchlens_hypothesis",
    "type": "object",
    "additionalProperties": False,
    "required": list(_REQUIRED),
    "properties": {
        **dict.fromkeys(CLAIMS, _CLAIM),
        "call_path": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "string", "enum": list(CONFIDENCE)},
        "cwe": {"type": "array", "items": {"type": "string"}},
    },
}


class InvalidResponse(ValueError):
    """The model's answer is not a hypothesis card."""


@dataclass(frozen=True, slots=True)
class Evidence:
    """A cited address or pseudocode line on one side of the function pair."""

    side: Side
    rva: int | None = None
    line: int | None = None


@dataclass(frozen=True, slots=True)
class Claim:
    """A claim that survived validation. It is speculative without evidence."""

    text: str
    evidence: tuple[Evidence, ...] = ()

    @property
    def speculative(self) -> bool:
        return not self.evidence


@dataclass(frozen=True, slots=True)
class Discarded:
    """A claim or value that the validator removed, and why."""

    field: str
    text: str
    reason: str


@dataclass(frozen=True, slots=True)
class Card:
    """A validated hypothesis card."""

    fix: Claim | None
    root_cause: Claim | None
    trigger: Claim | None
    call_path: tuple[str, ...]
    confidence: Confidence
    cwe: tuple[str, ...]
    discarded: tuple[Discarded, ...] = ()

    @property
    def validated(self) -> bool:
        """True when the validator removed nothing."""
        return not self.discarded


@dataclass(frozen=True, slots=True)
class Shown:
    """What one request showed the model, for checking its citations.

    `blocks` holds each side's basic block ranges, end exclusive. Sides without
    blocks fall back to the exact addresses in `addresses`.
    """

    present: Mapping[str, bool]
    lines: Mapping[str, frozenset[int]]
    blocks: Mapping[str, tuple[tuple[int, int], ...]] = field(default_factory=dict)
    addresses: Mapping[str, frozenset[int]] = field(default_factory=dict)

    def address_exists(self, side: str, rva: int) -> bool:
        blocks = self.blocks.get(side, ())
        if blocks:
            return any(start <= rva < end for start, end in blocks)
        return rva in self.addresses.get(side, frozenset())


def validate_card(answer: object, shown: Shown) -> Card:
    """Check an answer against the card schema and drop claims with false citations.

    A claim is discarded when any of its evidence names a missing side, an
    address outside that side's function, or a line the diff did not show.
    """
    record = _object(answer, set(_REQUIRED), "card")
    discarded: list[Discarded] = []
    claims: dict[str, Claim | None] = {}
    for name in CLAIMS:
        claims[name] = _claim(name, record[name], shown, discarded)
    confidence = record["confidence"]
    if confidence not in CONFIDENCE:
        raise InvalidResponse("confidence must be low, medium or high")
    call_path = tuple(
        text for text in _strings(record["call_path"], "call_path") if text
    )
    cwes = []
    for value in _strings(record["cwe"], "cwe"):
        cwe = value.upper()
        if _CWE.fullmatch(cwe):
            if cwe not in cwes:
                cwes.append(cwe)
        elif value:
            discarded.append(Discarded("cwe", value, "not a CWE identifier"))
    return Card(
        fix=claims["fix"],
        root_cause=claims["root_cause"],
        trigger=claims["trigger"],
        call_path=call_path,
        confidence=cast(Confidence, confidence),
        cwe=tuple(cwes),
        discarded=tuple(discarded),
    )


def _claim(
    name: str, value: object, shown: Shown, discarded: list[Discarded]
) -> Claim | None:
    record = _object(value, {"text", "evidence"}, name)
    text = record["text"]
    if not isinstance(text, str):
        raise InvalidResponse(f"{name}.text must be a string")
    text = _clip(text.strip())
    items = record["evidence"]
    if not isinstance(items, list):
        raise InvalidResponse(f"{name}.evidence must be an array")
    if not text:
        return None
    evidence: list[Evidence] = []
    for item in items[:_MAX_ITEMS]:
        cited = _object(item, {"side", "rva", "line"}, f"{name}.evidence")
        try:
            found = _evidence(cited, shown)
        except ValueError as error:
            discarded.append(Discarded(name, text, str(error)))
            return None
        if found is not None and found not in evidence:
            evidence.append(found)
    return Claim(text, tuple(evidence))


def _evidence(cited: Mapping[str, object], shown: Shown) -> Evidence | None:
    side = cited["side"]
    if side not in ("old", "new"):
        raise InvalidResponse("evidence side must be old or new")
    rva, line = cited["rva"], cited["line"]
    if rva is None and line is None:
        return None
    if not shown.present.get(side, False):
        raise ValueError(f"cites the {side} side, which this function does not have")
    address = None
    if rva is not None:
        address = _address(rva)
        if address is None:
            raise ValueError(f"cites a malformed address {_clip(str(rva), 40)!r}")
        if not shown.address_exists(side, address):
            raise ValueError(
                f"cites address 0x{address:x}, which is not in the {side} function"
            )
    if line is not None:
        if type(line) is not int:
            raise ValueError(f"cites a malformed line {_clip(str(line), 40)!r}")
        if line not in shown.lines.get(side, frozenset()):
            raise ValueError(f"cites {side} line {line}, which the diff did not show")
    return Evidence(side, address, line)


def _address(value: object) -> int | None:
    if isinstance(value, str):
        text = value.strip().lower()
        return int(text, 16) if _HEX.fullmatch(text) else None
    if type(value) is int and 0 <= value < (1 << 64):
        return value
    return None


def _object(value: object, keys: set[str], name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not keys <= value.keys():
        raise InvalidResponse(
            f"{name} must be an object with {', '.join(sorted(keys))}"
        )
    return value


def _strings(value: object, name: str) -> Sequence[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise InvalidResponse(f"{name} must be an array of strings")
    return [_clip(item.strip(), 200) for item in value[:_MAX_ITEMS]]


def _clip(text: str, limit: int = _MAX_TEXT) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def card_record(card: Card) -> dict[str, object]:
    """Return the stored JSON form of a card, without the schema and request keys."""
    return {
        **{name: _claim_record(getattr(card, name)) for name in CLAIMS},
        "call_path": list(card.call_path),
        "confidence": card.confidence,
        "cwe": list(card.cwe),
        "discarded": [
            {"field": item.field, "text": item.text, "reason": item.reason}
            for item in card.discarded
        ],
    }


def _claim_record(claim: Claim | None) -> dict[str, object] | None:
    if claim is None:
        return None
    return {
        "text": claim.text,
        "speculative": claim.speculative,
        "evidence": [
            {"side": item.side, "rva": item.rva, "line": item.line}
            for item in claim.evidence
        ],
    }


def card_from_record(record: Mapping[str, object]) -> Card:
    """Read a stored card. Raises ValueError on malformed data."""

    def claim(value: object) -> Claim | None:
        if value is None:
            return None
        if not isinstance(value, Mapping):
            raise ValueError("invalid stored claim")
        text, items = value.get("text"), value.get("evidence")
        if not isinstance(text, str) or not isinstance(items, list):
            raise ValueError("invalid stored claim")
        evidence = []
        for item in items:
            if not isinstance(item, Mapping) or item.get("side") not in ("old", "new"):
                raise ValueError("invalid stored evidence")
            rva, line = item.get("rva"), item.get("line")
            if (rva is not None and type(rva) is not int) or (
                line is not None and type(line) is not int
            ):
                raise ValueError("invalid stored evidence")
            evidence.append(Evidence(cast(Side, item["side"]), rva, line))
        return Claim(text, tuple(evidence))

    confidence = record.get("confidence")
    call_path, cwe, discarded = (
        record.get("call_path"),
        record.get("cwe"),
        record.get("discarded"),
    )
    if (
        confidence not in CONFIDENCE
        or not isinstance(call_path, list)
        or not all(isinstance(item, str) for item in call_path)
        or not isinstance(cwe, list)
        or not all(isinstance(item, str) for item in cwe)
        or not isinstance(discarded, list)
    ):
        raise ValueError("invalid stored card")
    removed = []
    for item in discarded:
        if not isinstance(item, Mapping) or not all(
            isinstance(item.get(key), str) for key in ("field", "text", "reason")
        ):
            raise ValueError("invalid stored discarded claim")
        removed.append(Discarded(item["field"], item["text"], item["reason"]))
    return Card(
        fix=claim(record.get("fix")),
        root_cause=claim(record.get("root_cause")),
        trigger=claim(record.get("trigger")),
        call_path=tuple(call_path),
        confidence=cast(Confidence, confidence),
        cwe=tuple(cwe),
        discarded=tuple(removed),
    )
