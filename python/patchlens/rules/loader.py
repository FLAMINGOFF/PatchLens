"""Load marked YAML and validate PatchLens rule declarations."""

import math
import re
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, TypeAlias

import yaml
from yaml.error import MarkedYAMLError
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from patchlens.rules.model import Predicate, Rule, RuleError

_TAG = "tag:yaml.org,2002:"
_SCALAR_TAGS = frozenset(
    _TAG + name for name in ("str", "int", "float", "bool", "null")
)
_RULE_REQUIRED = frozenset(
    {"id", "title", "cwe", "weight", "when", "evidence", "tests"}
)
_RULE_FIELDS = _RULE_REQUIRED | {"unless"}
_TEST_FIELDS = ("positive", "negative")
_COMPARISON_FIELDS = ("compares_with", "branches_to", "comparison")
_COMPARE_OPERANDS = ("const", "field", "arg", "ret")
_BRANCH_DESTINATIONS = ("error_return", "fastfail", "abort")
_COMPARISON_KINDS = ("bounds", "zero")
_JUMP_CLASSES = ("signed", "unsigned")
_EXTENSIONS = ("sign", "zero")
_EVIDENCE = (
    "added_block",
    "check_added",
    "compare_operands",
    "branches_to",
    "calls_added",
    "calls_removed",
    "call_replaced",
    "checked_call_added",
    "overflow_check_added",
    "feature_flag_added",
    "jcc_changed",
    "ext_changed",
    "store_null_after_call",
    "call_removed_for_error",
    "noise",
)
_CWE = re.compile(r"CWE-[1-9][0-9]*")

_YamlValue: TypeAlias = (
    str | int | float | bool | None | dict[str, "MarkedYaml"] | tuple["MarkedYaml", ...]
)


@dataclass(frozen=True, slots=True)
class MarkedYaml:
    """A supported YAML value with its original location."""

    path: Path
    line: int
    value: _YamlValue
    _key_lines: dict[str, int] = field(default_factory=dict)

    def error(self, detail: str) -> RuleError:
        return RuleError(self.path, self.line, detail)

    def key_line(self, key: str) -> int:
        return self._key_lines[key]

    def mapping(
        self,
        *,
        allowed: Collection[str] | None = None,
        required: Collection[str] = (),
    ) -> dict[str, "MarkedYaml"]:
        if not isinstance(self.value, dict):
            raise self.error("expected a mapping")
        if allowed is not None:
            for key in self.value:
                if key not in allowed:
                    raise RuleError(
                        self.path, self.key_line(key), f"unknown key {key!r}"
                    )
        missing = sorted(set(required) - self.value.keys())
        if missing:
            raise self.error(f"missing required keys: {', '.join(missing)}")
        return self.value

    def sequence(self) -> tuple["MarkedYaml", ...]:
        if not isinstance(self.value, tuple):
            raise self.error("expected a sequence")
        return self.value

    def text(self) -> str:
        if not isinstance(self.value, str) or not self.value.strip():
            raise self.error("expected a non-empty string")
        return self.value

    def boolean(self) -> bool:
        if not isinstance(self.value, bool):
            raise self.error("expected a boolean")
        return self.value


class _Mark(Protocol):
    @property
    def line(self) -> int: ...


def _line(mark: _Mark | None) -> int:
    return 1 if mark is None else mark.line + 1


def load_yaml(path: Path) -> MarkedYaml:
    """Read one YAML document without aliases, duplicate keys or custom tags."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise RuleError(path, 1, f"cannot read YAML: {error}") from error

    try:
        # Check parse events before composing, which would erase alias locations
        # and could create shared or recursive nodes.
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent):
                raise RuleError(
                    path, _line(event.start_mark), "YAML aliases are not supported"
                )
        loader = yaml.SafeLoader(text)
        try:
            node = loader.get_single_node()
            if node is None:
                raise RuleError(path, 1, "expected a YAML document")
            return _decode(path, node, loader)
        finally:
            loader.dispose()
    except MarkedYAMLError as error:
        detail = " ".join(part for part in (error.context, error.problem) if part)
        raise RuleError(
            path, _line(error.problem_mark), detail or "invalid YAML"
        ) from error
    except yaml.YAMLError as error:
        raise RuleError(path, 1, f"invalid YAML: {error}") from error
    except RecursionError as error:
        raise RuleError(path, 1, "YAML nesting is too deep") from error


def _decode(path: Path, node: Node, loader: yaml.SafeLoader) -> MarkedYaml:
    line = _line(node.start_mark)
    if isinstance(node, MappingNode) and node.tag == _TAG + "map":
        children: dict[str, MarkedYaml] = {}
        key_lines: dict[str, int] = {}
        for key, child in node.value:
            key_line = _line(key.start_mark)
            if not isinstance(key, ScalarNode) or key.tag != _TAG + "str":
                raise RuleError(path, key_line, "YAML mapping keys must be strings")
            if key.value in children:
                raise RuleError(path, key_line, f"duplicate YAML key {key.value!r}")
            key_lines[key.value] = key_line
            children[key.value] = _decode(path, child, loader)
        return MarkedYaml(path, line, children, key_lines)
    if isinstance(node, SequenceNode) and node.tag == _TAG + "seq":
        return MarkedYaml(
            path, line, tuple(_decode(path, item, loader) for item in node.value)
        )
    if isinstance(node, ScalarNode) and node.tag in _SCALAR_TAGS:
        try:
            value: str | int | float | bool | None = loader.construct_object(node)
        except (KeyError, ValueError, OverflowError) as error:
            raise RuleError(
                path, line, f"invalid YAML scalar {node.value!r}"
            ) from error
        return MarkedYaml(path, line, value)
    raise RuleError(path, line, f"unsupported YAML tag {node.tag!r}")


def load_rule(path: Path) -> Rule:
    """Load a v0 rule and validate predicate options and test directories."""
    document = load_yaml(path)
    fields = document.mapping(allowed=_RULE_FIELDS, required=_RULE_REQUIRED)
    cwes = fields["cwe"].sequence()
    for cwe in cwes:
        if not _CWE.fullmatch(cwe.text()):
            raise cwe.error("expected a CWE identifier such as CWE-125")
    tests = fields["tests"].mapping(allowed=_TEST_FIELDS, required=_TEST_FIELDS)
    return Rule(
        id=fields["id"].text(),
        title=_title(fields["title"]),
        cwe=tuple(cwe.text() for cwe in cwes),
        weight=_weight(fields["weight"]),
        when=_predicates(fields["when"], unless=False),
        unless=_predicates(fields["unless"], unless=True) if "unless" in fields else (),
        evidence=_strings(fields["evidence"], allowed=_EVIDENCE),
        tests={name: setting.text() for name, setting in tests.items()},
    )


def _title(node: MarkedYaml) -> str | dict[str, str]:
    if isinstance(node.value, str):
        return node.text()
    translations = node.mapping(allowed=("en", "zh-CN"))
    if not translations:
        raise node.error("title must contain at least one translation")
    return {locale: value.text() for locale, value in translations.items()}


def _weight(node: MarkedYaml) -> float:
    value = node.value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise node.error("weight must be a finite number between 0 and 1")
    if not 0 <= value <= 1 or not math.isfinite(value):
        raise node.error("weight must be a finite number between 0 and 1")
    return float(value)


def _choice(node: MarkedYaml, allowed: Collection[str]) -> str:
    value = node.text()
    if value not in allowed:
        raise node.error(f"expected one of {', '.join(allowed)}, got {value!r}")
    return value


def _strings(
    node: MarkedYaml, *, allowed: Collection[str] | None = None, nonempty: bool = False
) -> tuple[str, ...]:
    items = node.sequence()
    if nonempty and not items:
        raise node.error("expected a non-empty sequence")
    return tuple(
        item.text() if allowed is None else _choice(item, allowed) for item in items
    )


def _predicates(node: MarkedYaml, *, unless: bool) -> tuple[Predicate, ...]:
    fields = node.mapping()
    if not unless and not fields:
        raise node.error("when must contain at least one predicate")
    return tuple(
        Predicate(name, _predicate(node, name, value, unless=unless))
        for name, value in fields.items()
    )


def _predicate(
    parent: MarkedYaml, name: str, node: MarkedYaml, *, unless: bool
) -> object:
    match name:
        case "added_block" | "check_added":
            fields = node.mapping(allowed=_COMPARISON_FIELDS)
            options: dict[str, object] = {}
            if "compares_with" in fields:
                options["compares_with"] = _strings(
                    fields["compares_with"], allowed=_COMPARE_OPERANDS, nonempty=True
                )
            if "branches_to" in fields:
                options["branches_to"] = _choice(
                    fields["branches_to"], _BRANCH_DESTINATIONS
                )
            if "comparison" in fields:
                options["comparison"] = _choice(fields["comparison"], _COMPARISON_KINDS)
            return options
        case "calls_added" | "calls_removed":
            return _strings(node, nonempty=True)
        case "call_replaced":
            fields = node.mapping(allowed=("from", "to"), required=("from", "to"))
            return {key: value.text() for key, value in fields.items()}
        case "checked_call_added":
            fields = node.mapping(allowed=("targets",), required=("targets",))
            return {"targets": _strings(fields["targets"], nonempty=True)}
        case "jcc_changed" | "ext_changed":
            fields = node.mapping(allowed=("from", "to"), required=("from", "to"))
            kinds = _JUMP_CLASSES if name == "jcc_changed" else _EXTENSIONS
            change = {key: _choice(fields[key], kinds) for key in ("from", "to")}
            if change["from"] == change["to"]:
                raise node.error(f"{name} must change between two kinds")
            return change
        case "store_null_after_call":
            return _strings(node, nonempty=True)
        case "call_removed_for_error":
            fields = node.mapping(
                allowed=("targets", "branches_to"), required=("targets",)
            )
            return {
                "targets": _strings(fields["targets"], nonempty=True),
                "branches_to": _choice(fields["branches_to"], _BRANCH_DESTINATIONS)
                if "branches_to" in fields
                else "error_return",
            }
        case "feature_flag_added" | "overflow_check_added":
            if not node.boolean():
                raise node.error(f"{name} must be true")
            return True
        case "noise" if unless:
            return _strings(node, nonempty=True)
        case "noise":
            raise RuleError(
                parent.path, parent.key_line(name), "noise is only allowed under unless"
            )
        case _:
            raise RuleError(
                parent.path, parent.key_line(name), f"unsupported predicate {name!r}"
            )
