from pathlib import Path

import pytest
from patchlens.rules.loader import load_rule, load_yaml
from patchlens.rules.model import Predicate, RuleError

_RULE = """id: generic.example-check
title:
  en: Added example check
  zh-CN: 新增示例检查
cwe: [CWE-125]
weight: 0.6
when:
  check_added:
    compares_with: [const, field]
    branches_to: error_return
    comparison: bounds
unless:
  noise: [stack_cookie, cfg_check]
evidence: [check_added, compare_operands]
tests:
  positive: cases/positive
  negative: cases/negative
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "rule.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_rule_loader_preserves_localized_titles_and_valid_predicate_options(
    tmp_path: Path,
) -> None:
    rule = load_rule(_write(tmp_path, _RULE))
    assert rule.id == "generic.example-check"
    assert rule.title == {"en": "Added example check", "zh-CN": "新增示例检查"}
    assert rule.cwe == ("CWE-125",)
    assert rule.weight == 0.6
    assert rule.when == (
        Predicate(
            "check_added",
            {
                "compares_with": ("const", "field"),
                "branches_to": "error_return",
                "comparison": "bounds",
            },
        ),
    )
    assert rule.unless == (Predicate("noise", ("stack_cookie", "cfg_check")),)
    assert rule.evidence == ("check_added", "compare_operands")
    assert rule.tests == {"positive": "cases/positive", "negative": "cases/negative"}


def test_rule_loader_accepts_other_v0_predicates_and_a_plain_title(
    tmp_path: Path,
) -> None:
    rule = load_rule(
        _write(
            tmp_path,
            """id: generic.example-calls
title: Changed calls
cwe: []
weight: 1
when:
  added_block: {}
  calls_added: [example_*]
  calls_removed: [legacy_operation]
  call_replaced: {from: legacy_*, to: example_*}
  checked_call_added: {targets: [check_*]}
  overflow_check_added: true
  feature_flag_added: true
evidence: [calls_added, call_replaced, overflow_check_added]
tests: {positive: pos, negative: neg}
""",
        )
    )
    assert rule.title == "Changed calls"
    assert rule.weight == 1.0
    assert rule.unless == ()
    assert rule.when == (
        Predicate("added_block", {}),
        Predicate("calls_added", ("example_*",)),
        Predicate("calls_removed", ("legacy_operation",)),
        Predicate("call_replaced", {"from": "legacy_*", "to": "example_*"}),
        Predicate("checked_call_added", {"targets": ("check_*",)}),
        Predicate("overflow_check_added", True),
        Predicate("feature_flag_added", True),
    )


def test_rule_loader_accepts_v1_signedness_and_release_predicates(
    tmp_path: Path,
) -> None:
    rule = load_rule(
        _write(
            tmp_path,
            """id: generic.example-v1
title: Version 1 predicates
cwe: [CWE-195]
weight: 0.5
when:
  jcc_changed: {from: signed, to: unsigned}
  ext_changed: {from: sign, to: zero}
  store_null_after_call: [free, ExFreePool*]
  call_removed_for_error: {targets: [Legacy*]}
evidence: [jcc_changed, ext_changed, store_null_after_call, call_removed_for_error]
tests: {positive: pos, negative: neg}
""",
        )
    )
    assert rule.when == (
        Predicate("jcc_changed", {"from": "signed", "to": "unsigned"}),
        Predicate("ext_changed", {"from": "sign", "to": "zero"}),
        Predicate("store_null_after_call", ("free", "ExFreePool*")),
        Predicate(
            "call_removed_for_error",
            {"targets": ("Legacy*",), "branches_to": "error_return"},
        ),
    )


def test_marked_yaml_reports_lines_for_keys_values_and_types(tmp_path: Path) -> None:
    path = _write(tmp_path, "metadata:\n  label: something\n  valid: false\n")
    root = load_yaml(path)
    assert root.key_line("metadata") == 1
    metadata = root.mapping(required=("metadata",))["metadata"]
    assert metadata.line == 2
    assert metadata.key_line("valid") == 3
    fields = metadata.mapping(allowed=("label", "valid"))
    assert fields["label"].text() == "something"
    assert fields["valid"].boolean() is False
    with pytest.raises(RuleError) as failure:
        fields["valid"].text()
    assert str(failure.value) == f"{path}:3: expected a non-empty string"
    assert failure.value.exit_code == 5


@pytest.mark.parametrize(
    ("original", "replacement", "line", "message"),
    [
        (
            "    branches_to: error_return",
            "    branch_to: error_return",
            10,
            "unknown key 'branch_to'",
        ),
        (
            "    compares_with: [const, field]",
            "    compares_with: [number]",
            9,
            "expected one of const",
        ),
        (
            "    branches_to: error_return",
            "    branches_to: [error_return]",
            10,
            "expected a non-empty string",
        ),
        (
            "    comparison: bounds",
            "    comparison: zero\n    comparison: bounds",
            12,
            "duplicate YAML key 'comparison'",
        ),
        ("cwe: [CWE-125]", "cwe: [125]", 5, "expected a non-empty string"),
        ("cwe: [CWE-125]", "cwe: [cwe-125]", 5, "expected a CWE identifier"),
        ("weight: 0.6", "weight: true", 6, "weight must be a finite number"),
        ("weight: 0.6", "weight: .nan", 6, "weight must be a finite number"),
        ("weight: 0.6", "weight: .inf", 6, "weight must be a finite number"),
        ("weight: 0.6", "weight: -0.1", 6, "weight must be a finite number"),
        ("weight: 0.6", "weight: 1.01", 6, "weight must be a finite number"),
        ("weight: 0.6", 'weight: "0.6"', 6, "weight must be a finite number"),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  bounds_widened: {from: signed, to: unsigned}",
            13,
            "unsupported predicate 'bounds_widened'",
        ),
        (
            "when:\n  check_added:\n    compares_with: [const, field]\n    branches_to: error_return\n    comparison: bounds",
            "when:\n  noise: [stack_cookie]",
            8,
            "noise is only allowed under unless",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  feature_flag_added: false",
            13,
            "feature_flag_added must be true",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  checked_call_added: {target: [check]}",
            13,
            "unknown key 'target'",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  call_replaced: {from: example}",
            13,
            "missing required keys: to",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  jcc_changed: {from: signed, to: signed}",
            13,
            "jcc_changed must change between two kinds",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  ext_changed: {from: sign, to: unsigned}",
            13,
            "expected one of sign, zero, got 'unsigned'",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  store_null_after_call: []",
            13,
            "expected a non-empty sequence",
        ),
        (
            "  noise: [stack_cookie, cfg_check]",
            "  call_removed_for_error: {targets: ['*'], branches_to: success}",
            13,
            "got 'success'",
        ),
        (
            "evidence: [check_added, compare_operands]",
            "evidence: [unknown_shape]",
            14,
            "got 'unknown_shape'",
        ),
        (
            "  negative: cases/negative",
            "  unexpected: neg",
            17,
            "unknown key 'unexpected'",
        ),
        ("  negative: cases/negative\n", "", 16, "missing required keys: negative"),
        ("weight: 0.6\n", "", 1, "missing required keys: weight"),
    ],
)
def test_rule_loader_reports_invalid_values_at_source_lines(
    tmp_path: Path, original: str, replacement: str, line: int, message: str
) -> None:
    path = _write(tmp_path, _RULE.replace(original, replacement))
    with pytest.raises(RuleError) as failure:
        load_rule(path)
    assert str(failure.value).startswith(f"{path}:{line}: ")
    assert message in str(failure.value)
    assert failure.value.exit_code == 5


@pytest.mark.parametrize(
    ("source", "line", "message"),
    [
        ("title: first\ntitle: second\n", 2, "duplicate YAML key 'title'"),
        (
            "root: &recursive\n  child: *recursive\n",
            2,
            "YAML aliases are not supported",
        ),
        ("root: [\n  *unknown\n]\n", 2, "YAML aliases are not supported"),
        ("root: !custom value\n", 1, "unsupported YAML tag '!custom'"),
        ("root: !!int text\n", 1, "invalid YAML scalar 'text'"),
        ("5: invalid key\n", 1, "YAML mapping keys must be strings"),
        ("root: 1\n---\nroot: 2\n", 2, "expected a single document"),
        ("root:\n  first: value\n  second: @bad\n", 3, "cannot start any token"),
        ("# empty rule\n", 1, "expected a YAML document"),
    ],
)
def test_yaml_parser_rejects_unsupported_constructs_with_marks(
    tmp_path: Path, source: str, line: int, message: str
) -> None:
    path = _write(tmp_path, source)
    with pytest.raises(RuleError) as failure:
        load_yaml(path)
    assert str(failure.value).startswith(f"{path}:{line}: ")
    assert message in str(failure.value)
