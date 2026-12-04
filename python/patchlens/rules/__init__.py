"""Rules for explaining structural changes in a local comparison."""

from pathlib import Path

from patchlens.rules.loader import load_rule
from patchlens.rules.model import Rule, RuleError

_BUILTINS = Path(__file__).with_name("data")


def load_rules(directory: Path | None = None) -> tuple[Rule, ...]:
    """Load the built-in set or a directory of YAML rule definitions."""
    source = _BUILTINS if directory is None else directory
    files = sorted((*source.glob("*.yaml"), *source.glob("*.yml")))
    if not files:
        raise RuleError(source, 1, "No rule definitions found")
    rules: dict[str, Rule] = {}
    for path in files:
        rule = load_rule(path)
        if rule.id in rules:
            raise RuleError(path, 1, f"Duplicate rule ID {rule.id!r}")
        rules[rule.id] = rule
    return tuple(sorted(rules.values(), key=lambda rule: rule.id))
