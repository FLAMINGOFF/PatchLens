"""Definitions shared by the rule loader and evaluator."""

from dataclasses import dataclass
from pathlib import Path

from patchlens.errors import PatchLensError


@dataclass(frozen=True, slots=True)
class Predicate:
    name: str
    value: object


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str | dict[str, str]
    cwe: tuple[str, ...]
    weight: float
    when: tuple[Predicate, ...]
    unless: tuple[Predicate, ...]
    evidence: tuple[str, ...]
    tests: dict[str, str]


@dataclass(frozen=True, slots=True)
class RuleHit:
    rule_id: str
    strength: float
    evidence: tuple[dict[str, object], ...]


class RuleError(PatchLensError):
    """A rule or case definition error with its source location."""

    def __init__(self, path: Path, line: int, detail: str) -> None:
        super().__init__(f"{path}:{line}: {detail}", exit_code=5)
