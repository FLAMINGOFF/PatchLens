"""Run YAML rule examples through the native PLX comparison."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.rules.evaluator import evaluate
from patchlens.rules.loader import MarkedYaml, load_yaml
from patchlens.rules.model import Rule, RuleError
from patchlens.session import _read_database, open_session
from patchlens.session._views import decode_function_view


@dataclass(frozen=True, slots=True)
class CaseResult:
    rule_id: str
    case: str
    expected: bool
    actual: bool


def find_case_root(path: Path | None = None) -> Path:
    """Locate the examples and fixture directory in a project checkout."""
    if path is None:
        pwd = Path.cwd()
        source = Path(__file__).resolve().parents[3]
        candidates = (pwd, *pwd.parents, source)
    else:
        candidates = (path.resolve(),)
    for candidate in candidates:
        if (candidate / "tests/rules").is_dir() and (
            candidate / "testdata/fixtures"
        ).is_dir():
            return candidate
    raise PatchLensError(
        "Rule examples require a project checkout. Use --project-root to locate it.",
        exit_code=1,
    )


def _fixture(root: Path, node: MarkedYaml) -> Path:
    value = node.text()
    try:
        path = (root / value).resolve(strict=True)
    except (OSError, ValueError, RuntimeError) as error:
        raise node.error(f"Cannot locate PLX fixture: {error}") from error
    if (
        not path.is_relative_to((root / "testdata/fixtures").resolve())
        or not path.is_file()
        or path.suffix.lower() not in {".plx", ".sql"}
    ):
        raise node.error("Expected a .plx or .sql fixture under testdata/fixtures")
    return path


def _fixture_authorizer(
    action: int,
    table: str | None,
    _column: str | None,
    database: str | None,
    _trigger: str | None,
) -> int:
    # SQL fixtures supply rows for a freshly created PLX schema.
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
        return sqlite3.SQLITE_OK
    if (
        action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_READ)
        and database == "main"
        and table is not None
        and not table.startswith("sqlite_")
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _materialize(source: Path, output: Path) -> Path:
    if source.suffix.lower() == ".plx":
        return source
    with create_plx(output) as connection:
        connection.set_authorizer(_fixture_authorizer)
        connection.executescript("BEGIN;\n" + source.read_text(encoding="utf-8"))
    return output


def _named_view(
    session_path: Path, function: str, node: MarkedYaml
) -> dict[str, Any] | None:
    session = open_session(session_path)
    with _read_database(session.path) as connection:
        rows = connection.execute(
            """SELECT fm.changed, fv.view_zst
               FROM function_match AS fm
               LEFT JOIN function_view AS fv ON fv.match_id = fm.id
               WHERE fm.kind = 'matched' AND (fm.old_name = ? OR fm.new_name = ?)
               LIMIT 2""",
            (function, function),
        ).fetchall()
    if len(rows) != 1:
        raise node.error(f"Expected one matched function named {function!r}")
    changed, contents = rows[0]
    if changed == 0:
        return None
    if changed != 1 or not isinstance(contents, bytes):
        raise node.error(f"Missing valid function view for {function!r}")
    return decode_function_view(contents)


def _run_case(rule: Rule, path: Path, root: Path, expected: bool) -> CaseResult:
    keys = {"old", "new", "function", "expect"}
    data = load_yaml(path).mapping(allowed=keys, required=keys)
    if data["expect"].boolean() != expected:
        raise data["expect"].error("Expectation disagrees with the case directory")
    function = data["function"].text()
    old, new = (_fixture(root, data[key]) for key in ("old", "new"))
    with TemporaryDirectory(prefix="patchlens-rule-test-") as directory:
        scratch = Path(directory)
        session = scratch / "test.pldb"
        try:
            left = _materialize(old, scratch / "old.plx")
            right = _materialize(new, scratch / "new.plx")
            _core.match_and_diff(str(left), str(right), str(session), "{}")
            view = _named_view(session, function, data["function"])
        except RuleError:
            raise
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            raise RuleError(
                path, 1, f"Could not compare PLX fixtures: {error}"
            ) from error
    actual = view is not None and evaluate(rule, view) is not None
    return CaseResult(rule.id, path.relative_to(root).as_posix(), expected, actual)


def run_cases(rules: tuple[Rule, ...], root: Path) -> list[CaseResult]:
    """Evaluate each rule's positive and negative cases in a stable order."""
    results: list[CaseResult] = []
    for rule in rules:
        for polarity, expected in (("positive", True), ("negative", False)):
            path = root / rule.tests[polarity]
            directory = path.resolve()
            if not directory.is_relative_to(root):
                raise RuleError(
                    path, 1, "Case directory must be inside the project root"
                )
            cases = sorted(directory.rglob("case.yaml"))
            if not cases:
                raise RuleError(path, 1, f"No {polarity} cases for {rule.id}")
            results.extend(_run_case(rule, case, root, expected) for case in cases)
    return results
