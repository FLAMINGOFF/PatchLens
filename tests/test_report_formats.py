import json
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import patchlens
import pytest
import zstandard
from jsonschema import Draft4Validator, Draft202012Validator
from patchlens import _core
from patchlens.cli import app
from patchlens.errors import PatchLensError
from patchlens.plx import create_plx
from patchlens.reports._bindiff import BLOCK_ALGORITHMS, binexport_names
from patchlens.reports._markdown import _code, _escape, _fenced
from patchlens.session import Session, open_session
from typer.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata/fixtures/rules"
SARIF_SCHEMA = json.loads(
    (ROOT / "testdata/fixtures/sarif/sarif-schema-2.1.0.json").read_text("utf-8")
)
IMAGE_BASE = 0x100000
# Column order of the tables that BinDiff 8 writes (bindiff/database_writer.cc).
BINDIFF_COLUMNS = {
    "basicblockalgorithm": ["id", "name"],
    "functionalgorithm": ["id", "name"],
    "file": [
        "id",
        "filename",
        "exefilename",
        "hash",
        "functions",
        "libfunctions",
        "calls",
        "basicblocks",
        "libbasicblocks",
        "edges",
        "libedges",
        "instructions",
        "libinstructions",
    ],
    "metadata": [
        "version",
        "file1",
        "file2",
        "description",
        "created",
        "modified",
        "similarity",
        "confidence",
    ],
    "function": [
        "id",
        "address1",
        "name1",
        "address2",
        "name2",
        "similarity",
        "confidence",
        "flags",
        "algorithm",
        "evaluate",
        "commentsported",
        "basicblocks",
        "edges",
        "instructions",
    ],
    "basicblock": [
        "id",
        "functionid",
        "address1",
        "address2",
        "algorithm",
        "evaluate",
    ],
    "instruction": ["basicblockid", "address1", "address2"],
}


@pytest.fixture
def session(tmp_path: Path) -> Session:
    cache = tmp_path / "cache"
    for side in ("old", "new"):
        fixture = FIXTURES / f"added-length-check-{side}.sql"
        plx = tmp_path / f"{side}.plx"
        with create_plx(plx) as db:
            db.executescript("BEGIN;\n" + fixture.read_text(encoding="utf-8"))
            (function_id,) = db.execute(
                "SELECT id FROM function WHERE name = 'patchlens_case'"
            ).fetchone()
            code = (
                "unsigned patchlens_case(unsigned v) {\n"
                f"    /* {side} | `tick` ``` */\n    return v;\n}}\n"
            )
            db.execute(
                "INSERT INTO pseudocode VALUES (?, 'ok', ?)",
                (function_id, zstandard.compress(code.encode("utf-8"))),
            )
            (digest,) = db.execute("SELECT sha256 FROM program").fetchone()
        (cache / "plx" / digest[:2]).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(plx, cache / "plx" / digest[:2] / f"{digest}.plx")
    output = tmp_path / "comparison.pldb"
    _core.match_and_diff(
        str(tmp_path / "old.plx"), str(tmp_path / "new.plx"), str(output), "{}"
    )
    opened = open_session(output, cache_dir=cache)
    opened.triage()
    return opened


def _rows(path: Path, query: str) -> list[tuple[Any, ...]]:
    with closing(sqlite3.connect(path)) as db:
        return db.execute(query).fetchall()


def test_markdown_report_mirrors_the_html_sections(
    session: Session, tmp_path: Path
) -> None:
    output = tmp_path / "report.md"
    assert patchlens.report(session, fmt="md", out=output) == output
    text = output.read_text(encoding="utf-8")
    first = output.read_bytes()
    assert patchlens.report(session, fmt="markdown", out=output) == output
    assert output.read_bytes() == first

    assert text.startswith("# PatchLens comparison report\n")
    for heading in (
        "## Summary",
        "## Ranked candidates",
        "## Function differences",
        "### 1. `patchlens_case`",
        "#### Block changes",
        "#### Edge changes",
        "#### Instruction changes",
        "#### Pseudocode diff",
    ):
        assert f"\n{heading}\n" in text
    assert (
        "| 1 | `patchlens_case` RVA `0x1180` | `patchlens_case` RVA `0x1180` |" in text
    )
    assert "`generic.added-length-check`" in text
    assert "Added bounds or length check (`generic.added-length-check`)" in text
    assert "- CWE: `CWE-125, CWE-787`" in text
    assert "+ 0x1183  JA 0x00101190" in text
    # The pseudocode contains a triple backtick, so its fence is longer.
    assert "\n````diff\n--- old\n+++ new\n" in text
    assert "-    /* old | `tick` ``` */\n+    /* new | `tick` ``` */\n" in text

    match_id = session.candidates(top=1)[0].match_id
    session.annotate(f"match:{match_id}", "note", "Check *this* `path`\n```\nlater")
    noted = patchlens.report(session, fmt="markdown", out=tmp_path / "noted.md")
    assert noted.read_text(encoding="utf-8").endswith(
        f"## Annotations\n\n- `match:{match_id}` · note\n\n"
        "  ````text\n  Check *this* `path`\n  ```\n  later\n  ````\n"
    )

    chinese = tmp_path / "report.zh-CN.md"
    patchlens.report(session, fmt="markdown", out=chinese, lang="zh-CN")
    localized = chinese.read_text(encoding="utf-8")
    assert localized.startswith("# PatchLens 对比报告\n")
    assert "新增长度或边界检查 (`generic.added-length-check`)" in localized


def test_markdown_escapes_names_notes_and_fences() -> None:
    assert _code("plain") == "`plain`"
    assert _code("a`b") == "``a`b``"
    assert _code("`edge`") == "`` `edge` ``"
    assert _code("x|y", cell=True) == "`x\\|y`"
    assert _code("two\nlines") == "`two lines`"
    assert _escape("<b>*x*</b> [y](z)") == "\\<b\\>\\*x\\*\\<\\/b\\> \\[y\\]\\(z\\)"
    assert _fenced("text", "a\n```\nb") == "````text\na\n```\nb\n````"


def test_sarif_report_validates_against_the_official_schema(
    session: Session, tmp_path: Path
) -> None:
    output = tmp_path / "report.sarif"
    assert patchlens.report(session, fmt="sarif", out=output) == output
    first = output.read_bytes()
    log = json.loads(first)
    Draft4Validator.check_schema(SARIF_SCHEMA)
    Draft4Validator(SARIF_SCHEMA).validate(log)
    assert patchlens.report(session, fmt="SARIF", out=output) == output
    assert output.read_bytes() == first

    assert log["version"] == "2.1.0"
    (run,) = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "PatchLens"
    assert driver["semanticVersion"] == _core.version()
    assert [rule["id"] for rule in driver["rules"]] == [
        "patchlens.changed-function",
        "generic.added-length-check",
    ]
    rule = driver["rules"][1]
    assert rule["shortDescription"]["text"] == "Added bounds or length check"
    assert {"external/cwe/cwe-787", "external/cwe/cwe-125"} <= set(
        rule["properties"]["tags"]
    )
    assert [artifact["properties"]["side"] for artifact in run["artifacts"]] == [
        "old",
        "new",
    ]
    assert run["artifacts"][1]["location"]["uri"] == "added-length-check-new.so"
    assert run["artifacts"][1]["hashes"]["sha-256"].startswith("414420a1")

    top, other = run["results"]
    assert (top["ruleId"], top["ruleIndex"], top["level"]) == (
        "generic.added-length-check",
        1,
        "warning",
    )
    assert top["message"]["text"].startswith(
        "Changed function patchlens_case Rank 1, score 0.9475."
    )
    location = top["locations"][0]
    address = location["physicalLocation"]["address"]
    assert address == {
        "absoluteAddress": IMAGE_BASE + 0x1180,
        "kind": "function",
        "name": "patchlens_case",
        "properties": {"rva": 0x1180},
    }
    assert location["physicalLocation"]["artifactLocation"]["index"] == 1
    assert top["relatedLocations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": "added-length-check-old.so",
        "index": 0,
    }
    assert top["partialFingerprints"] == {"patchlensFunction/v1": "0x1180:0x1180"}
    assert top["properties"]["score"] == session.candidates(top=1)[0].score
    assert 0 < top["rank"] <= 100
    assert (other["ruleId"], other["level"]) == ("patchlens.changed-function", "note")

    chinese = tmp_path / "report.zh-CN.sarif"
    patchlens.report(session, fmt="sarif", out=chinese, lang="zh-CN")
    localized = json.loads(chinese.read_text(encoding="utf-8"))
    Draft4Validator(SARIF_SCHEMA).validate(localized)
    assert localized["runs"][0]["results"][0]["message"]["text"].startswith(
        "变更函数 patchlens_case 名次 1"
    )


def test_bindiff_results_use_the_bindiff_8_tables(
    session: Session, tmp_path: Path
) -> None:
    output = patchlens.report(session, fmt="bindiff")
    assert output == session.path.with_suffix(".BinDiff")
    for table, columns in BINDIFF_COLUMNS.items():
        info = _rows(output, f"PRAGMA table_info({table})")
        assert [row[1] for row in info] == columns

    (metadata,) = _rows(output, "SELECT * FROM metadata")
    assert metadata[:4] == (
        "BinDiff 8",
        1,
        2,
        f"PatchLens {_core.version()} export of comparison.pldb",
    )
    assert metadata[4] == metadata[5] and len(metadata[4]) == 19
    assert 0 < metadata[6] < 1 and 0 < metadata[7] <= 1
    files = _rows(output, "SELECT * FROM file ORDER BY id")
    assert [row[:3] for row in files] == [
        (1, "added-length-check-old", "added-length-check-old.so"),
        (2, "added-length-check-new", "added-length-check-new.so"),
    ]
    assert files[1][4] == 2 and files[1][7] == 4 and files[1][11] == 7
    # BinDiff reserves the last algorithm of each table for manual matches.
    assert _rows(output, "SELECT name FROM functionalgorithm ORDER BY id")[-1] == (
        "function: manual",
    )
    assert _rows(output, "SELECT max(id) FROM basicblockalgorithm") == [
        (len(BLOCK_ALGORITHMS),)
    ]

    functions = _rows(
        output,
        """SELECT id, address1, name1, address2, name2, algorithm, basicblocks,
                  instructions FROM function ORDER BY id""",
    )
    assert functions == [
        (
            1,
            IMAGE_BASE + 0x1170,
            "CountValue",
            IMAGE_BASE + 0x1170,
            "CountValue",
            2,
            1,
            2,
        ),
        (
            2,
            IMAGE_BASE + 0x1180,
            "patchlens_case",
            IMAGE_BASE + 0x1180,
            "patchlens_case",
            2,
            1,
            0,
        ),
    ]
    # The queries that the BinDiff user interface runs when it opens a diff.
    assert _rows(
        output,
        """SELECT basicblock.address1, basicblock.address2, basicblock.algorithm,
                  instruction.address1, instruction.address2 FROM function
           INNER JOIN basicblock ON basicblock.functionid = function.id
           INNER JOIN basicblockalgorithm
             ON basicblockalgorithm.id = basicblock.algorithm
           LEFT JOIN instruction ON basicblock.id = instruction.basicblockid
           WHERE function.address1 = ? AND function.address2 = ?
           ORDER BY basicblock.address1, instruction.address1""".replace(
            "?", str(IMAGE_BASE + 0x1170)
        ),
    ) == [
        # The deleted `and edi, 0x3f` shifts the remaining instructions.
        (
            IMAGE_BASE + 0x1170,
            IMAGE_BASE + 0x1170,
            2,
            IMAGE_BASE + 0x1173,
            IMAGE_BASE + 0x1170,
        ),
        (
            IMAGE_BASE + 0x1170,
            IMAGE_BASE + 0x1170,
            2,
            IMAGE_BASE + 0x1176,
            IMAGE_BASE + 0x1173,
        ),
    ]
    first = _rows(output, "SELECT * FROM function")
    assert patchlens.report(session, fmt="bindiff", out=output) == output
    assert _rows(output, "SELECT * FROM function") == first


def test_bindiff_export_needs_the_matching_cached_analysis(
    session: Session, tmp_path: Path
) -> None:
    assert session.cache_dir is not None
    (cached,) = (session.cache_dir / "plx").glob("41/*.plx")
    with closing(sqlite3.connect(cached)) as db:
        db.execute("UPDATE function SET entry_rva = entry_rva + 1")
        db.commit()
    with pytest.raises(PatchLensError, match="no longer matches") as stale:
        patchlens.report(session, fmt="bindiff", out=tmp_path / "stale.BinDiff")
    assert stale.value.exit_code == 2
    cached.unlink()
    with pytest.raises(PatchLensError, match="which is missing") as missing:
        patchlens.report(session, fmt="bindiff", out=tmp_path / "missing.BinDiff")
    assert missing.value.exit_code == 2
    assert not (tmp_path / "missing.BinDiff").exists()
    assert binexport_names("clfs.sys", "clfs.sys") == ("clfs_old", "clfs_new")
    assert binexport_names(r"C:\old\a.dll", "b.dll") == ("a", "b")


def test_report_cli_names_the_new_formats(session: Session, tmp_path: Path) -> None:
    schema = json.loads((ROOT / "schemas/report-v1.schema.json").read_text("utf-8"))
    runner = CliRunner()
    for fmt, name, suffix in (
        ("markdown", "md", ".md"),
        ("sarif", "sarif", ".sarif"),
        ("bindiff", "bindiff", ".BinDiff"),
    ):
        output = tmp_path / f"cli{suffix}"
        result = runner.invoke(
            app,
            [
                "--json",
                "--cache-dir",
                str(session.cache_dir),
                "report",
                str(session.path),
                "-f",
                fmt,
                "-o",
                str(output),
            ],
        )
        assert result.exit_code == 0, result.output
        status = json.loads(result.stdout)
        Draft202012Validator(schema).validate(status)
        assert (status["format"], Path(status["report"])) == (name, output)
        assert output.is_file()
    result = runner.invoke(
        app, ["report", str(session.path), "-f", "pdf", "-o", str(tmp_path / "x")]
    )
    assert result.exit_code == 1
    assert "Unsupported report format" in result.output
