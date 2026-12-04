"""Compare BinExport imports with the Ghidra backend on the synthetic corpus.

Run with GHIDRA_INSTALL_DIR pointing at a Ghidra installation that has the
BinExport extension. The script exports each selected sample once with the
Ghidra backend's analysis options, imports the BinExport file, and runs the
PatchLens benchmark on both. With --existing it reads BinExport files that
another exporter wrote to <work-dir>/<case>/<target>/<symbols>/<old|new>/
<sample>.BinExport instead. With --fixtures it also writes the test fixtures
used by tests/test_binexport_import.py: the synthetic binaries, their
BinExport files, the Ghidra backend's PLX rows and the truth labels.
"""

import argparse
import hashlib
import json
import shutil
import sqlite3
import sys
import tomllib
from collections.abc import Sequence
from contextlib import closing
from dataclasses import replace
from importlib import import_module
from pathlib import Path
from typing import Any

from patchlens.backends.base import SymbolConfig
from patchlens.backends.ghidra.backend import ANALYSIS_OPTIONS_PATH, GhidraBackend
from patchlens.bench.patchlens import run_patchlens
from patchlens.bench.runner import BenchmarkResult
from patchlens.bench.synth import TARGETS, SyntheticPair, load_synthetic_pairs
from patchlens.config import Settings, resolve_settings
from patchlens.plx.cache import file_sha256

MAX_DELTA = 0.02
_TABLES = (
    "meta",
    "program",
    "function",
    "function_chunk",
    "block",
    "insn",
    "edge",
    "call",
    "ref",
    "ir_summary",
    "tag",
)


def export_binexport(
    binary: Path, output: Path, project: Path, *, symbols: bool
) -> None:
    """Analyze like the Ghidra backend, then run the installed BinExport exporter."""
    from patchlens.backends.ghidra.export import _analyzed_program

    config = SymbolConfig(enabled=symbols)
    pdb = config.local_pdb(binary)
    dwarf = config.local_dwarf(binary)
    options = ANALYSIS_OPTIONS_PATH.read_bytes()
    analyzers = dict(tomllib.loads(options.decode("utf-8"))["analyzers"])
    analyzers["PDB Universal"] = pdb is not None and analyzers.get(
        "PDB Universal", True
    )
    analyzers["DWARF"] = symbols and analyzers.get("DWARF", True)
    settings = json.dumps({"analyzers": analyzers, "symbols": symbols}, sort_keys=True)
    with _analyzed_program(
        binary, file_sha256(binary), pdb, dwarf, project, analyzers, settings
    ) as (program, _version):
        jclass = import_module("jpype").JClass
        exporter = jclass("com.google.security.binexport.BinExportExporter")()
        target = jclass("java.io.File")(str(output.resolve()))
        monitor = jclass("ghidra.util.task.TaskMonitor").DUMMY
        # The exporter may define functions while it runs. Keep the project as analyzed.
        transaction = program.startTransaction("Export BinExport")
        try:
            if not exporter.export(target, program, program.getMemory(), monitor):
                raise RuntimeError(f"BinExport could not export {binary}")
        finally:
            program.endTransaction(transaction, False)


def _side(
    pair: SyntheticPair, side: str, root: Path, project: Path, *, existing: bool
) -> Path:
    binary = pair.old if side == "old" else pair.new
    directory = root / pair.case_id / pair.target / pair.symbols / side
    directory.mkdir(parents=True, exist_ok=True)
    copy = directory / binary.name
    output = directory / f"{binary.name}.BinExport"
    if not copy.is_file() or file_sha256(copy) != file_sha256(binary):
        shutil.copyfile(binary, copy)
        if not existing:
            output.unlink(missing_ok=True)
    pdb = binary.with_suffix(".pdb")
    if pair.symbols == "debug" and pdb.is_file():
        shutil.copyfile(pdb, copy.with_suffix(".pdb"))
    if existing:
        # Files from another exporter, such as IDA Pro or Binary Ninja.
        if not output.is_file():
            raise FileNotFoundError(f"Missing BinExport file {output}")
    elif not output.is_file():
        export_binexport(
            binary,
            output,
            project / hashlib.sha256(str(binary).encode()).hexdigest()[:16],
            symbols=pair.symbols == "debug",
        )
    return output


def _literal(value: object) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bytes):
        return f"X'{value.hex()}'"
    if isinstance(value, int | float):
        return repr(value)
    return "'" + str(value).replace("'", "''") + "'"


def dump_plx(plx: Path, heading: str) -> str:
    """Write the structural rows of a PLX as INSERT statements for a fixture."""
    lines = [f"-- {heading}", ""]
    with closing(sqlite3.connect(f"{plx.as_uri()}?mode=ro", uri=True)) as db:
        for table in _TABLES:
            columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
            rows = db.execute(
                f"SELECT {', '.join(columns)} FROM {table} ORDER BY {', '.join(columns)}"
            ).fetchall()
            if table == "meta":
                rows = [
                    (key, "2000-01-01T00:00:00Z" if key == "created_at" else value)
                    for key, value in rows
                ]
            if not rows:
                continue
            lines.append(f"INSERT INTO {table} ({', '.join(columns)}) VALUES")
            lines.extend(
                f"  ({', '.join(_literal(value) for value in row)})"
                + (";" if position == len(rows) - 1 else ",")
                for position, row in enumerate(rows)
            )
            lines.append("")
    return "\n".join(lines)


def _key(result: BenchmarkResult) -> tuple[str, str, str]:
    return result.case_id, result.target, result.symbols


def write_fixture(
    pair: SyntheticPair, imported: SyntheticPair, settings: Settings, root: Path
) -> None:
    """Save one pair's samples, BinExport files, Ghidra PLX rows and truth.

    Each BinExport file sits next to its synthetic binary, as the import expects.
    """
    root.mkdir(parents=True, exist_ok=True)
    stem = f"{pair.case_id}-{pair.target}-{pair.symbols}"
    backend = GhidraBackend(settings.cache_dir, install_dir=settings.ghidra_install_dir)
    symbols = SymbolConfig(enabled=pair.symbols == "debug")
    for side, binary, source in (
        ("old", pair.old, imported.old),
        ("new", pair.new, imported.new),
    ):
        sample = root / f"{stem}-{side}{binary.suffix}"
        shutil.copyfile(binary, sample)
        shutil.copyfile(source, sample.with_name(sample.name + ".BinExport"))
        plx = backend.export_cached(binary, symbols=symbols)
        (root / f"{stem}-{side}-ghidra.sql").write_text(
            dump_plx(
                plx,
                f"Ghidra backend PLX rows for the {pair.symbols} {side} "
                f"{pair.case_id} sample ({pair.target}).",
            ),
            encoding="utf-8",
            newline="\n",
        )
    truth = {
        "case": pair.case_id,
        "target": pair.target,
        "symbols": pair.symbols,
        "sha256": {"old": file_sha256(pair.old), "new": file_sha256(pair.new)},
        "old_labels": sorted(pair.old_labels),
        "new_labels": sorted(pair.new_labels),
        "expected": sorted([old, new] for old, new in pair.expected),
        "fixed_new": sorted(pair.fixed_new),
    }
    (root / f"{stem}.json").write_text(
        json.dumps(truth, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="Synthetic manifest.json")
    parser.add_argument("--truth", type=Path, default=Path("testdata/synth/truth.json"))
    parser.add_argument("--target", action="append", choices=sorted(TARGETS))
    parser.add_argument("--symbols", action="append", choices=("debug", "stripped"))
    parser.add_argument("--case", action="append")
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--timeout", type=float, default=1800.0)
    parser.add_argument(
        "--existing",
        action="store_true",
        help="Use the BinExport files already in the work directory, "
        "for example from IDA Pro or Binary Ninja, instead of exporting with Ghidra",
    )
    args = parser.parse_args(argv)

    settings = resolve_settings()
    if args.cache_dir is not None:
        settings = replace(settings, cache_dir=args.cache_dir.resolve())
    work = args.work_dir.resolve()
    rows: list[dict[str, Any]] = []
    for target in args.target or sorted(TARGETS):
        for symbols in args.symbols or ("stripped", "debug"):
            pairs = load_synthetic_pairs(
                args.manifest,
                args.truth,
                target=target,
                symbols=symbols,
                cases=args.case,
            )
            imported = [
                replace(
                    pair,
                    old=_side(
                        pair, "old", work, work / "projects", existing=args.existing
                    ),
                    new=_side(
                        pair, "new", work, work / "projects", existing=args.existing
                    ),
                )
                for pair in pairs
            ]
            if args.fixtures is not None:
                for pair, source in zip(pairs, imported, strict=True):
                    write_fixture(pair, source, settings, args.fixtures)
            ghidra = run_patchlens(pairs, timeout_s=args.timeout, settings=settings)
            binexport = run_patchlens(
                imported, timeout_s=args.timeout, settings=settings
            )
            by_key = {_key(result): result for result in binexport}
            for result in ghidra:
                other = by_key[_key(result)]
                rows.append(
                    {
                        "case": result.case_id,
                        "target": result.target,
                        "symbols": result.symbols,
                        "ghidra_f1": round(result.metrics.match_f1, 6),
                        "binexport_f1": round(other.metrics.match_f1, 6),
                        "delta": round(
                            other.metrics.match_f1 - result.metrics.match_f1, 6
                        ),
                        "ghidra_top_5": result.metrics.top_5,
                        "binexport_top_5": other.metrics.top_5,
                    }
                )
                print(
                    f"{result.case_id:28} {result.target:18} {result.symbols:8} "
                    f"Ghidra {result.metrics.match_f1:.4f}  "
                    f"BinExport {other.metrics.match_f1:.4f}",
                    flush=True,
                )
    worst = max((abs(row["delta"]) for row in rows), default=0.0)
    mean = (
        {
            tool: sum(row[f"{tool}_f1"] for row in rows) / len(rows)
            for tool in ("ghidra", "binexport")
        }
        if rows
        else {}
    )
    print(f"Pairs {len(rows)}; mean F1 {mean}; largest difference {worst:.4f}")
    if args.output is not None:
        args.output.write_text(
            json.dumps({"pairs": rows, "mean_f1": mean, "max_delta": worst}, indent=2)
            + "\n",
            encoding="utf-8",
        )
    return 0 if worst <= MAX_DELTA else 1


if __name__ == "__main__":
    sys.exit(main())
