"""Write a session's one-to-one matches as a BinDiff 8 results database."""

import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from tempfile import TemporaryDirectory

from patchlens import _core
from patchlens.errors import PatchLensError
from patchlens.session import _invalid, _read_database

# The table definitions that BinDiff 8 writes and its user interface reads.
_SCHEMA = """
CREATE TABLE basicblockalgorithm (id SMALLINT PRIMARY KEY, name TEXT);
CREATE TABLE functionalgorithm (id SMALLINT PRIMARY KEY, name TEXT);
CREATE TABLE file (
  id INT, filename TEXT, exefilename TEXT, hash CHARACTER(40), functions INT,
  libfunctions INT, calls INT, basicblocks INT, libbasicblocks INT, edges INT,
  libedges INT, instructions INT, libinstructions INT
);
CREATE TABLE metadata (
  version TEXT, file1 INT, file2 INT, description TEXT, created DATE,
  modified DATE, similarity DOUBLE PRECISION, confidence DOUBLE PRECISION,
  FOREIGN KEY(file1) REFERENCES file(id), FOREIGN KEY(file2) REFERENCES file(id)
);
CREATE TABLE function (
  id INT, address1 BIGINT, name1 TEXT, address2 BIGINT, name2 TEXT,
  similarity DOUBLE PRECISION, confidence DOUBLE PRECISION, flags INTEGER,
  algorithm SMALLINT, evaluate BOOLEAN, commentsported BOOLEAN,
  basicblocks INTEGER, edges INTEGER, instructions INTEGER,
  UNIQUE(address1, address2), PRIMARY KEY(id),
  FOREIGN KEY(algorithm) REFERENCES functionalgorithm(id)
);
CREATE TABLE basicblock (
  id INT, functionid INT, address1 BIGINT, address2 BIGINT, algorithm SMALLINT,
  evaluate BOOLEAN, PRIMARY KEY(id),
  FOREIGN KEY(functionid) REFERENCES function(id),
  FOREIGN KEY(algorithm) REFERENCES basicblockalgorithm(id)
);
CREATE TABLE instruction (
  basicblockid INT, address1 BIGINT, address2 BIGINT,
  FOREIGN KEY(basicblockid) REFERENCES basicblock(id)
);
"""
VERSION = "BinDiff 8"
# BinDiff treats the last algorithm of each table as the manual one.
FUNCTION_ALGORITHMS = (
    ("plugin", "function: PatchLens plugin"),
    ("anchor_name", "function: PatchLens name anchor"),
    ("anchor_hash", "function: PatchLens hash anchor"),
    ("anchor_ref", "function: PatchLens reference anchor"),
    ("propagation", "function: PatchLens call graph propagation"),
    ("assignment", "function: PatchLens assignment"),
    (None, "function: manual"),
)
BLOCK_ALGORITHMS = (
    ("same", "basicBlock: PatchLens unchanged"),
    ("modified", "basicBlock: PatchLens modified"),
    (None, "basicBlock: manual"),
)


@dataclass(frozen=True, slots=True)
class _Program:
    """The parts of one PLX export that BinDiff records."""

    side: str
    file_name: str
    sha256: str
    image_base: int
    # Function ID to entry RVA, displayed name, instruction count and raw name.
    functions: dict[int, tuple[int, str, int, str | None]]
    # Block ID to function ID and start RVA.
    blocks: dict[int, tuple[int, int]]
    instructions: dict[int, tuple[int, ...]]
    successors: dict[int, frozenset[int]]
    counts: tuple[int, int, int, int, int]

    def check_function(self, fid: int, rva: int, name: str | None) -> None:
        found = self.functions.get(fid)
        if found is None or found[0] != rva or found[3] != name:
            raise _stale(self.side)

    def check_block(self, block: int, fid: int) -> None:
        found = self.blocks.get(block)
        if found is None or found[0] != fid:
            raise _stale(self.side)


def _stale(side: str) -> PatchLensError:
    return PatchLensError(
        f"The cached {side} analysis export no longer matches this session. "
        "Run the comparison again with the same cache directory.",
        exit_code=2,
    )


def binexport_names(old: str, new: str) -> tuple[str, str]:
    """BinExport base names for both sides, distinct even for equal file names."""
    stems = tuple(PureWindowsPath(name).stem or name for name in (old, new))
    if stems[0] != stems[1]:
        return stems[0], stems[1]
    return f"{stems[0]}_old", f"{stems[1]}_new"


def write_bindiff(path: Path, target: Path, *, cache_dir: Path) -> Path:
    """Write the session's matched functions, blocks and instructions.

    Block and instruction addresses come from the cached PLX exports of both
    files, which must still describe the functions and blocks in the session.
    """
    with _read_database(path) as db:
        # A diff-tree session also lists files that were not compared.
        pairs = db.execute(
            "SELECT DISTINCT pair_id FROM side ORDER BY pair_id"
        ).fetchall()
        if len(pairs) != 1:
            raise PatchLensError(
                "A BinDiff results database holds exactly one compared file pair",
                exit_code=1,
            )
        (pair_id,) = pairs[0]
        (created_at,) = db.execute(
            "SELECT value FROM meta WHERE key = 'created_at'"
        ).fetchone() or (None,)
        sides = db.execute(
            """SELECT side, sha256, file_name, program_json FROM side
               WHERE pair_id = ? ORDER BY side DESC""",
            (pair_id,),
        ).fetchall()
        matches = db.execute(
            """SELECT id, old_fid, new_fid, old_rva, new_rva, old_name, new_name,
                      stage, similarity, confidence
               FROM function_match
               WHERE pair_id = ? AND kind = 'matched'
                 AND old_fid IS NOT NULL AND new_fid IS NOT NULL
               ORDER BY old_rva, new_rva, id""",
            (pair_id,),
        ).fetchall()
        blocks: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        for match_id, old, new, status in db.execute(
            """SELECT match_id, old_block, new_block, status FROM block_match
               WHERE old_block IS NOT NULL AND new_block IS NOT NULL
               ORDER BY match_id, old_block, new_block"""
        ):
            blocks[match_id].append((old, new, status))
        removed: dict[int, set[int]] = defaultdict(set)
        inserted: dict[int, set[int]] = defaultdict(set)
        for match_id, op, old_rva, new_rva in db.execute(
            "SELECT match_id, op, old_rva, new_rva FROM insn_edit"
        ):
            if op == "delete" and old_rva is not None:
                removed[match_id].add(old_rva)
            elif op == "insert" and new_rva is not None:
                inserted[match_id].add(new_rva)
    if not isinstance(created_at, str) or [row[0] for row in sides] != ["old", "new"]:
        raise _invalid(path, "missing session provenance")
    old, new = (_program(path, *row, cache_dir=cache_dir) for row in sides)
    names = binexport_names(old.file_name, new.file_name)
    stages = {stage: index for index, (stage, _) in enumerate(FUNCTION_ALGORITHMS, 1)}
    block_steps = {
        status: index for index, (status, _) in enumerate(BLOCK_ALGORITHMS, 1)
    }

    functions = []
    block_rows = []
    instruction_rows = []
    weighted_similarity = weighted_confidence = weight = 0.0
    block_id = 0
    for function_id, (
        match_id,
        old_fid,
        new_fid,
        old_rva,
        new_rva,
        old_label,
        new_label,
        stage,
        similarity,
        confidence,
    ) in enumerate(matches, 1):
        old.check_function(old_fid, old_rva, old_label)
        new.check_function(new_fid, new_rva, new_label)
        mapped: dict[int, int] = {}
        matched_instructions = 0
        for old_block, new_block, status in blocks.get(match_id, ()):
            old.check_block(old_block, old_fid)
            new.check_block(new_block, new_fid)
            mapped[old_block] = new_block
            block_id += 1
            block_rows.append(
                (
                    block_id,
                    function_id,
                    old.image_base + old.blocks[old_block][1],
                    new.image_base + new.blocks[new_block][1],
                    block_steps.get(status, block_steps["modified"]),
                    0,
                )
            )
            pairs_in_block = list(
                zip(
                    (
                        rva
                        for rva in old.instructions.get(old_block, ())
                        if rva not in removed[match_id]
                    ),
                    (
                        rva
                        for rva in new.instructions.get(new_block, ())
                        if rva not in inserted[match_id]
                    ),
                    strict=False,
                )
            )
            matched_instructions += len(pairs_in_block)
            instruction_rows += [
                (block_id, old.image_base + left, new.image_base + right)
                for left, right in pairs_in_block
            ]
        edges = sum(
            mapped[target] in new.successors.get(mapped[source], ())
            for source in mapped
            for target in old.successors.get(source, ())
            if target in mapped
        )
        old_entry, old_name, old_size, _ = old.functions[old_fid]
        new_entry, new_name, new_size, _ = new.functions[new_fid]
        size = old_size + new_size
        similarity = float(similarity or 0.0)
        confidence = float(confidence or 0.0)
        weighted_similarity += similarity * size
        weighted_confidence += confidence * size
        weight += size
        functions.append(
            (
                function_id,
                old.image_base + old_entry,
                old_name,
                new.image_base + new_entry,
                new_name,
                similarity,
                confidence,
                0,
                stages.get(stage, stages["assignment"]),
                0,
                0,
                len(mapped),
                edges,
                matched_instructions,
            )
        )
    totals = old.counts[4] + new.counts[4]
    similarity = weighted_similarity / totals if totals else 0.0
    confidence = weighted_confidence / weight if weight else 0.0
    created = _bindiff_date(created_at, path)

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(
            dir=target.parent, prefix=".patchlens-report-"
        ) as scratch:
            staged = Path(scratch) / "results.BinDiff"
            with closing(sqlite3.connect(staged)) as out:
                out.executescript(_SCHEMA)
                out.executemany(
                    "INSERT INTO functionalgorithm VALUES (?, ?)",
                    enumerate((name for _, name in FUNCTION_ALGORITHMS), 1),
                )
                out.executemany(
                    "INSERT INTO basicblockalgorithm VALUES (?, ?)",
                    enumerate((name for _, name in BLOCK_ALGORITHMS), 1),
                )
                out.executemany(
                    "INSERT INTO file VALUES (?,?,?,?,?,0,?,?,0,?,0,?,0)",
                    [
                        (
                            index,
                            name,
                            program.file_name,
                            program.sha256,
                            *program.counts,
                        )
                        for index, (name, program) in enumerate(
                            zip(names, (old, new), strict=True), 1
                        )
                    ],
                )
                out.execute(
                    "INSERT INTO metadata VALUES (?, 1, 2, ?, ?, ?, ?, ?)",
                    (
                        VERSION,
                        f"PatchLens {_core.version()} export of {path.name}",
                        created,
                        created,
                        similarity,
                        confidence,
                    ),
                )
                out.executemany(
                    "INSERT INTO function VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    functions,
                )
                out.executemany(
                    "INSERT INTO basicblock VALUES (?, ?, ?, ?, ?, ?)", block_rows
                )
                out.executemany(
                    "INSERT INTO instruction VALUES (?, ?, ?)", instruction_rows
                )
                out.commit()
            staged.replace(target)
    except (OSError, sqlite3.Error) as error:
        raise PatchLensError(
            f"Could not write report {target}: {error}", exit_code=10
        ) from error
    return target


def _program(
    session: Path,
    side: str,
    sha256: str,
    file_name: str,
    program_json: str,
    *,
    cache_dir: Path,
) -> _Program:
    try:
        image_base = json.loads(program_json)["image_base"]
    except (ValueError, TypeError, KeyError) as error:
        raise _invalid(session, f"invalid {side} program metadata") from error
    if type(image_base) is not int or image_base < 0:
        raise _invalid(session, f"invalid {side} image base")
    if not re.fullmatch("[0-9a-f]{64}", sha256):
        raise _invalid(session, f"invalid {side} file hash")
    source = cache_dir.expanduser().resolve() / "plx" / sha256[:2] / f"{sha256}.plx"
    if not source.is_file():
        raise PatchLensError(
            f"The BinDiff export reads the cached {side} analysis export, "
            f"which is missing: {source}. Run the comparison again with the same "
            "cache directory.",
            exit_code=2,
        )
    try:
        with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)) as plx:
            if plx.execute("SELECT sha256 FROM program").fetchall() != [(sha256,)]:
                raise _stale(side)
            functions = {
                fid: (rva, demangled or name or "", size, name)
                for fid, rva, name, demangled, size in plx.execute(
                    "SELECT id, entry_rva, name, demangled, n_insns FROM function"
                )
            }
            blocks = {
                block: (fid, rva)
                for block, fid, rva in plx.execute(
                    "SELECT id, function_id, start_rva FROM block"
                )
            }
            instructions: dict[int, list[int]] = defaultdict(list)
            for block, rva in plx.execute(
                "SELECT block_id, rva FROM insn ORDER BY block_id, idx"
            ):
                instructions[block].append(rva)
            successors: dict[int, set[int]] = defaultdict(set)
            for source_block, target_block in plx.execute(
                "SELECT src_block, dst_block FROM edge"
            ):
                successors[source_block].add(target_block)
            (calls,) = plx.execute(
                "SELECT count(*) FROM call WHERE callee_id IS NOT NULL"
            ).fetchone()
    except sqlite3.Error as error:
        raise PatchLensError(
            f"Cannot read the {side} analysis export {source}: {error}", exit_code=2
        ) from error
    counts = (
        len(functions),
        calls,
        len(blocks),
        sum(len(targets) for targets in successors.values()),
        sum(len(rows) for rows in instructions.values()),
    )
    return _Program(
        side,
        file_name,
        sha256,
        image_base,
        functions,
        blocks,
        {block: tuple(rows) for block, rows in instructions.items()},
        {block: frozenset(targets) for block, targets in successors.items()},
        counts,
    )


def _bindiff_date(value: str, session: Path) -> str:
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise _invalid(session, "invalid creation time") from error
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
