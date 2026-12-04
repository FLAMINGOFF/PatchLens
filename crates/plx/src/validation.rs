use rusqlite::{Connection, Row};
use thiserror::Error;

/// A structural problem found in a PLX database.
#[derive(Debug, Error)]
pub enum Issue {
    #[error("could not complete PLX validation: {0}")]
    Database(#[source] rusqlite::Error),
    #[error(
        "foreign key {constraint} in {table} (rowid {rowid:?}) has no matching row in {parent}"
    )]
    ForeignKey {
        table: String,
        rowid: Option<i64>,
        parent: String,
        constraint: i64,
    },
    #[error("expected one program row, found {0}")]
    ProgramCount(i64),
    #[error("function {function_id} has an invalid chunk range [{start:#x}, {end:#x})")]
    InvalidChunk {
        function_id: i64,
        start: i64,
        end: i64,
    },
    #[error("function {function_id} entry {entry:#x} is not covered by its {range}s")]
    FunctionEntry {
        function_id: i64,
        entry: i64,
        range: &'static str,
    },
    #[error(
        "{range} range [{start:#x}, {end:#x}) in {owner_kind} {owner_id} overlaps a preceding range ending at {previous_end:#x}"
    )]
    Overlap {
        range: &'static str,
        owner_kind: &'static str,
        owner_id: i64,
        start: i64,
        end: i64,
        previous_end: i64,
    },
    #[error(
        "block {block_id} has invalid range [{start:#x}, {end:#x}) for the chunks of function {function_id}"
    )]
    BlockRange {
        block_id: i64,
        function_id: i64,
        start: i64,
        end: i64,
    },
    #[error(
        "instruction {index} at {rva:#x} with length {size} has an invalid byte range in block {block_id}"
    )]
    InstructionRange {
        block_id: i64,
        index: i64,
        rva: i64,
        size: i64,
    },
    #[error(
        "instruction {index} in block {block_id} stores bytes as {storage_type}, expected blob"
    )]
    InstructionBytes {
        block_id: i64,
        index: i64,
        storage_type: String,
    },
    #[error("function ID {id} at entry {entry:#x} is out of sequence, expected {expected}")]
    FunctionId { id: i64, entry: i64, expected: i64 },
    #[error(
        "instruction index {index} in block {block_id} is out of sequence, expected {expected}"
    )]
    InstructionIndex {
        block_id: i64,
        index: i64,
        expected: i64,
    },
    #[error("call {index} at {site:#x} does not identify an instruction of caller {caller_id}")]
    CallSite {
        caller_id: i64,
        index: i64,
        site: i64,
    },
    #[error(
        "call index {index} at {site:#x} in function {caller_id} is out of sequence, expected {expected}"
    )]
    CallIndex {
        caller_id: i64,
        index: i64,
        site: i64,
        expected: i64,
    },
    #[error(
        "reference at {rva:#x} is not an instruction in block {block_id} of function {function_id}"
    )]
    ReferenceSite {
        function_id: i64,
        block_id: i64,
        rva: i64,
    },
    #[error("edge from block {src_block} to block {dst_block} crosses function boundaries")]
    EdgeOwner { src_block: i64, dst_block: i64 },
    #[error(
        "{kind} edge from block {src_block} to block {dst_block} has invalid case index {case_idx}"
    )]
    EdgeCase {
        src_block: i64,
        dst_block: i64,
        kind: String,
        case_idx: i64,
    },
    #[error("tag for function {function_id} references block {block_id} outside that function")]
    TagBlock { function_id: i64, block_id: i64 },
    #[error("{table} {id} declares {field}={declared}, actual {field}={actual}")]
    CountMismatch {
        table: &'static str,
        id: i64,
        field: &'static str,
        declared: i64,
        actual: i64,
    },
}

pub(super) fn validate(connection: &Connection) -> Vec<Issue> {
    let mut issues = Vec::new();
    if let Err(error) = check_database(connection, &mut issues) {
        issues.push(Issue::Database(error));
    }
    issues
}

fn check_database(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    if !connection.is_autocommit() {
        return check_snapshot(connection, issues);
    }
    // Keep all checks on the same snapshot if a writer updates the file.
    let snapshot = connection.unchecked_transaction()?;
    check_snapshot(&snapshot, issues)?;
    snapshot.commit()
}

fn check_snapshot(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    let count = connection.query_row("SELECT COUNT(*) FROM program", [], |row| row.get(0))?;
    if count != 1 {
        issues.push(Issue::ProgramCount(count));
    }

    append_issues(
        connection,
        r#"SELECT "table", "rowid", parent, fkid FROM pragma_foreign_key_check
           ORDER BY "table", "rowid", parent, fkid"#,
        |row| {
            Ok(Issue::ForeignKey {
                table: row.get(0)?,
                rowid: row.get(1)?,
                parent: row.get(2)?,
                constraint: row.get(3)?,
            })
        },
        issues,
    )?;

    append_issues(
        connection,
        "SELECT function_id, start_rva, end_rva FROM function_chunk
         WHERE start_rva < 0 OR end_rva <= start_rva
         ORDER BY function_id, start_rva",
        |row| {
            Ok(Issue::InvalidChunk {
                function_id: row.get(0)?,
                start: row.get(1)?,
                end: row.get(2)?,
            })
        },
        issues,
    )?;

    append_issues(
        connection,
        "SELECT b.id, b.function_id, b.start_rva, b.end_rva FROM block AS b
         WHERE b.start_rva < 0 OR b.end_rva <= b.start_rva OR NOT EXISTS (
             SELECT 1 FROM function_chunk AS c
             WHERE c.function_id = b.function_id AND c.start_rva >= 0
               AND c.start_rva <= b.start_rva AND c.end_rva >= b.end_rva
         )
         ORDER BY b.id",
        |row| {
            Ok(Issue::BlockRange {
                block_id: row.get(0)?,
                function_id: row.get(1)?,
                start: row.get(2)?,
                end: row.get(3)?,
            })
        },
        issues,
    )?;

    append_issues(
        connection,
        "SELECT i.block_id, i.idx, i.rva, LENGTH(i.bytes) FROM insn AS i
         JOIN block AS b ON b.id = i.block_id
         WHERE i.rva < 0 OR i.rva < b.start_rva OR i.rva >= b.end_rva
            OR LENGTH(i.bytes) = 0 OR LENGTH(i.bytes) > b.end_rva - i.rva
         ORDER BY i.block_id, i.idx",
        |row| {
            Ok(Issue::InstructionRange {
                block_id: row.get(0)?,
                index: row.get(1)?,
                rva: row.get(2)?,
                size: row.get(3)?,
            })
        },
        issues,
    )?;

    check_entry_coverage(connection, issues)?;
    check_overlaps(connection, issues)?;
    check_ordinals(connection, issues)?;
    check_relations(connection, issues)?;
    check_counts(connection, issues)
}

fn append_issues(
    connection: &Connection,
    sql: &str,
    describe: impl FnMut(&Row<'_>) -> rusqlite::Result<Issue>,
    issues: &mut Vec<Issue>,
) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(sql)?;
    for issue in statement.query_map([], describe)? {
        issues.push(issue?);
    }
    Ok(())
}

fn check_entry_coverage(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    append_issues(
        connection,
        "SELECT f.id, f.entry_rva FROM function AS f
         WHERE f.entry_rva < 0 OR ((f.size > 0 OR EXISTS (
             SELECT 1 FROM function_chunk AS c WHERE c.function_id = f.id
         )) AND NOT EXISTS (
             SELECT 1 FROM function_chunk AS c WHERE c.function_id = f.id
               AND c.start_rva <= f.entry_rva AND f.entry_rva < c.end_rva
         ))
         ORDER BY f.id",
        |row| {
            Ok(Issue::FunctionEntry {
                function_id: row.get(0)?,
                entry: row.get(1)?,
                range: "chunk",
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT f.id, f.entry_rva FROM function AS f
         WHERE EXISTS (SELECT 1 FROM block WHERE function_id = f.id)
           AND NOT EXISTS (
             SELECT 1 FROM block AS b WHERE b.function_id = f.id
               AND b.start_rva <= f.entry_rva AND f.entry_rva < b.end_rva
           )
         ORDER BY f.id",
        |row| {
            Ok(Issue::FunctionEntry {
                function_id: row.get(0)?,
                entry: row.get(1)?,
                range: "block",
            })
        },
        issues,
    )
}

fn check_overlaps(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    // A running maximum catches overlaps with long ranges that contain shorter ones.
    let checks = [
        (
            "chunk",
            "function",
            "WITH ranges AS (
               SELECT function_id, start_rva, end_rva, MAX(end_rva) OVER (
                   PARTITION BY function_id ORDER BY start_rva
                   ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
               ) AS previous_end
               FROM function_chunk WHERE start_rva >= 0 AND end_rva > start_rva
             )
             SELECT function_id, start_rva, end_rva, previous_end FROM ranges
             WHERE start_rva < previous_end ORDER BY function_id, start_rva",
        ),
        (
            "block",
            "function",
            "WITH ranges AS (
               SELECT id, function_id, start_rva, end_rva, MAX(end_rva) OVER (
                   PARTITION BY function_id ORDER BY start_rva, id
                   ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
               ) AS previous_end
               FROM block WHERE start_rva >= 0 AND end_rva > start_rva
             )
             SELECT function_id, start_rva, end_rva, previous_end FROM ranges
             WHERE start_rva < previous_end ORDER BY function_id, start_rva, id",
        ),
        (
            "instruction",
            "block",
            "WITH ranges AS (
               SELECT block_id, idx, rva, rva + LENGTH(bytes) AS end_rva,
                   MAX(rva + LENGTH(bytes)) OVER (
                       PARTITION BY block_id ORDER BY rva, idx
                       ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                   ) AS previous_end
               FROM insn WHERE typeof(bytes) = 'blob' AND LENGTH(bytes) > 0
                 AND rva >= 0 AND rva <= 9223372036854775807 - LENGTH(bytes)
             )
             SELECT block_id, rva, end_rva, previous_end FROM ranges
             WHERE rva < previous_end ORDER BY block_id, rva, idx",
        ),
    ];
    for (range, owner_kind, sql) in checks {
        append_issues(
            connection,
            sql,
            |row| {
                Ok(Issue::Overlap {
                    range,
                    owner_kind,
                    owner_id: row.get(0)?,
                    start: row.get(1)?,
                    end: row.get(2)?,
                    previous_end: row.get(3)?,
                })
            },
            issues,
        )?;
    }
    Ok(())
}

fn check_ordinals(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    append_issues(
        connection,
        "SELECT id, entry_rva, expected FROM (
             SELECT id, entry_rva, ROW_NUMBER() OVER (ORDER BY entry_rva) AS expected
             FROM function
         ) WHERE id != expected ORDER BY entry_rva",
        |row| {
            Ok(Issue::FunctionId {
                id: row.get(0)?,
                entry: row.get(1)?,
                expected: row.get(2)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT block_id, idx, expected FROM (
             SELECT block_id, idx, ROW_NUMBER() OVER (PARTITION BY block_id ORDER BY idx) - 1 AS expected
             FROM insn
         ) WHERE idx != expected ORDER BY block_id, idx",
        |row| {
            Ok(Issue::InstructionIndex {
                block_id: row.get(0)?,
                index: row.get(1)?,
                expected: row.get(2)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT caller_id, site_index, site_rva, expected FROM (
             SELECT caller_id, site_index, site_rva, ROW_NUMBER() OVER (
                 PARTITION BY caller_id ORDER BY site_rva, site_index
             ) - 1 AS expected FROM call
         ) WHERE site_index != expected ORDER BY caller_id, site_rva, site_index",
        |row| {
            Ok(Issue::CallIndex {
                caller_id: row.get(0)?,
                index: row.get(1)?,
                site: row.get(2)?,
                expected: row.get(3)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT block_id, idx, typeof(bytes) FROM insn
         WHERE typeof(bytes) != 'blob' ORDER BY block_id, idx",
        |row| {
            Ok(Issue::InstructionBytes {
                block_id: row.get(0)?,
                index: row.get(1)?,
                storage_type: row.get(2)?,
            })
        },
        issues,
    )
}

fn check_relations(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    append_issues(
        connection,
        "SELECT e.src_block, e.dst_block FROM edge AS e
         JOIN block AS src ON src.id = e.src_block
         JOIN block AS dst ON dst.id = e.dst_block
         WHERE src.function_id != dst.function_id
         ORDER BY e.src_block, e.dst_block, e.kind, e.case_idx",
        |row| {
            Ok(Issue::EdgeOwner {
                src_block: row.get(0)?,
                dst_block: row.get(1)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT src_block, dst_block, kind, case_idx FROM edge
         WHERE (kind = 'switch' AND case_idx < 0)
            OR (kind IN ('fallthrough', 'true', 'false', 'jump') AND case_idx != -1)
         ORDER BY src_block, dst_block, kind, case_idx",
        |row| {
            Ok(Issue::EdgeCase {
                src_block: row.get(0)?,
                dst_block: row.get(1)?,
                kind: row.get(2)?,
                case_idx: row.get(3)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT c.caller_id, c.site_index, c.site_rva FROM call AS c WHERE NOT EXISTS (
             SELECT 1 FROM block AS b JOIN insn AS i ON i.block_id = b.id
             WHERE b.function_id = c.caller_id AND b.start_rva <= c.site_rva
               AND c.site_rva < b.end_rva AND i.rva = c.site_rva
           ) ORDER BY c.caller_id, c.site_index",
        |row| {
            Ok(Issue::CallSite {
                caller_id: row.get(0)?,
                index: row.get(1)?,
                site: row.get(2)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT r.function_id, r.block_id, r.insn_rva FROM ref AS r
         JOIN block AS b ON b.id = r.block_id
         WHERE r.function_id != b.function_id OR NOT EXISTS (
             SELECT 1 FROM insn AS i WHERE i.block_id = b.id AND i.rva = r.insn_rva
         )
         ORDER BY r.function_id, r.block_id, r.insn_rva, r.kind, r.value",
        |row| {
            Ok(Issue::ReferenceSite {
                function_id: row.get(0)?,
                block_id: row.get(1)?,
                rva: row.get(2)?,
            })
        },
        issues,
    )?;
    append_issues(
        connection,
        "SELECT t.function_id, t.block_id FROM tag AS t
         LEFT JOIN block AS b ON b.id = t.block_id
         WHERE t.block_id IS NOT NULL AND (b.id IS NULL OR b.function_id != t.function_id)
         ORDER BY t.function_id, t.block_id, t.tag, t.detail",
        |row| {
            Ok(Issue::TagBlock {
                function_id: row.get(0)?,
                block_id: row.get(1)?,
            })
        },
        issues,
    )
}

fn check_counts(connection: &Connection, issues: &mut Vec<Issue>) -> rusqlite::Result<()> {
    let mut functions = connection.prepare(
        "SELECT f.id, f.n_blocks, f.n_insns, f.size,
               (SELECT COUNT(*) FROM block WHERE function_id = f.id),
               (SELECT COUNT(*) FROM block AS b JOIN insn AS i ON i.block_id = b.id
                WHERE b.function_id = f.id),
               (SELECT COALESCE(SUM(end_rva - start_rva), 0) FROM function_chunk
                WHERE function_id = f.id)
         FROM function AS f ORDER BY f.id",
    )?;
    let mut rows = functions.query([])?;
    while let Some(row) = rows.next()? {
        for (column, field) in ["n_blocks", "n_insns", "size"].into_iter().enumerate() {
            add_count_issue(
                issues,
                "function",
                row.get(0)?,
                field,
                row.get(column + 1)?,
                row.get(column + 4)?,
            );
        }
    }

    let mut blocks = connection.prepare(
        "SELECT b.id, b.n_insns, (SELECT COUNT(*) FROM insn WHERE block_id = b.id)
         FROM block AS b ORDER BY b.id",
    )?;
    let mut rows = blocks.query([])?;
    while let Some(row) = rows.next()? {
        add_count_issue(
            issues,
            "block",
            row.get(0)?,
            "n_insns",
            row.get(1)?,
            row.get(2)?,
        );
    }
    Ok(())
}

fn add_count_issue(
    issues: &mut Vec<Issue>,
    table: &'static str,
    id: i64,
    field: &'static str,
    declared: i64,
    actual: i64,
) {
    if declared != actual {
        issues.push(Issue::CountMismatch {
            table,
            id,
            field,
            declared,
            actual,
        });
    }
}
