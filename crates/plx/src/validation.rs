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
    // Keep all checks on the same snapshot if a writer updates the file.
    let snapshot = connection.unchecked_transaction()?;
    let count = snapshot.query_row("SELECT COUNT(*) FROM program", [], |row| row.get(0))?;
    if count != 1 {
        issues.push(Issue::ProgramCount(count));
    }

    append_issues(
        &snapshot,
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
        &snapshot,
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
        &snapshot,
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
        &snapshot,
        "SELECT i.block_id, i.idx, i.rva, LENGTH(i.bytes) FROM insn AS i
         JOIN block AS b ON b.id = i.block_id
         WHERE i.rva < b.start_rva OR i.rva >= b.end_rva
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

    check_counts(&snapshot, issues)?;
    snapshot.commit()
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
