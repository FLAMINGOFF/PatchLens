use std::path::PathBuf;

use plx::{Issue, Plx, PlxError};
use rusqlite::Connection;
use tempfile::{TempDir, tempdir};

const SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");
const FIXTURE: &str = include_str!("../../../testdata/fixtures/plx/minimal.sql");

fn fixture(mutation: &str) -> (TempDir, PathBuf) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fixture.plx");
    let connection = Connection::open(&path).unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(FIXTURE).unwrap();
    connection.execute_batch(mutation).unwrap();
    (dir, path)
}

fn validate_fixture(mutation: &str) -> Vec<Issue> {
    let (_dir, path) = fixture(mutation);
    Plx::open(&path).unwrap().validate()
}

#[test]
fn validates_the_three_function_fixture() {
    let issues = validate_fixture("");
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn reports_dangling_foreign_keys_in_tables_without_rowids() {
    let issues = validate_fixture(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO edge (src_block, dst_block, kind) VALUES (4, 999, 'jump');",
    );
    assert!(
        matches!(issues.as_slice(), [Issue::ForeignKey { table, rowid: None, parent, .. }]
            if table == "edge" && parent == "block"),
        "{issues:?}"
    );
}

#[test]
fn reports_blocks_extending_past_their_function_chunks() {
    let issues = validate_fixture("UPDATE block SET end_rva = end_rva + 1 WHERE id = 1;");
    assert!(
        matches!(
            issues.as_slice(),
            [Issue::BlockRange {
                block_id: 1,
                function_id: 1,
                start: 0,
                end: 4,
            }]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_instructions_extending_past_their_blocks() {
    let issues =
        validate_fixture("UPDATE insn SET bytes = X'0000' WHERE block_id = 1 AND idx = 1;");
    assert!(
        matches!(
            issues.as_slice(),
            [Issue::InstructionRange {
                block_id: 1,
                index: 1,
                rva: 2,
                size: 2,
            }]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_count_and_size_mismatches() {
    let issues = validate_fixture(
        "UPDATE function SET n_blocks = 2, n_insns = 3, size = 4 WHERE id = 1;
         UPDATE block SET n_insns = 3 WHERE id = 1;",
    );
    let messages: Vec<_> = issues.iter().map(ToString::to_string).collect();
    assert_eq!(
        messages,
        [
            "function 1 declares n_blocks=2, actual n_blocks=1",
            "function 1 declares n_insns=3, actual n_insns=2",
            "function 1 declares size=4, actual size=3",
            "block 1 declares n_insns=3, actual n_insns=2",
        ]
    );
}

#[test]
fn reports_a_missing_program_row() {
    let issues = validate_fixture("DELETE FROM program;");
    assert!(
        matches!(issues.as_slice(), [Issue::ProgramCount(0)]),
        "{issues:?}"
    );
}

#[test]
fn rejects_unknown_schema_versions() {
    let (_dir, path) = fixture("PRAGMA user_version = 2;");
    let result = Plx::open(&path);
    assert!(matches!(
        result,
        Err(PlxError::UnsupportedSchemaVersion {
            found: 2,
            expected: 1,
        })
    ));
}

#[test]
fn reports_query_errors_when_required_schema_is_missing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("missing-schema.plx");
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 1)
        .unwrap();

    let issues = Plx::open(&path).unwrap().validate();
    assert!(
        matches!(issues.as_slice(), [Issue::Database(_)]),
        "{issues:?}"
    );
}

#[test]
fn opening_a_missing_path_never_creates_a_database() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("missing.plx");

    assert!(matches!(Plx::open(&path), Err(PlxError::Database(_))));
    assert!(!path.exists());
}
