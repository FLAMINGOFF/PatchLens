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
fn reports_function_entry_outside_its_half_open_ranges() {
    let issues = validate_fixture("UPDATE function SET entry_rva = 10 WHERE id = 2;");
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::FunctionEntry {
                    function_id: 2,
                    entry: 10,
                    range: "chunk"
                },
                Issue::FunctionEntry {
                    function_id: 2,
                    entry: 10,
                    range: "block"
                }
            ]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_nested_chunk_overlaps_against_the_running_end() {
    let issues = validate_fixture(
        "INSERT INTO function_chunk VALUES (1, 1, 2), (1, 2, 3);
         UPDATE function SET size = 5 WHERE id = 1;",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::Overlap {
                    range: "chunk",
                    owner_id: 1,
                    start: 1,
                    previous_end: 3,
                    ..
                },
                Issue::Overlap {
                    range: "chunk",
                    owner_id: 1,
                    start: 2,
                    previous_end: 3,
                    ..
                }
            ]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_block_and_instruction_overlaps() {
    let issues = validate_fixture(
        "UPDATE block SET start_rva = 20 WHERE id = 4;
         UPDATE insn SET bytes = X'31c090' WHERE block_id = 1 AND idx = 0;",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::Overlap {
                    range: "block",
                    owner_id: 3,
                    start: 20,
                    previous_end: 21,
                    ..
                },
                Issue::Overlap {
                    range: "instruction",
                    owner_id: 1,
                    start: 2,
                    previous_end: 3,
                    ..
                }
            ]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_bad_local_relationships_without_dangling_sql_foreign_keys() {
    let issues = validate_fixture(
        "INSERT INTO edge (src_block, dst_block, kind) VALUES (3, 1, 'jump');
         UPDATE call SET site_rva = 17 WHERE caller_id = 3;
         INSERT INTO ref VALUES (1, 1, 1, 'const', '1'), (3, 1, 0, 'const', '1');
         INSERT INTO tag VALUES (1, 4, 'stack_cookie', NULL),
               (3, 999, 'stack_cookie', NULL), (3, NULL, 'thunk', NULL);",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::EdgeOwner {
                    src_block: 3,
                    dst_block: 1
                },
                Issue::CallSite {
                    caller_id: 3,
                    index: 0,
                    site: 17
                },
                Issue::ReferenceSite {
                    function_id: 1,
                    block_id: 1,
                    rva: 1
                },
                Issue::ReferenceSite {
                    function_id: 3,
                    block_id: 1,
                    rva: 0
                },
                Issue::TagBlock {
                    function_id: 1,
                    block_id: 4
                },
                Issue::TagBlock {
                    function_id: 3,
                    block_id: 999
                }
            ]
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_call_indices_out_of_address_order() {
    let issues = validate_fixture(
        "UPDATE call SET site_index = 1 WHERE caller_id = 3;
         INSERT INTO call (caller_id, site_index, site_rva, callee_id, kind)
           VALUES (3, 0, 21, 2, 'tail');",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::CallIndex {
                    caller_id: 3,
                    index: 1,
                    site: 16,
                    expected: 0
                },
                Issue::CallIndex {
                    caller_id: 3,
                    index: 0,
                    site: 21,
                    expected: 1
                }
            ]
        ),
        "{issues:?}"
    );
}

#[test]
fn checks_case_markers_for_known_edge_kinds() {
    let issues = validate_fixture(
        "UPDATE edge SET case_idx = 0 WHERE kind = 'fallthrough';
         INSERT INTO edge VALUES (3, 4, 'switch', -1), (3, 4, 'switch', 3),
                                 (3, 4, 'future_edge_kind', 7);",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::EdgeCase { src_block: 3, dst_block: 4, kind: fallthrough, case_idx: 0 },
                Issue::EdgeCase { src_block: 3, dst_block: 4, kind: switch, case_idx: -1 }
            ] if fallthrough == "fallthrough" && switch == "switch"
        ),
        "{issues:?}"
    );
}

#[test]
fn reports_invalid_ids_indices_and_storage_for_existing_rows() {
    let issues = validate_fixture(
        "INSERT INTO function (id, entry_rva, name_source, size, n_blocks, n_insns)
           VALUES (5, 32, 'inferred', 0, 0, 0);
         UPDATE insn SET idx = 9, bytes = 'x' WHERE block_id = 1 AND idx = 1;",
    );
    assert!(
        matches!(
            issues.as_slice(),
            [
                Issue::FunctionId { id: 5, entry: 32, expected: 4 },
                Issue::InstructionIndex { block_id: 1, index: 9, expected: 1 },
                Issue::InstructionBytes { block_id: 1, index: 9, storage_type }
            ] if storage_type == "text"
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
