use std::path::Path;
use std::time::{Duration, Instant};

use pldb::match_and_diff;
use plx::Plx;
use rusqlite::{Connection, OpenFlags};

#[path = "../../plx/benches/support/synthetic_30k.rs"]
mod synthetic_30k;

use synthetic_30k::{FUNCTION_COUNT, generate};

const WRITE_BUDGET: Duration = Duration::from_secs(90);
const CHANGED_FUNCTIONS: usize = FUNCTION_COUNT / 4;
const BRANCHING_FUNCTIONS: usize = FUNCTION_COUNT / 8;

fn build_input(path: &Path, new: bool) -> rusqlite::Result<()> {
    generate(path)?;
    let mut db = Connection::open(path)?;
    db.pragma_update(None, "foreign_keys", true)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "INSERT INTO meta (key, value) VALUES
             ('schema_version', '1'), ('backend', 'synthetic'), ('backend_version', '1'),
             ('analysis_options', '{}'), ('patchlens_version', '0.1.0'),
             ('created_at', '2000-01-01T00:00:00Z');
         UPDATE function SET name_source = 'dwarf';",
    )?;
    let (name, digest) = if new {
        ("generated-new.so", "1".repeat(64))
    } else {
        ("generated-old.so", "0".repeat(64))
    };
    tx.execute(
        "UPDATE program SET file_name = ?, sha256 = ?, symbol_source = 'dwarf'",
        (name, digest),
    )?;
    if new {
        tx.execute_batch(
            "UPDATE insn SET bytes = X'b802000000', operands = 'eax, 2', norm = 'mov eax 0x2'
             WHERE idx = 0 AND block_id IN (SELECT 2 * id - 1 FROM function WHERE id % 8 = 0);

             CREATE TEMP TABLE branch_changes AS
             SELECT id AS function_id, entry_rva, 2 * id - 1 AS entry_block,
                    2 * (SELECT COUNT(*) FROM function) + id AS middle_block,
                    2 * id AS exit_block
             FROM function WHERE id % 8 = 4;

             INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags)
             SELECT middle_block, function_id, entry_rva + 5, entry_rva + 10, 1, 0
             FROM branch_changes;
             UPDATE block SET end_rva = start_rva + 5
             WHERE id IN (SELECT entry_block FROM branch_changes);
             UPDATE insn SET block_id = b.middle_block, idx = 0
             FROM branch_changes AS b WHERE insn.block_id = b.entry_block AND insn.idx = 1;
             UPDATE insn SET bytes = X'83f800', mnemonic = 'cmp', operands = 'eax, 0',
                             norm = 'cmp eax 0x0'
             WHERE idx = 0 AND block_id IN (SELECT entry_block FROM branch_changes);
             INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm)
             SELECT entry_block, 1, entry_rva + 3, X'7405', 'jz',
                    printf('0x%x', entry_rva + 10), 'jz bb:2'
             FROM branch_changes;

             DELETE FROM edge WHERE src_block IN (SELECT entry_block FROM branch_changes);
             INSERT INTO edge (src_block, dst_block, kind)
             SELECT entry_block, exit_block, 'true' FROM branch_changes
             UNION ALL SELECT entry_block, middle_block, 'false' FROM branch_changes
             UNION ALL SELECT middle_block, exit_block, 'fallthrough' FROM branch_changes;
             UPDATE function SET n_blocks = 3, n_insns = 4
             WHERE id IN (SELECT function_id FROM branch_changes);
             UPDATE ref SET value = CASE WHEN function_id % 8 = 4 THEN '0x0' ELSE '0x2' END
             WHERE kind = 'const' AND function_id % 4 = 0;
             UPDATE ir_summary SET op_hist = '{\"CBRANCH\":1,\"INT_EQUAL\":1}'
             WHERE function_id IN (SELECT function_id FROM branch_changes);",
        )?;
    }
    tx.commit()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = tempfile::tempdir()?;
    let old = scratch.path().join("old.plx");
    let new = scratch.path().join("new.plx");
    let out = scratch.path().join("session.pldb");
    build_input(&old, false)?;
    build_input(&new, true)?;
    for path in [&old, &new] {
        let issues = Plx::open(path)?.validate();
        assert!(
            issues.is_empty(),
            "invalid input {}: {issues:?}",
            path.display()
        );
    }

    let start = Instant::now();
    let summary = match_and_diff(&old, &new, &out, "{}")?;
    let elapsed = start.elapsed();

    let db = Connection::open_with_flags(&out, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let count = |sql| db.query_row(sql, [], |row| row.get::<_, i64>(0));
    let changed = i64::try_from(CHANGED_FUNCTIONS)?;
    assert_eq!(count("SELECT COUNT(*) FROM pair")?, 1);
    assert_eq!(count("SELECT COUNT(*) FROM side")?, 2);
    assert_eq!(
        count("SELECT COUNT(*) FROM function_match WHERE kind = 'matched'")?,
        i64::try_from(FUNCTION_COUNT)?
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM function_match WHERE changed = 1")?,
        changed
    );
    assert_eq!(count("SELECT COUNT(*) FROM function_view")?, changed);
    assert!(count("SELECT COUNT(*) FROM edge_change")? >= i64::try_from(BRANCHING_FUNCTIONS)?);
    assert!(count("SELECT COUNT(*) FROM insn_edit")? >= changed);
    assert_eq!(count("SELECT COUNT(*) FROM pragma_foreign_key_check")?, 0);
    let integrity: String = db.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    println!(
        "Wrote {FUNCTION_COUNT} function pairs and {CHANGED_FUNCTIONS} changed views ({BRANCHING_FUNCTIONS} branching changes) in {:.3} s",
        elapsed.as_secs_f64()
    );
    println!(
        "PLDB stages in seconds: features {:.3}, matching {:.3}, diff {:.3}, write {:.3}",
        summary.features_seconds,
        summary.matching_seconds,
        summary.diff_seconds,
        summary.write_seconds
    );
    assert!(
        elapsed <= WRITE_BUDGET,
        "PLDB write budget exceeded: {elapsed:?}"
    );
    Ok(())
}
