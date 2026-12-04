use std::{
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};

use plx::Plx;
use rusqlite::Connection;

const SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");
const FUNCTION_COUNT: usize = 30_000;
const READ_BUDGET: Duration = Duration::from_secs(3);

fn generate(path: &Path) -> rusqlite::Result<()> {
    let function_count = i64::try_from(FUNCTION_COUNT).expect("function count fits SQLite INTEGER");
    let mut connection = Connection::open(path)?;
    connection.execute_batch(SCHEMA)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    let transaction = connection.transaction()?;
    transaction.execute(
        "INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian,
                              image_base, symbol_source)
         VALUES (?, 'generated.so', ?, 'elf', 'x86_64', 64, 'le', 0, 'none')",
        ("0".repeat(64), function_count * 16 + 11),
    )?;
    transaction.execute(
        "WITH RECURSIVE ids(id) AS (
             VALUES (1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?
         )
         INSERT INTO function (id, entry_rva, name, name_source, size, n_blocks, n_insns)
         SELECT id, id * 16, printf('synthetic_%d', id), 'inferred', 11, 2, 3 FROM ids",
        [function_count],
    )?;
    transaction.execute_batch(
        "INSERT INTO function_chunk
         SELECT id, entry_rva, entry_rva + 11 FROM function;
         INSERT INTO block
         SELECT 2 * id - 1, id, entry_rva, entry_rva + 10, 2, 1 FROM function
         UNION ALL SELECT 2 * id, id, entry_rva + 10, entry_rva + 11, 1, 2 FROM function;
         INSERT INTO insn
         SELECT 2 * id - 1, 0, entry_rva, X'b801000000', 'mov', 'eax, 1', 'mov eax 0x1'
         FROM function
         UNION ALL
         SELECT 2 * id - 1, 1, entry_rva + 5, X'e806000000', 'call',
                printf('0x%x', 16 * (id + 1)), printf('call fn:%d', id + 1)
         FROM function WHERE id < (SELECT MAX(id) FROM function)
         UNION ALL
         SELECT 2 * id - 1, 1, entry_rva + 5, X'0f1f440000', 'nop', '', 'nop'
         FROM function WHERE id = (SELECT MAX(id) FROM function)
         UNION ALL
         SELECT 2 * id, 0, entry_rva + 10, X'c3', 'ret', '', 'ret' FROM function;
         INSERT INTO edge (src_block, dst_block, kind)
         SELECT 2 * id - 1, 2 * id, 'fallthrough' FROM function;
         INSERT INTO call (caller_id, site_index, site_rva, callee_id, kind)
         SELECT id, 0, entry_rva + 5, id + 1, 'direct' FROM function
         WHERE id < (SELECT MAX(id) FROM function);
         INSERT INTO ref
         SELECT id, 2 * id - 1, entry_rva, 'const', '0x1' FROM function;
         INSERT INTO ir_summary
         SELECT id, 'pcode', '{\"COPY\":1}' FROM function;
         INSERT INTO tag
         SELECT id, NULL, 'synthetic', NULL FROM function WHERE id % 4 = 0;",
    )?;
    transaction.commit()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = tempfile::tempdir()?;
    let path = scratch.path().join("read-30k.plx");
    generate(&path)?;

    let start = Instant::now();
    let plx = Plx::open(&path)?;
    let (function_count, graph_nodes, call_count, block_count, instruction_count) = plx
        .with_snapshot(|reader| {
            black_box(reader.program()?);
            let functions = reader.functions()?;
            let graph = reader.call_graph()?;
            let details = reader.all_details()?;
            assert_eq!(details.len(), functions.len());
            let mut blocks = 0;
            let mut instructions = 0;
            for (function, detail) in functions.iter().zip(details) {
                assert_eq!(detail.function, *function);
                blocks += detail.blocks.len();
                instructions += detail.instructions.len();
                black_box(detail);
            }
            Ok((
                functions.len(),
                graph.function_ids.len(),
                graph.calls.len(),
                blocks,
                instructions,
            ))
        })?;
    let elapsed = start.elapsed();

    assert_eq!(function_count, FUNCTION_COUNT);
    assert_eq!(graph_nodes, FUNCTION_COUNT);
    assert_eq!(call_count, FUNCTION_COUNT - 1);
    assert_eq!(block_count, 2 * FUNCTION_COUNT);
    assert_eq!(instruction_count, 3 * FUNCTION_COUNT);
    println!(
        "Read {function_count} functions, {block_count} blocks, {instruction_count} instructions and {call_count} calls in {:.3} s",
        elapsed.as_secs_f64()
    );
    if !cfg!(debug_assertions) {
        assert!(
            elapsed <= READ_BUDGET,
            "PLX read budget exceeded: {elapsed:?}"
        );
    }
    Ok(())
}
