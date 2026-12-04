use std::hint::black_box;
use std::time::{Duration, Instant};

use differ::{CalleeMap, DiffConfig, diff_function};
use plx::{Block, Edge, FuncId, FunctionChunk, FunctionDetail, FunctionInfo, Instruction};

const BLOCKS: i64 = 2_000;
const STRIDE: i64 = 15;
const CHANGED_TRANSFERS: usize = ((BLOCKS - 2) / 16 + 1) as usize;

fn function(new: bool) -> FunctionDetail {
    let id = FuncId(if new { 2 } else { 1 });
    let start = if new { 0x20000 } else { 0x1000 };
    let block_id = |index| if new { 10_001 + index } else { 1 + index };
    let mut blocks = Vec::new();
    let mut instructions = Vec::new();
    let mut edges = Vec::new();
    for index in 0..BLOCKS {
        let rva = start + index * STRIDE;
        let block = block_id(index);
        let last = index + 1 == BLOCKS;
        let fallthrough = !last && new && index % 16 == 0;
        blocks.push(Block {
            id: block,
            function_id: id,
            start_rva: rva,
            end_rva: rva + if last { 11 } else { STRIDE },
            n_insns: 4,
            flags: 0,
        });
        let change = if new { 5 } else { 4 };
        let (transfer, destination, transfer_bytes) = if last {
            ("ret", String::new(), vec![0xc3])
        } else if fallthrough {
            ("nop", String::new(), vec![0x0f, 0x1f, 0x44, 0x00, 0x00])
        } else {
            ("jmp", format!("bb:{}", index + 1), vec![0xe9, 0, 0, 0, 0])
        };
        let mut load = vec![0xb8];
        load.extend_from_slice(&(index as u32).to_le_bytes());
        for (ordinal, (offset, mnemonic, operands, bytes)) in [
            (0, "mov", format!("eax 0x{index:x}"), load),
            (
                5,
                "add",
                format!("eax 0x{change:x}"),
                vec![0x83, 0xc0, change],
            ),
            (8, "xor", "eax ecx".to_owned(), vec![0x31, 0xc8]),
            (10, transfer, destination, transfer_bytes),
        ]
        .into_iter()
        .enumerate()
        {
            instructions.push(Instruction {
                block_id: block,
                idx: ordinal as i64,
                rva: rva + offset,
                bytes,
                mnemonic: mnemonic.to_owned(),
                norm: format!("{mnemonic} {operands}").trim_end().to_owned(),
                operands,
            });
        }
        if !last {
            // Break many typed propagation links so sparse assignment is exercised.
            let kind = if fallthrough { "fallthrough" } else { "jump" };
            edges.push(Edge {
                src_block: block,
                dst_block: block_id(index + 1),
                kind: kind.to_owned(),
                case_idx: -1,
            });
        }
    }
    FunctionDetail {
        function: FunctionInfo {
            id,
            entry_rva: start,
            name: None,
            name_source: "inferred".to_owned(),
            demangled: None,
            size: BLOCKS * STRIDE - 4,
            n_blocks: BLOCKS,
            n_insns: BLOCKS * 4,
            flags: 0,
        },
        chunks: vec![FunctionChunk {
            function_id: id,
            start_rva: start,
            end_rva: start + BLOCKS * STRIDE - 4,
        }],
        blocks,
        instructions,
        edges,
        calls: Vec::new(),
        references: Vec::new(),
        ir_summary: None,
        tags: Vec::new(),
    }
}

fn main() {
    let old = function(false);
    let new = function(true);
    let callees = CalleeMap::default();
    let config = DiffConfig::default();
    let start = Instant::now();
    let result = black_box(diff_function(
        black_box(&old),
        black_box(&new),
        &callees,
        &config,
    ));
    let elapsed = start.elapsed();

    assert!(result.changed);
    assert_eq!(result.summary.old_blocks, BLOCKS as usize);
    assert_eq!(result.summary.new_blocks, BLOCKS as usize);
    assert_eq!(result.summary.blocks_modified, BLOCKS as usize);
    assert_eq!(result.summary.blocks_added, 0);
    assert_eq!(result.summary.blocks_removed, 0);
    assert_eq!(
        result.summary.insns_changed,
        BLOCKS as usize + 2 * CHANGED_TRANSFERS
    );
    assert_eq!(result.summary.edges_changed, 2 * CHANGED_TRANSFERS);
    assert!(
        elapsed <= Duration::from_secs(1),
        "diff exceeded one second: {elapsed:?}"
    );
    println!(
        "Diffed 2,000 blocks with {} instruction edits and {} edge changes in {:.3} s",
        result.summary.insns_changed,
        result.summary.edges_changed,
        elapsed.as_secs_f64()
    );
}
