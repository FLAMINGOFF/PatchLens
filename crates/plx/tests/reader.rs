use std::path::Path;

use plx::{
    Block, Call, CallGraph, Edge, FuncId, FunctionChunk, FunctionDetail, FunctionInfo, Instruction,
    IrSummary, Issue, Plx, Program, PseudocodeLine, Reference, Tag,
};
use proptest::prelude::*;
use rusqlite::{Connection, params};

const SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");
const MINIMAL: &str = include_str!("../../../testdata/fixtures/plx/minimal.sql");

#[derive(Debug)]
struct FunctionShape {
    name: Option<String>,
    // A chunk contains blocks, and a block contains instruction immediates.
    chunks: Vec<Vec<Vec<u8>>>,
    call_mode: u8,
    annotate: bool,
    summarize: bool,
}

fn function_shape() -> impl Strategy<Value = FunctionShape> {
    let block = prop::collection::vec(0u8..16, 1..=4);
    let chunk = prop::collection::vec(block, 1..=3);
    (
        prop::option::of("[a-z][a-z0-9]{0,8}"),
        prop::collection::vec(chunk, 1..=3),
        0u8..4,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(name, chunks, call_mode, annotate, summarize)| FunctionShape {
                name,
                chunks,
                call_mode,
                annotate,
                summarize,
            },
        )
}

fn entry(function: FuncId) -> i64 {
    function.0 * 0x1000
}

fn call_for(id: FuncId, count: i64, mode: u8) -> Option<Call> {
    let (callee_id, callee_ext, kind) = match mode {
        1 => (Some(FuncId(id.0 % count + 1)), None, "direct"),
        2 => (None, Some("fixture!local_helper".to_owned()), "import"),
        3 => (None, None, "indirect"),
        _ => return None,
    };
    Some(Call {
        caller_id: id,
        site_index: 0,
        site_rva: entry(id),
        callee_id,
        callee_ext,
        kind: kind.to_owned(),
    })
}

fn make_instruction(
    block_id: i64,
    idx: i64,
    rva: i64,
    value: u8,
    call: Option<&Call>,
) -> Instruction {
    let (bytes, mnemonic, operands, norm) = match call.filter(|call| call.site_rva == rva) {
        Some(call) => match (call.callee_id, call.callee_ext.as_deref()) {
            (Some(target), _) => {
                let displacement = i32::try_from(entry(target) - (rva + 5)).unwrap();
                let mut bytes = vec![0xe8];
                bytes.extend(displacement.to_le_bytes());
                (
                    bytes,
                    "call",
                    format!("{:#x}", entry(target)),
                    format!("call fn:{}", target.0),
                )
            }
            (_, Some(target)) => (
                vec![0xff, 0x15, 0, 0, 0, 0],
                "call",
                "qword ptr [rip]".to_owned(),
                format!("call imp:{target}"),
            ),
            _ => (
                vec![0xff, 0xd0],
                "call",
                "rax".to_owned(),
                "call rax".to_owned(),
            ),
        },
        None => (
            vec![0xb8, value, 0, 0, 0],
            "mov",
            format!("eax, {value:#x}"),
            format!("mov eax {value:#x}"),
        ),
    };
    Instruction {
        block_id,
        idx,
        rva,
        bytes,
        mnemonic: mnemonic.to_owned(),
        operands,
        norm,
    }
}

fn function_detail(id: FuncId, count: i64, shape: FunctionShape) -> FunctionDetail {
    let mut chunks = Vec::new();
    let mut blocks = Vec::new();
    let mut instructions = Vec::new();
    let call = call_for(id, count, shape.call_mode);
    for (chunk_index, chunk) in shape.chunks.into_iter().enumerate() {
        let start = entry(id) + chunk_index as i64 * 0x100;
        let mut rva = start;
        for block in chunk {
            // IDs run in the opposite direction from addresses within a function.
            let block_id = id.0 * 100 - blocks.len() as i64;
            let start_rva = rva;
            let n_insns = block.len() as i64;
            for (index, value) in block.into_iter().enumerate() {
                let instruction =
                    make_instruction(block_id, index as i64, rva, value, call.as_ref());
                rva += instruction.bytes.len() as i64;
                instructions.push(instruction);
            }
            blocks.push(Block {
                id: block_id,
                function_id: id,
                start_rva,
                end_rva: rva,
                n_insns,
                flags: i64::from(start_rva == entry(id)),
            });
        }
        chunks.push(FunctionChunk {
            function_id: id,
            start_rva: start,
            end_rva: rva,
        });
    }

    let mut edges: Vec<_> = blocks
        .windows(2)
        .map(|pair| Edge {
            src_block: pair[0].id,
            dst_block: pair[1].id,
            kind: if pair[0].end_rva == pair[1].start_rva {
                "fallthrough"
            } else {
                "jump"
            }
            .to_owned(),
            case_idx: -1,
        })
        .collect();
    edges.sort_by_key(|edge| (edge.src_block, edge.dst_block));
    let first_block = blocks[0].id;
    let (references, tags) = if shape.annotate {
        (
            [("const", "0x2"), ("const", "0x8"), ("string", "specimen")]
                .map(|(kind, value)| Reference {
                    function_id: id,
                    block_id: first_block,
                    insn_rva: entry(id),
                    kind: kind.to_owned(),
                    value: value.to_owned(),
                })
                .to_vec(),
            vec![
                Tag {
                    function_id: id,
                    block_id: None,
                    tag: "synthetic".to_owned(),
                    detail: None,
                },
                Tag {
                    function_id: id,
                    block_id: Some(first_block),
                    tag: "sample block".to_owned(),
                    detail: Some(format!("function {}", id.0)),
                },
            ],
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let ir_summary = shape.summarize.then(|| IrSummary {
        function_id: id,
        ir_kind: "pcode".to_owned(),
        op_hist: format!("{{\"COPY\":{}}}", instructions.len()),
    });
    FunctionDetail {
        function: FunctionInfo {
            id,
            entry_rva: entry(id),
            demangled: shape.name.as_ref().map(|name| format!("fixture::{name}()")),
            name: shape.name,
            name_source: "inferred".to_owned(),
            size: chunks
                .iter()
                .map(|chunk| chunk.end_rva - chunk.start_rva)
                .sum(),
            n_blocks: blocks.len() as i64,
            n_insns: instructions.len() as i64,
            flags: if chunks.len() > 1 { 32 } else { 0 },
        },
        chunks,
        blocks,
        instructions,
        edges,
        calls: call.into_iter().collect(),
        references,
        ir_summary,
        tags,
    }
}

fn write_generated(
    path: &Path,
    program: &Program,
    details: &[FunctionDetail],
) -> rusqlite::Result<()> {
    let mut connection = Connection::open(path)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(SCHEMA)?;
    transaction.execute(
        "INSERT INTO program VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            program.sha256,
            program.file_name,
            program.file_size,
            program.format,
            program.arch,
            program.bits,
            program.endian,
            program.image_base,
            program.compiler,
            program.symbol_source,
            program.debug_id,
            program.version_info
        ],
    )?;
    for detail in details.iter().rev() {
        let row = &detail.function;
        transaction.execute(
            "INSERT INTO function VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                row.id.0,
                row.entry_rva,
                row.name,
                row.name_source,
                row.demangled,
                row.size,
                row.n_blocks,
                row.n_insns,
                row.flags
            ],
        )?;
    }
    for detail in details.iter().rev() {
        for row in detail.chunks.iter().rev() {
            transaction.execute(
                "INSERT INTO function_chunk VALUES (?, ?, ?)",
                params![row.function_id.0, row.start_rva, row.end_rva],
            )?;
        }
        for row in detail.blocks.iter().rev() {
            transaction.execute(
                "INSERT INTO block VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    row.id,
                    row.function_id.0,
                    row.start_rva,
                    row.end_rva,
                    row.n_insns,
                    row.flags
                ],
            )?;
        }
        for row in detail.instructions.iter().rev() {
            transaction.execute(
                "INSERT INTO insn VALUES (?, ?, ?, ?, ?, ?, ?)",
                params![
                    row.block_id,
                    row.idx,
                    row.rva,
                    row.bytes,
                    row.mnemonic,
                    row.operands,
                    row.norm
                ],
            )?;
        }
        for row in detail.edges.iter().rev() {
            transaction.execute(
                "INSERT INTO edge VALUES (?, ?, ?, ?)",
                params![row.src_block, row.dst_block, row.kind, row.case_idx],
            )?;
        }
        for row in detail.calls.iter().rev() {
            transaction.execute(
                "INSERT INTO call VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    row.caller_id.0,
                    row.site_index,
                    row.site_rva,
                    row.callee_id.map(|target| target.0),
                    row.callee_ext,
                    row.kind
                ],
            )?;
        }
        for row in detail.references.iter().rev() {
            transaction.execute(
                "INSERT INTO ref VALUES (?, ?, ?, ?, ?)",
                params![
                    row.function_id.0,
                    row.block_id,
                    row.insn_rva,
                    row.kind,
                    row.value
                ],
            )?;
        }
        if let Some(row) = &detail.ir_summary {
            transaction.execute(
                "INSERT INTO ir_summary VALUES (?, ?, ?)",
                params![row.function_id.0, row.ir_kind, row.op_hist],
            )?;
        }
        for row in detail.tags.iter().rev() {
            transaction.execute(
                "INSERT INTO tag VALUES (?, ?, ?, ?)",
                params![row.function_id.0, row.block_id, row.tag, row.detail],
            )?;
        }
    }
    transaction.commit()
}

proptest! {
    #[test]
    fn generated_plx_round_trips(
        shapes in prop::collection::vec(function_shape(), 1..=6),
        image_base in 0i64..0x10_0000,
        optional_metadata in any::<bool>(),
    ) {
        let program = Program {
            sha256: "a".repeat(64),
            file_name: "generated.so".to_owned(),
            file_size: 0x10000,
            format: "elf".to_owned(),
            arch: "x86_64".to_owned(),
            bits: 64,
            endian: "le".to_owned(),
            image_base,
            compiler: optional_metadata.then(|| "fixture compiler".to_owned()),
            symbol_source: if optional_metadata { "dwarf" } else { "none" }.to_owned(),
            debug_id: optional_metadata.then(|| "1f2a".to_owned()),
            version_info: optional_metadata.then(|| "1.0".to_owned()),
        };
        let count = shapes.len() as i64;
        let expected: Vec<_> = shapes.into_iter().enumerate()
            .map(|(i, shape)| function_detail(FuncId(i as i64 + 1), count, shape)).collect();
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("generated.plx");
        write_generated(&path, &program, &expected).unwrap();

        let read = Plx::open(&path).unwrap();
        let issues = read.validate();
        prop_assert!(issues.is_empty(), "{issues:?}");
        let functions: Vec<_> = expected.iter().map(|detail| detail.function.clone()).collect();
        let graph = CallGraph {
            function_ids: functions.iter().map(|function| function.id).collect(),
            calls: expected.iter().flat_map(|detail| detail.calls.iter().cloned()).collect(),
        };
        prop_assert_eq!(read.program().unwrap(), program);
        prop_assert_eq!(read.functions().unwrap(), functions);
        prop_assert_eq!(read.call_graph().unwrap(), graph);
        let bulk = read.all_details().unwrap();
        prop_assert_eq!(&bulk, &expected);
        let selection: Vec<_> = expected.iter().rev()
            .filter(|detail| detail.function.id.0 % 2 == 1)
            .map(|detail| detail.function.id)
            .chain([FuncId(1), FuncId(99)])
            .collect();
        let selected: Vec<_> = expected.iter()
            .filter(|detail| detail.function.id.0 % 2 == 1)
            .cloned()
            .collect();
        prop_assert_eq!(read.details_for_ids(&selection).unwrap(), selected);
        for detail in expected {
            prop_assert_eq!(read.detail(detail.function.id).unwrap(), detail);
        }
    }
}

fn write_minimal_fixture(path: &Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(MINIMAL).unwrap();
    connection
}

#[test]
fn reads_the_handwritten_three_function_fixture() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("minimal.plx");
    drop(write_minimal_fixture(&path));

    let plx = Plx::open(&path).unwrap();
    assert_eq!(plx.program().unwrap().file_name, "minimal.bin");
    let detail = plx.detail(FuncId(3)).unwrap();
    assert_eq!(detail.function.name.as_deref(), Some("call_return_one"));
    assert_eq!(detail.blocks.len(), 2);
    assert_eq!(detail.instructions.len(), 2);
    assert_eq!(detail.calls, plx.call_graph().unwrap().calls);
    assert_eq!(detail.calls[0].callee_id, Some(FuncId(2)));
    assert!(detail.references.is_empty());
    assert!(detail.tags.is_empty());
    assert!(detail.ir_summary.is_none());
    let bulk = plx.all_details().unwrap();
    assert_eq!(bulk.len(), 3);
    assert_eq!(bulk[2], detail);
    assert!(plx.details_for_ids(&[]).unwrap().is_empty());
    assert_eq!(plx.details_for_ids(&[FuncId(3)]).unwrap(), [detail]);
}

#[test]
fn sparse_reads_cross_batch_boundaries_and_keep_entry_order() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("sparse.plx");
    let writer = write_minimal_fixture(&path);
    writer
        .execute_batch(
            "INSERT INTO function VALUES (2048, 12, 'sample', 'inferred', NULL, 1, 1, 1, 0);
             INSERT INTO function_chunk VALUES (2048, 12, 13);
             INSERT INTO block VALUES (5, 2048, 12, 13, 1, 3);
             INSERT INTO insn VALUES (5, 0, 12, X'c3', 'ret', '', 'ret');
             INSERT INTO ref VALUES (2, 2, 4, 'const', '0x1'),
                                    (2, 2, 4, 'func_ptr', '0xc');
             INSERT INTO pseudocode VALUES (1, 'timeout', NULL), (2048, 'ok', X'01');
             INSERT INTO ast_node VALUES (2048, 0, NULL, 'token', 'return', 1, 12, 12);",
        )
        .unwrap();
    let plx = Plx::open(&path).unwrap();
    let ids: Vec<_> = (0..=520).rev().chain([2048, 3, 2, 1]).map(FuncId).collect();
    assert_eq!(
        plx.details_for_ids(&ids).unwrap(),
        plx.all_details().unwrap()
    );
    assert_eq!(
        plx.details_for_ids(&ids)
            .unwrap()
            .into_iter()
            .map(|detail| detail.function.id)
            .collect::<Vec<_>>(),
        [FuncId(1), FuncId(2), FuncId(2048), FuncId(3)]
    );
    assert_eq!(
        plx.pseudocode_for_ids(&ids).unwrap(),
        plx.pseudocode().unwrap()
    );
    assert_eq!(
        plx.pseudocode_lines_for_ids(&ids).unwrap(),
        plx.pseudocode_lines().unwrap()
    );
    assert_eq!(
        plx.function_pointer_refs().unwrap(),
        [Reference {
            function_id: FuncId(2),
            block_id: 2,
            insn_rva: 4,
            kind: "func_ptr".to_owned(),
            value: "0xc".to_owned(),
        }]
    );
}

#[test]
fn reads_only_unique_valid_addressed_ast_leaves_with_pseudocode() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("minimal.plx");
    let writer = write_minimal_fixture(&path);
    writer
        .execute_batch(
            "INSERT INTO pseudocode VALUES (1, 'ok', X'01'), (2, 'timeout', NULL), (3, 'ok', NULL);
             INSERT INTO ast_node VALUES
              (1, 1, NULL, 'group', NULL, 1, 0, 2),
              (1, 5, 1, 'token', NULL, 1, 2, 2),
              (1, 3, 1, 'token', NULL, 1, 0, 0),
              (1, 4, 1, 'token', NULL, 1, 2, 2),
              (1, 6, 1, 'token', NULL, 2, 0, 1),
              (1, 7, 1, 'token', NULL, NULL, 0, 0),
              (1, 8, 1, 'token', NULL, 1, 1, NULL),
              (1, 9, 1, 'token', NULL, 0, 0, 0),
              (1, 10, 1, 'token', NULL, 1, 2, 1),
              (1, 11, 1, 'token', NULL, 1, -1, 1),
              (1, 12, 1, 'token', NULL, 'invalid', 0, 0),
              (2, 5, NULL, 'group', NULL, 1, 4, 9),
              (2, 6, 5, 'token', NULL, 1, 4, 9),
              (3, 1, NULL, 'token', NULL, 1, 16, 21);",
        )
        .unwrap();
    let plx = Plx::open(&path).unwrap();
    let lines = plx.pseudocode_lines().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[&FuncId(1)],
        [
            PseudocodeLine {
                line: 1,
                min_rva: 0,
                max_rva: 0,
            },
            PseudocodeLine {
                line: 1,
                min_rva: 2,
                max_rva: 2,
            },
            PseudocodeLine {
                line: 2,
                min_rva: 0,
                max_rva: 1,
            },
        ],
    );
    let selected = plx
        .pseudocode_for_ids(&[FuncId(2), FuncId(2), FuncId(99)])
        .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[&FuncId(2)].status, "timeout");
    assert!(plx.pseudocode_for_ids(&[]).unwrap().is_empty());
    assert!(
        plx.pseudocode_lines_for_ids(&[FuncId(2), FuncId(3)])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        plx.pseudocode_lines_for_ids(&[FuncId(3), FuncId(1)])
            .unwrap(),
        lines
    );

    writer.execute_batch("DROP TABLE ast_node").unwrap();
    assert!(plx.pseudocode_lines().unwrap().is_empty());
    assert!(
        plx.pseudocode_lines_for_ids(&[FuncId(1)])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn snapshot_reads_and_validates_the_same_data_as_direct_calls() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("minimal.plx");
    drop(write_minimal_fixture(&path));
    let plx = Plx::open(&path).unwrap();

    let (program, functions, graph, detail) = plx
        .with_snapshot(|reader| {
            assert!(reader.validate().is_empty());
            Ok((
                reader.program()?,
                reader.functions()?,
                reader.call_graph()?,
                reader.detail(FuncId(3))?,
            ))
        })
        .unwrap();

    assert_eq!(program, plx.program().unwrap());
    assert_eq!(functions, plx.functions().unwrap());
    assert_eq!(graph, plx.call_graph().unwrap());
    assert_eq!(detail, plx.detail(FuncId(3)).unwrap());
    assert!(plx.validate().is_empty());

    let missing = plx.with_snapshot(|reader| reader.detail(FuncId(99)));
    assert!(missing.is_err());
    assert_eq!(
        plx.with_snapshot(|reader| reader.program()).unwrap(),
        program
    );
}

#[test]
fn snapshot_retains_previous_rows_when_a_wal_writer_commits() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("wal.plx");
    let mut writer = write_minimal_fixture(&path);
    let journal_mode: String = writer
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal_mode, "wal");
    let plx = Plx::open(&path).unwrap();

    plx.with_snapshot(|reader| {
        // The first read establishes the snapshot before a separate connection writes.
        let before = reader.detail(FuncId(3))?;
        let bulk_before = reader.all_details()?;
        assert_eq!(before.function.name.as_deref(), Some("call_return_one"));
        let transaction = writer.transaction()?;
        transaction.execute(
            "UPDATE function SET name = 'renamed', n_insns = 3 WHERE id = 3",
            [],
        )?;
        transaction.commit()?;

        assert_eq!(reader.detail(FuncId(3))?, before);
        assert_eq!(reader.all_details()?, bulk_before);
        assert_eq!(reader.details_for_ids(&[FuncId(3)])?, [before]);
        assert!(reader.validate().is_empty());
        Ok(())
    })
    .unwrap();

    let after = plx.detail(FuncId(3)).unwrap();
    assert_eq!(after.function.name.as_deref(), Some("renamed"));
    assert_eq!(plx.all_details().unwrap()[2], after);
    let issues = plx.validate();
    assert!(
        issues.iter().any(|issue| matches!(
            issue,
            Issue::CountMismatch {
                table: "function",
                id: 3,
                field: "n_insns",
                declared: 3,
                actual: 2,
            }
        )),
        "{issues:?}"
    );
}
