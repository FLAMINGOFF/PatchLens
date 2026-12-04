use plx::{Block, Call, FuncId, FunctionInfo};

use super::*;

fn detail(id: i64, rows: &[(&str, &str)]) -> FunctionDetail {
    let n_insns = i64::try_from(rows.len()).unwrap();
    FunctionDetail {
        function: FunctionInfo {
            id: FuncId(id),
            entry_rva: 0,
            name: None,
            name_source: "inferred".into(),
            demangled: None,
            size: n_insns,
            n_blocks: 1,
            n_insns,
            flags: 0,
        },
        chunks: Vec::new(),
        blocks: vec![Block {
            id,
            function_id: FuncId(id),
            start_rva: 0,
            end_rva: n_insns,
            n_insns,
            flags: 0,
        }],
        instructions: rows
            .iter()
            .enumerate()
            .map(|(index, &(mnemonic, operands))| {
                let rva = i64::try_from(index).unwrap();
                Instruction {
                    block_id: id,
                    idx: rva,
                    rva,
                    bytes: vec![0],
                    mnemonic: mnemonic.into(),
                    operands: operands.into(),
                    norm: format!("{mnemonic} {operands}"),
                }
            })
            .collect(),
        edges: Vec::new(),
        calls: Vec::new(),
        references: Vec::new(),
        ir_summary: None,
        tags: Vec::new(),
    }
}

fn bind_callee(caller: &mut FunctionDetail, at: usize, callee: &FunctionDetail) {
    let insn = &mut caller.instructions[at];
    insn.norm = format!("{} fn:{}", insn.mnemonic, callee.function.id.0);
    caller.calls.push(Call {
        caller_id: caller.function.id,
        site_index: 0,
        site_rva: insn.rva,
        callee_id: Some(callee.function.id),
        callee_ext: None,
        kind: "direct".into(),
    });
}

#[test]
fn replays_the_resolved_leaf_and_preserves_a_changed_operand() {
    let leaf = detail(
        2,
        &[
            ("XOR", "EDI, 0x10000"),
            ("LEA", "EAX, [ RDI + RDI*0x2 ]"),
            ("RET", ""),
        ],
    );
    let mut before = detail(1, &[("CALL", "0x123"), ("AND", "EAX, 0x7fff"), ("RET", "")]);
    bind_callee(&mut before, 0, &leaf);
    let mut after = detail(
        3,
        &[
            ("XOR", "edi, 0x10000"),
            ("LEA", "EAX, [RDI + RDI*0x2]"),
            ("AND", "EAX, 0x7fff"),
            ("RET", ""),
        ],
    );
    assert!(equivalent_after_inlining("x86_64", &before, &leaf, &after));
    // The normalized form may intentionally hide low-signal wide constants.
    after.instructions[0].norm = "xor edi imm".into();
    after.instructions[0].operands = "edi, 0x20000".into();
    assert!(!equivalent_after_inlining("x86_64", &before, &leaf, &after));
    after.instructions[0].operands = "edi, 0x10000".into();
    after.instructions[2].operands = "eax, 0x3fff".into();
    assert!(!equivalent_after_inlining("x86_64", &before, &leaf, &after));
}

#[test]
fn strips_only_balanced_supported_call_frames() {
    let leaf = detail(
        2,
        &[
            ("xor", "ecx, 0x29"),
            ("lea", "eax, [rcx + rcx*2]"),
            ("ret", ""),
        ],
    );
    let after = detail(
        3,
        &[
            ("xor", "ECX, 0x29"),
            ("lea", "eax, [rcx + rcx*2]"),
            ("and", "eax, 0x7fff"),
            ("ret", ""),
        ],
    );
    for (enter, exit) in [
        (("sub", "rsp, 0x28"), ("add", "rsp, 0x28")),
        (("push", "rax"), ("pop", "rcx")),
    ] {
        let mut before = detail(
            1,
            &[
                enter,
                ("call", "0x123"),
                ("and", "eax, 0x7fff"),
                exit,
                ("ret", ""),
            ],
        );
        bind_callee(&mut before, 1, &leaf);
        assert!(equivalent_after_inlining("x86_64", &before, &leaf, &after));
        before.instructions[3].operands = "rsp, 0x30".into();
        assert!(!equivalent_after_inlining("x86_64", &before, &leaf, &after));
    }
}

#[test]
fn allows_only_aarch64_local_temporary_reallocation() {
    let leaf = detail(
        2,
        &[
            ("mov", "w8, #0x29"),
            ("eor", "w8, w0, w8"),
            ("add", "w0, w8, w8, LSL #0x1"),
            ("ret", ""),
        ],
    );
    let mut before = detail(
        1,
        &[
            ("stp", "x29, x30, [sp, #-0x10]!"),
            ("mov", "x29, sp"),
            ("bl", "0x123"),
            ("and", "w0, w0, #0x7fff"),
            ("ldp", "x29, x30, [sp], #0x10"),
            ("ret", ""),
        ],
    );
    bind_callee(&mut before, 2, &leaf);
    let mut after = detail(
        3,
        &[
            ("mov", "w8, #0x29"),
            ("eor", "w8, w0, w8"),
            ("add", "w8, w8, w8, LSL #0x1"),
            ("and", "w0, w8, #0x7fff"),
            ("ret", ""),
        ],
    );
    assert!(equivalent_after_inlining("aarch64", &before, &leaf, &after));
    after.instructions[2].operands = "w8, w8, w8, LSR #0x1".into();
    assert!(!equivalent_after_inlining(
        "aarch64", &before, &leaf, &after
    ));
    after.instructions[2].operands = "w8, w8, w8, LSL #0x1".into();
    after.instructions[1].operands = "w8, w1, w8".into();
    assert!(!equivalent_after_inlining(
        "aarch64", &before, &leaf, &after
    ));
}

#[test]
fn refuses_unproven_calls_and_memory_operations() {
    let mut leaf = detail(2, &[("mov", "eax, edi"), ("ret", "")]);
    let mut before = detail(1, &[("call", "0x123"), ("ret", "")]);
    let mut after = detail(3, &[("mov", "eax, edi"), ("ret", "")]);
    bind_callee(&mut before, 0, &leaf);
    assert!(equivalent_after_inlining("x86_64", &before, &leaf, &after));
    before.instructions[0].norm = "call fn:3".into();
    assert!(!equivalent_after_inlining("x86_64", &before, &leaf, &after));
    before.instructions[0].norm = "call fn:2".into();
    leaf.instructions[0].operands = "eax, [rdi]".into();
    after.instructions[0].operands = "eax, [rdi]".into();
    assert!(!equivalent_after_inlining("x86_64", &before, &leaf, &after));
}
