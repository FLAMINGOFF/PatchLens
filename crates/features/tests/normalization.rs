use std::collections::BTreeMap;

use features::{MissingStackSlot, Operand, normalize_insn, normalized_hash};

fn render(instructions: &[(&str, &[Operand<'_>])], stack_slots: &[i64]) -> String {
    instructions
        .iter()
        .map(|(mnemonic, operands)| normalize_insn(mnemonic, operands, stack_slots).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn x86_64_normalization() {
    use Operand::*;

    let instructions = render(
        &[
            (
                "MOV",
                &[Register("RAX"), Text(" QWORD PTR [ RBX + RCX*4 ] ")],
            ),
            ("MOV", &[Register("EAX"), Stack(-16)]),
            ("CMP", &[Register("EAX"), Immediate(-32)]),
            ("CMP", &[Register("EAX"), Immediate(0xffff)]),
            ("CMP", &[Register("RAX"), Immediate(0x10000)]),
            ("CALL", &[Function(17)]),
            ("CALL", &[Import("fixture.dll!ReadRecord")]),
            ("LEA", &[Register("RDX"), String("hello")]),
            ("MOV", &[Register("RAX"), Global("GlobalCount")]),
            ("MOV", &[Register("RAX"), Global("Global Count%")]),
            ("MOV", &[Register("EAX"), Global("")]),
            ("JNE", &[Block(3)]),
            ("JMP", &[Target]),
            ("RET", &[]),
        ],
        &[-40, -16, 0, 16],
    );

    insta::assert_snapshot!(instructions, @r"
    mov rax qwordptr[rbx+rcx*4]
    mov eax var1
    cmp eax -0x20
    cmp eax 0xffff
    cmp rax imm
    call fn:17
    call imp:fixture.dll!ReadRecord
    lea rdx str:9555e8555c62dcfd
    mov rax g:GlobalCount
    mov rax g:Global%20Count%25
    mov eax g
    jne bb:3
    jmp target
    ret
    ");
}

#[test]
fn aarch64_normalization() {
    use Operand::*;

    let instructions = render(
        &[
            ("LDR", &[Register("X0"), Stack(-24)]),
            ("ADD", &[Register("X9"), Register("X9"), Immediate(16)]),
            (
                "LDP",
                &[Register("X29"), Register("X30"), Text("[ SP, #16 ]!")],
            ),
            ("ADRP", &[Register("X1"), Global("global_count")]),
            ("LDR", &[Register("X3"), String("hello")]),
            ("STR", &[Register("X2"), Stack(16)]),
            ("BL", &[Function(9)]),
            ("BL", &[Import("libfixture.so!read record%")]),
            ("CBNZ", &[Register("W2"), Block(2)]),
            ("BLR", &[Register("X8")]),
            ("B", &[Target]),
            ("CMP", &[Register("X0"), Immediate(i64::MIN)]),
            ("MOV", &[Register("W1"), Immediate(0)]),
        ],
        &[-24, -8, 16],
    );

    insta::assert_snapshot!(instructions, @r"
    ldr x0 var0
    add x9 x9 0x10
    ldp x29 x30 [sp,#16]!
    adrp x1 g:global_count
    ldr x3 str:9555e8555c62dcfd
    str x2 var2
    bl fn:9
    bl imp:libfixture.so!read%20record%25
    cbnz w2 bb:2
    blr x8
    b target
    cmp x0 imm
    mov w1 0x0
    ");
}

#[test]
fn missing_stack_slot_is_an_error() {
    assert_eq!(
        normalize_insn("ldr", &[Operand::Stack(-16)], &[-8, 0]),
        Err(MissingStackSlot(-16)),
    );
}

#[test]
fn normalized_hash_uses_symbol_names_instead_of_numeric_function_ids() {
    let old = BTreeMap::from([(3, String::from("lookup_record"))]);
    let new = BTreeMap::from([(10, String::from("lookup_record"))]);
    let changed = BTreeMap::from([(10, String::from("insert_record"))]);
    let old_instructions = ["call fn:3", "call fn:5", "ret"];
    let new_instructions = ["call fn:10", "call fn:21", "ret"];

    assert_eq!(
        normalized_hash(&old_instructions, &old),
        normalized_hash(&new_instructions, &new),
    );
    assert_ne!(
        normalized_hash(&old_instructions, &old),
        normalized_hash(&new_instructions, &changed),
    );
    assert_eq!(
        normalized_hash(&["call fn:72"], &BTreeMap::from([(72, String::new())])),
        normalized_hash(&["call fn"], &BTreeMap::new()),
    );
}

#[test]
fn normalized_hash_preserves_order_and_replaces_only_whole_function_tokens() {
    let symbols = BTreeMap::from([(1, String::from("helper")), (2, String::from("helper"))]);
    assert_ne!(
        normalized_hash(&["mov rax [fn:1]", "ret"], &symbols),
        normalized_hash(&["mov rax [fn:2]", "ret"], &symbols),
    );
    assert_ne!(
        normalized_hash(&["call fn:1", "ret"], &symbols),
        normalized_hash(&["ret", "call fn:1"], &symbols),
    );
    assert_ne!(
        normalized_hash(&["call fn:1", "ret"], &symbols),
        normalized_hash(&["call fn:1 ret"], &symbols),
    );
}
