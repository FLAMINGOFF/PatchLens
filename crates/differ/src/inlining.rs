//! Recompare a local leaf expanded into its confirmed call site.

use plx::{FunctionDetail, Instruction};

/// Recognize a straight-line register-only expansion. Raw instruction edits
/// remain available to callers. Unsupported shapes keep their normal diff.
pub fn equivalent_after_inlining(
    arch: &str,
    before: &FunctionDetail,
    body: &FunctionDetail,
    after: &FunctionDetail,
) -> bool {
    let [call] = before.calls.as_slice() else {
        return false;
    };
    if call.caller_id != before.function.id
        || call.callee_id != Some(body.function.id)
        || call.callee_ext.is_some()
        || call.kind != "direct"
        || !body.calls.is_empty()
        || !after.calls.is_empty()
    {
        return false;
    }

    let (Some(caller), Some(leaf), Some(inlined)) = (linear(before), linear(body), linear(after))
    else {
        return false;
    };
    if leaf.is_empty() {
        return false;
    }
    let caller = match arch {
        "x86_64" => x86_frame(caller),
        "aarch64" => arm_frame(caller),
        _ => return false,
    };
    let Some(site) = caller.iter().position(|insn| insn.rva == call.site_rva) else {
        return false;
    };
    let mnemonic = caller[site].mnemonic.to_ascii_lowercase();
    let mut normalized = caller[site].norm.split_whitespace().skip(1);
    let target = format!("fn:{}", body.function.id.0);
    if !matches!(
        (arch, mnemonic.as_str()),
        ("x86_64", "call" | "callq") | ("aarch64", "bl")
    ) || normalized.next() != Some(target.as_str())
        || normalized.next().is_some()
        || caller.len() - 1 + leaf.len() != inlined.len()
    {
        return false;
    }
    let expanded = caller[..site].iter().chain(leaf).chain(&caller[site + 1..]);
    if arch == "x86_64" {
        expanded.zip(inlined).all(|(old, new)| {
            x86_operation(old).is_some_and(|signature| Some(signature) == x86_operation(new))
        })
    } else {
        arm_equivalent(expanded.zip(inlined))
    }
}

fn linear(function: &FunctionDetail) -> Option<&[Instruction]> {
    let [block] = function.blocks.as_slice() else {
        return None;
    };
    if !function.edges.is_empty()
        || function
            .references
            .iter()
            .any(|reference| reference.kind != "const")
    {
        return None;
    }
    let (ret, body) = function.instructions.split_last()?;
    if ret.mnemonic.eq_ignore_ascii_case("ret")
        && ret.operands.trim().is_empty()
        && function
            .instructions
            .iter()
            .enumerate()
            .all(|(index, insn)| {
                insn.block_id == block.id && usize::try_from(insn.idx) == Ok(index)
            })
    {
        Some(body)
    } else {
        None
    }
}

fn compact(operands: &str) -> String {
    operands
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn is_instruction(instruction: &Instruction, mnemonic: &str, operands: &str) -> bool {
    instruction.mnemonic.eq_ignore_ascii_case(mnemonic)
        && compact(&instruction.operands) == operands
}

fn immediate(value: &str) -> Option<i128> {
    let (negative, value) = value
        .strip_prefix('-')
        .map_or((false, value), |value| (true, value));
    let number = if let Some(hex) = value.strip_prefix("0x") {
        i128::from_str_radix(hex, 16).ok()?
    } else {
        value.parse::<i128>().ok()?
    };
    (number >= 0).then(|| if negative { -number } else { number })
}

fn x86_frame(caller: &[Instruction]) -> &[Instruction] {
    let [first, work @ .., last] = caller else {
        return caller;
    };
    if is_instruction(first, "push", "rax") && is_instruction(last, "pop", "rcx") {
        // A one-slot call alignment shim using caller-saved scratch registers.
        return work;
    }
    let reserved = compact(&first.operands);
    if first.mnemonic.eq_ignore_ascii_case("sub")
        && reserved
            .strip_prefix("rsp,")
            .and_then(immediate)
            .is_some_and(|bytes| bytes > 0 && bytes % 8 == 0)
        && is_instruction(last, "add", &reserved)
    {
        return work;
    }
    caller
}

fn arm_frame(caller: &[Instruction]) -> &[Instruction] {
    if let [store, frame, work @ .., restore] = caller
        && is_instruction(store, "stp", "x29,x30,[sp,#-0x10]!")
        && is_instruction(frame, "mov", "x29,sp")
        && is_instruction(restore, "ldp", "x29,x30,[sp],#0x10")
    {
        return work;
    }
    caller
}

fn x86_register(operand: &str) -> bool {
    matches!(
        operand,
        "rax"
            | "eax"
            | "rbx"
            | "ebx"
            | "rcx"
            | "ecx"
            | "rdx"
            | "edx"
            | "rsi"
            | "esi"
            | "rdi"
            | "edi"
    ) || operand.strip_prefix('r').is_some_and(|register| {
        register
            .strip_suffix('d')
            .unwrap_or(register)
            .parse::<u8>()
            .is_ok_and(|index| (8..=15).contains(&index))
    })
}

fn x86_address(operand: &str) -> bool {
    let Some(address) = operand
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
    else {
        return false;
    };
    let mut register = false;
    for token in address.split(['+', '-', '*']) {
        if x86_register(token) {
            register = true;
        } else if immediate(token).is_none() {
            return false;
        }
    }
    register
}

fn x86_operation(insn: &Instruction) -> Option<(String, String)> {
    let mnemonic = insn.mnemonic.to_ascii_lowercase();
    let operands = compact(&insn.operands);
    let (destination, source) = operands.split_once(',')?;
    if !x86_register(destination) {
        return None;
    }
    let supported = match mnemonic.as_str() {
        "lea" => x86_address(source),
        "mov" | "xor" | "and" | "or" | "add" | "sub" | "imul" => {
            x86_register(source) || immediate(source).is_some()
        }
        _ => false,
    };
    supported.then_some((mnemonic, operands))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Definition {
    operation: usize,
    width: u8,
}

#[derive(Debug, Eq, PartialEq)]
enum Operand {
    Input(usize, u8),
    Value(Definition, u8),
    Immediate(i128),
    Shift(&'static str, i128),
}

#[derive(Debug, Eq, PartialEq)]
struct ArmOperation {
    mnemonic: String,
    width: u8,
    operands: Vec<Operand>,
}

#[derive(Default)]
struct ArmTrace {
    // x0–x17 are caller-saved. Reserved and callee-saved registers are excluded.
    registers: [Option<Definition>; 18],
}

fn arm_register(value: &str) -> Option<(usize, u8)> {
    let (width, index) = if let Some(index) = value.strip_prefix('w') {
        (32, index)
    } else {
        (64, value.strip_prefix('x')?)
    };
    let index = index.parse::<usize>().ok()?;
    (index < 18).then_some((index, width))
}

impl ArmTrace {
    fn read(&self, value: &str, width: u8) -> Option<Operand> {
        if let Some(value) = value.strip_prefix('#') {
            return immediate(value).map(Operand::Immediate);
        }
        let (register, actual_width) = arm_register(value)?;
        if actual_width != width {
            return None;
        }
        Some(match self.registers[register] {
            Some(definition) => Operand::Value(definition, width),
            None => Operand::Input(register, width),
        })
    }

    fn operation(&mut self, insn: &Instruction, operation: usize) -> Option<ArmOperation> {
        let mnemonic = insn.mnemonic.to_ascii_lowercase();
        let raw = compact(&insn.operands);
        let parts: Vec<_> = raw.split(',').collect();
        let (destination, width) = arm_register(parts[0])?;
        let operands = match (mnemonic.as_str(), parts.as_slice()) {
            ("mov", [_, value]) => vec![self.read(value, width)?],
            ("eor" | "and" | "orr" | "add" | "sub", [_, left, right, shift @ ..])
                if shift.len() <= 1 =>
            {
                arm_register(left)?;
                let mut operands = vec![self.read(left, width)?, self.read(right, width)?];
                if let [shift] = shift {
                    arm_register(right)?;
                    let (mode, amount) = shift.split_once('#')?;
                    let mode = match mode {
                        "lsl" => "lsl",
                        "lsr" => "lsr",
                        "asr" => "asr",
                        "ror" => "ror",
                        _ => return None,
                    };
                    operands.push(Operand::Shift(mode, immediate(amount)?));
                }
                operands
            }
            _ => return None,
        };
        self.registers[destination] = Some(Definition { operation, width });
        Some(ArmOperation {
            mnemonic,
            width,
            operands,
        })
    }
}

fn arm_equivalent<'a>(
    operations: impl Iterator<Item = (&'a Instruction, &'a Instruction)>,
) -> bool {
    let mut before = ArmTrace::default();
    let mut after = ArmTrace::default();
    for (index, (old, new)) in operations.enumerate() {
        let Some(old) = before.operation(old, index) else {
            return false;
        };
        if after.operation(new, index) != Some(old) {
            return false;
        }
    }
    before.registers[..2] == after.registers[..2]
}

#[cfg(test)]
mod tests;
