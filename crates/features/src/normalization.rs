use std::collections::BTreeMap;
use std::fmt::{self, Write};

use xxhash_rust::xxh3::{Xxh3, xxh3_64};

/// A decoded operand whose address-dependent meaning has already been resolved.
#[derive(Debug, Clone, Copy)]
pub enum Operand<'a> {
    Register(&'a str),
    Immediate(i64),
    Stack(i64),
    Function(i64),
    Import(&'a str),
    String(&'a str),
    Global(&'a str),
    Block(i64),
    Target,
    Text(&'a str),
}

#[derive(Debug, PartialEq, Eq)]
pub struct MissingStackSlot(pub i64);

impl fmt::Display for MissingStackSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "stack offset {} has no function-local slot",
            self.0
        )
    }
}

impl std::error::Error for MissingStackSlot {}

/// Render one instruction as space-separated PLX tokens.
///
/// `stack_slots` contains the distinct signed offsets used by the function,
/// in increasing order.
pub fn normalize_insn(
    mnemonic: &str,
    operands: &[Operand<'_>],
    stack_slots: &[i64],
) -> Result<String, MissingStackSlot> {
    let mut normalized = clean_text(mnemonic);
    for operand in operands {
        let token = match *operand {
            Operand::Register(name) | Operand::Text(name) => clean_text(name),
            Operand::Immediate(value) => immediate(value),
            Operand::Stack(offset) => {
                let slot = stack_slots
                    .binary_search(&offset)
                    .map_err(|_| MissingStackSlot(offset))?;
                format!("var{slot}")
            }
            Operand::Function(id) => format!("fn:{id}"),
            Operand::Import(name) => named_token("imp:", name),
            Operand::String(value) => format!("str:{:016x}", xxh3_64(value.as_bytes())),
            Operand::Global("") => "g".to_owned(),
            Operand::Global(name) => named_token("g:", name),
            Operand::Block(index) => format!("bb:{index}"),
            Operand::Target => "target".to_owned(),
        };
        if !token.is_empty() {
            normalized.push(' ');
            normalized.push_str(&token);
        }
    }
    Ok(normalized)
}

fn clean_text(value: &str) -> String {
    value.split_whitespace().collect::<String>().to_lowercase()
}

fn named_token(prefix: &str, name: &str) -> String {
    let mut token = String::with_capacity(prefix.len() + name.len());
    token.push_str(prefix);
    for character in name.chars() {
        if character == '%' || character.is_whitespace() {
            // Preserve name bytes and keep whitespace out of the token stream.
            for byte in character.encode_utf8(&mut [0; 4]).as_bytes() {
                write!(token, "%{byte:02X}").expect("writing to a String cannot fail");
            }
        } else {
            token.push(character);
        }
    }
    token
}

fn immediate(value: i64) -> String {
    let absolute = value.unsigned_abs();
    if absolute >= 0x10000 {
        return "imm".to_owned();
    }
    let sign = if value < 0 { "-" } else { "" };
    format!("{sign}0x{absolute:x}")
}

/// Hash ordered normalized instructions after removing numeric function IDs.
///
/// `symbols` contains known stable names only. Missing and empty names hash as `fn`.
pub fn normalized_hash(
    instructions: &[impl AsRef<str>],
    symbols: &BTreeMap<i64, String>,
) -> String {
    let mut hash = Xxh3::new();
    for instruction in instructions {
        for token in instruction.as_ref().split_whitespace() {
            if let Some(id) = token
                .strip_prefix("fn:")
                .and_then(|value| value.parse::<i64>().ok())
            {
                hash.update(b"fn");
                if let Some(symbol) = symbols.get(&id).filter(|name| !name.is_empty()) {
                    hash.update(b":");
                    hash.update(symbol.as_bytes());
                }
            } else {
                hash.update(token.as_bytes());
            }
            // These separator bytes cannot appear in UTF-8 tokens or names.
            hash.update(&[0xff]);
        }
        hash.update(&[0xfe]);
    }
    format!("{:016x}", hash.digest())
}
