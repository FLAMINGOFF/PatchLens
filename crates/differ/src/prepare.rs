//! Group PLX records by block and identify cross-version references.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use plx::{FuncId, FunctionDetail, Instruction};

use crate::{CallSite, CalleeMap, Prepared, PreparedBlock, PreparedInsn, RefKey};

struct Symbols<'a> {
    function: FuncId,
    current: &'a BTreeMap<FuncId, String>,
    opposite: &'a BTreeMap<FuncId, String>,
    corresponding: &'a BTreeMap<FuncId, FuncId>,
    old: bool,
    identical: bool,
}

impl Symbols<'_> {
    fn identify(&self, id: FuncId) -> (String, String) {
        if id == self.function {
            let name = self.current.get(&id).filter(|name| !name.is_empty());
            return (
                "fn:self".to_owned(),
                name.cloned().unwrap_or_else(|| format!("fn:{}", id.0)),
            );
        }
        let partner = self.corresponding.get(&id).copied();
        let paired_id = partner.map(|new| if self.old { new } else { id });
        let name = self
            .current
            .get(&id)
            .filter(|name| !name.is_empty())
            .or_else(|| {
                partner
                    .and_then(|id| self.opposite.get(&id))
                    .filter(|name| !name.is_empty())
            });
        if let Some(name) = name {
            let name_token = encode_token(name);
            let key = paired_id.map_or_else(
                || format!("fn:symbol:{name_token}"),
                |paired| format!("fn:pair:{}:symbol:{name_token}", paired.0),
            );
            return (key, name.clone());
        }
        let key = match paired_id {
            Some(id) => format!("fn:pair:{}", id.0),
            None if self.identical => format!("fn:{}", id.0),
            None if self.old => format!("fn:old:{}", id.0),
            None => format!("fn:new:{}", id.0),
        };
        (key, format!("fn:{}", id.0))
    }

    fn token(&self, instruction: &Instruction) -> String {
        let mut tokens = instruction.norm.split_whitespace();
        let Some(mnemonic) = tokens.next() else {
            return [
                instruction.mnemonic.to_ascii_lowercase().as_str(),
                instruction.operands.trim(),
            ]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        };
        let mut token = mnemonic.to_ascii_lowercase();
        for operand in tokens {
            token.push(' ');
            if let Some(id) = internal_id(operand) {
                token.push_str(&self.identify(id).0);
            } else if operand
                .strip_prefix("bb:")
                .is_some_and(|id| id.parse::<i64>().is_ok())
            {
                // CFG edges carry the successor identity after block alignment.
                token.push_str("bb");
            } else {
                token.push_str(operand);
            }
        }
        token
    }
}

pub(crate) fn prepare<'a>(
    old: &'a FunctionDetail,
    new: &'a FunctionDetail,
    map: &CalleeMap,
) -> (Prepared<'a>, Prepared<'a>) {
    let identical = old == new;
    let mut reverse = BTreeMap::new();
    for (&old, &new) in &map.old_to_new {
        reverse.entry(new).or_insert(old);
    }
    (
        prepare_side(
            old,
            Symbols {
                function: old.function.id,
                current: &map.old_names,
                opposite: &map.new_names,
                corresponding: &map.old_to_new,
                old: true,
                identical,
            },
        ),
        prepare_side(
            new,
            Symbols {
                function: new.function.id,
                current: &map.new_names,
                opposite: &map.old_names,
                corresponding: &reverse,
                old: false,
                identical,
            },
        ),
    )
}

fn prepare_side<'a>(detail: &'a FunctionDetail, symbols: Symbols<'_>) -> Prepared<'a> {
    let mut blocks: BTreeMap<_, _> = detail
        .blocks
        .iter()
        .map(|block| {
            (
                block.id,
                PreparedBlock {
                    block,
                    instructions: Vec::new(),
                    references: BTreeSet::new(),
                    calls: BTreeSet::new(),
                },
            )
        })
        .collect();
    let mut instruction_blocks = BTreeMap::new();
    for instruction in &detail.instructions {
        if let Some(block) = blocks.get_mut(&instruction.block_id) {
            block.instructions.push(PreparedInsn {
                instruction,
                token: symbols.token(instruction),
            });
            instruction_blocks.insert(instruction.rva, instruction.block_id);
        }
    }
    for block in blocks.values_mut() {
        block
            .instructions
            .sort_unstable_by_key(|insn| (insn.instruction.idx, insn.instruction.rva));
    }
    for reference in &detail.references {
        if let Some(block) = blocks.get_mut(&reference.block_id) {
            block.references.insert(RefKey {
                kind: reference.kind.clone(),
                value: reference.value.clone(),
            });
        }
    }

    let mut calls = BTreeMap::new();
    let mut recorded = BTreeSet::new();
    for call in &detail.calls {
        let (key, target) = match (&call.callee_ext, call.callee_id) {
            (Some(external), _) => (format!("imp:{}", encode_token(external)), external.clone()),
            (None, Some(id)) => symbols.identify(id),
            (None, None) => ("unresolved".to_owned(), "unresolved".to_owned()),
        };
        if let Some(block) = instruction_blocks
            .get(&call.site_rva)
            .and_then(|id| blocks.get_mut(id))
        {
            block.calls.insert(key.clone());
        }
        record_call(&mut calls, key, call.site_rva, target, call.kind.clone());
        recorded.insert(call.site_rva);
    }
    for instruction in &detail.instructions {
        if recorded.contains(&instruction.rva) || !branch_mnemonic(&instruction.mnemonic) {
            continue;
        }
        // Direct control transfers outside the CFG appear as symbolic operands
        // even when the backend does not include a separate tail-call row.
        let target = instruction.norm.split_whitespace().find_map(|operand| {
            if let Some(id) = internal_id(operand) {
                (id != detail.function.id).then(|| symbols.identify(id))
            } else {
                operand
                    .strip_prefix("imp:")
                    .map(|name| (operand.to_owned(), name.to_owned()))
            }
        });
        if let Some((key, target)) = target {
            if let Some(block) = blocks.get_mut(&instruction.block_id) {
                block.calls.insert(key.clone());
            }
            record_call(&mut calls, key, instruction.rva, target, "tail".to_owned());
        }
    }
    for sites in calls.values_mut() {
        sites.sort_by_key(|site| site.rva);
    }
    Prepared {
        detail,
        blocks,
        calls,
    }
}

fn record_call(
    calls: &mut BTreeMap<String, Vec<CallSite>>,
    key: String,
    rva: i64,
    target: String,
    kind: String,
) {
    calls
        .entry(key)
        .or_default()
        .push(CallSite { rva, target, kind });
}

fn branch_mnemonic(mnemonic: &str) -> bool {
    let mnemonic = mnemonic.to_ascii_lowercase();
    mnemonic.starts_with('j')
        || mnemonic.starts_with("b.")
        || matches!(
            mnemonic.as_str(),
            "b" | "br" | "cbz" | "cbnz" | "tbz" | "tbnz"
        )
}

fn internal_id(operand: &str) -> Option<FuncId> {
    operand.strip_prefix("fn:")?.parse().ok().map(FuncId)
}

fn encode_token(name: &str) -> String {
    let mut encoded = String::with_capacity(name.len());
    for character in name.chars() {
        if character == '%' || character.is_whitespace() {
            for byte in character.encode_utf8(&mut [0; 4]).as_bytes() {
                write!(encoded, "%{byte:02X}").expect("writing to a String cannot fail");
            }
        } else {
            encoded.push(character);
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_numeric_ids_without_conflating_distinct_names_or_unknown_ids() {
        let old = BTreeMap::from([(FuncId(4), "local copy".to_owned())]);
        let new = BTreeMap::from([(FuncId(8), "safer copy".to_owned())]);
        let old_to_new = BTreeMap::from([(FuncId(3), FuncId(7)), (FuncId(4), FuncId(8))]);
        let new_to_old = BTreeMap::from([(FuncId(7), FuncId(3)), (FuncId(8), FuncId(4))]);
        let before = Symbols {
            function: FuncId(1),
            current: &old,
            opposite: &new,
            corresponding: &old_to_new,
            old: true,
            identical: false,
        };
        let after = Symbols {
            function: FuncId(2),
            current: &new,
            opposite: &old,
            corresponding: &new_to_old,
            old: false,
            identical: false,
        };
        assert_eq!(before.identify(FuncId(3)).0, after.identify(FuncId(7)).0);
        assert_ne!(before.identify(FuncId(4)).0, after.identify(FuncId(8)).0);
        assert_ne!(before.identify(FuncId(5)).0, after.identify(FuncId(5)).0);
        assert_eq!(before.identify(FuncId(1)).0, after.identify(FuncId(2)).0);
        assert_eq!(
            before.identify(FuncId(4)).0,
            "fn:pair:8:symbol:local%20copy"
        );
    }
}
