use std::collections::{BTreeMap, BTreeSet};

use plx::FunctionDetail;

use crate::blocks::match_blocks;
use crate::edges;
use crate::instructions;
use crate::prepare::prepare;
use crate::{
    BlockMatch, BlockStatus, CallSite, CalleeLookup, CalleeMap, DiffConfig, DiffSummary,
    EdgeChangeKind, EditKind, FunctionDiff, Prepared, PreparedInsn,
};

/// Compares CFGs and their normalized instructions without modifying either input.
/// Block alignments are retained for navigation even when no edit is needed.
pub fn diff_function(
    old: &FunctionDetail,
    new: &FunctionDetail,
    callees: &CalleeMap,
    config: &DiffConfig,
) -> FunctionDiff {
    compare(old, new, &callees.lookup(), config)
}

impl CalleeLookup<'_> {
    /// Compares one pair while reusing the callee index for the two artifacts.
    pub fn diff_function(
        &self,
        old: &FunctionDetail,
        new: &FunctionDetail,
        config: &DiffConfig,
    ) -> FunctionDiff {
        compare(old, new, self, config)
    }
}

fn compare(
    old: &FunctionDetail,
    new: &FunctionDetail,
    callees: &CalleeLookup<'_>,
    config: &DiffConfig,
) -> FunctionDiff {
    let config = valid_config(*config);
    let result_ids = (old.function.id, new.function.id);
    let (old, new) = prepare(old, new, callees);
    let pairs = match_blocks(&old, &new, &config);
    let edges = edges::changes(&old.detail.edges, &new.detail.edges, &pairs);
    let inversions: BTreeSet<_> = edges
        .iter()
        .filter(|change| change.kind == EdgeChangeKind::Inverted)
        .filter_map(|change| change.old.as_ref().map(|edge| edge.src_block))
        .filter(|id| {
            let new_id = pairs[id].0;
            equivalent_branch(
                &old.blocks[id].instructions,
                &new.blocks[&new_id].instructions,
            )
        })
        .collect();

    let mut summary = DiffSummary {
        old_blocks: old.blocks.len(),
        new_blocks: new.blocks.len(),
        edges_changed: edges.len(),
        ir_changed: ir_signal(old.detail) != ir_signal(new.detail),
        ..DiffSummary::default()
    };
    let mut blocks = Vec::new();
    let mut insns = Vec::new();
    let old_targets = call_targets(&old);
    let new_targets = call_targets(&new);
    let mut retained_old = BTreeSet::new();
    let mut retained_new = BTreeSet::new();
    for (&old_id, block) in &old.blocks {
        if let Some(&(new_id, cost)) = pairs.get(&old_id) {
            let new_block = &new.blocks[&new_id];
            let (old_insns, new_insns) = if inversions.contains(&old_id) {
                (
                    &block.instructions[..block.instructions.len() - 1],
                    &new_block.instructions[..new_block.instructions.len() - 1],
                )
            } else {
                (&block.instructions[..], &new_block.instructions[..])
            };
            let edits = if block.calls.is_empty() || new_block.calls.is_empty() {
                instructions::diff(old_insns, new_insns)
            } else {
                instructions::diff_with_equal_rows(old_insns, new_insns, |old, new| {
                    let old_rva = old.instruction.rva;
                    let new_rva = new.instruction.rva;
                    if matches!((old_targets.get(&old_rva), new_targets.get(&new_rva)),
                        (Some(old), Some(new)) if old == new)
                    {
                        retained_old.insert(old_rva);
                        retained_new.insert(new_rva);
                    }
                })
            };
            let status = if edits.is_empty() {
                BlockStatus::Unchanged
            } else {
                summary.blocks_modified += 1;
                BlockStatus::Modified
            };
            blocks.push(BlockMatch {
                old: Some(old_id),
                new: Some(new_id),
                status,
                cost,
            });
            insns.extend(edits);
        } else {
            summary.blocks_removed += 1;
            blocks.push(BlockMatch {
                old: Some(old_id),
                new: None,
                status: BlockStatus::Removed,
                cost: config.deletion_cost,
            });
            insns.extend(instructions::diff(&block.instructions, &[]));
        }
    }
    let paired_new: BTreeSet<_> = pairs.values().map(|&(new, _)| new).collect();
    for (&new_id, block) in &new.blocks {
        if !paired_new.contains(&new_id) {
            summary.blocks_added += 1;
            blocks.push(BlockMatch {
                old: None,
                new: Some(new_id),
                status: BlockStatus::Added,
                cost: config.deletion_cost,
            });
            insns.extend(instructions::diff(&[], &block.instructions));
        }
    }

    summary.calls_added = extra_calls(&new.calls, &old.calls, &retained_new, &retained_old);
    summary.calls_removed = extra_calls(&old.calls, &new.calls, &retained_old, &retained_new);
    summary.old_calls = all_calls(&old.calls);
    summary.new_calls = all_calls(&new.calls);
    summary.insns_changed = insns.len();
    summary.instruction_distance = insns
        .iter()
        .map(|edit| {
            if edit.kind == EditKind::Modified {
                2
            } else {
                1
            }
        })
        .sum();
    let changed = summary.blocks_added > 0
        || summary.blocks_removed > 0
        || summary.blocks_modified > 0
        || !summary.calls_added.is_empty()
        || !summary.calls_removed.is_empty()
        || edges.iter().any(|edge| {
            edge.kind != EdgeChangeKind::Inverted
                || edge
                    .old
                    .as_ref()
                    .is_none_or(|edge| !inversions.contains(&edge.src_block))
        });
    let layout_only = !changed && (!inversions.is_empty() || reordered(&old, &new, &pairs));
    FunctionDiff {
        old: result_ids.0,
        new: result_ids.1,
        changed,
        layout_only,
        blocks,
        edges,
        insns,
        summary,
    }
}

fn valid_config(mut config: DiffConfig) -> DiffConfig {
    config.deletion_cost = if config.deletion_cost.is_finite() {
        config.deletion_cost.clamp(0.0, 1.0)
    } else {
        DiffConfig::default().deletion_cost
    };
    config
}

fn ir_signal(detail: &FunctionDetail) -> Option<(&str, &str)> {
    detail
        .ir_summary
        .as_ref()
        .map(|ir| (ir.ir_kind.as_str(), ir.op_hist.as_str()))
}

fn extra_calls(
    side: &BTreeMap<String, Vec<CallSite>>,
    opposite: &BTreeMap<String, Vec<CallSite>>,
    retained_side: &BTreeSet<i64>,
    retained_opposite: &BTreeSet<i64>,
) -> Vec<CallSite> {
    let mut extra: Vec<_> = side
        .iter()
        .flat_map(|(target, calls)| {
            // Aligned calls have already been canceled. Pair any remaining
            // identical targets as multisets to account for moved sites.
            let matched = opposite
                .get(target)
                .into_iter()
                .flatten()
                .filter(|site| !retained_opposite.contains(&site.rva))
                .count();
            calls
                .iter()
                .filter(|site| !retained_side.contains(&site.rva))
                .skip(matched)
                .cloned()
        })
        .collect();
    extra.sort_by_key(|call| call.rva);
    extra
}

fn all_calls(calls: &BTreeMap<String, Vec<CallSite>>) -> Vec<CallSite> {
    let mut sites: Vec<_> = calls.values().flatten().cloned().collect();
    sites.sort_by(|left, right| (left.rva, &left.target).cmp(&(right.rva, &right.target)));
    sites
}

fn call_targets<'a>(prepared: &'a Prepared<'_>) -> BTreeMap<i64, &'a str> {
    prepared
        .calls
        .iter()
        .flat_map(|(target, sites)| sites.iter().map(|site| (site.rva, target.as_str())))
        .collect()
}

fn reordered(old: &Prepared<'_>, new: &Prepared<'_>, pairs: &BTreeMap<i64, (i64, f64)>) -> bool {
    let mut old_order: Vec<_> = old.blocks.values().map(|block| block.block).collect();
    old_order.sort_unstable_by_key(|block| (block.start_rva, block.id));
    !old_order
        .iter()
        .filter_map(|block| pairs.get(&block.id))
        .map(|&(new_id, _)| (new.blocks[&new_id].block.start_rva, new_id))
        .is_sorted()
}

fn equivalent_branch(old: &[PreparedInsn<'_>], new: &[PreparedInsn<'_>]) -> bool {
    let last_condition = |token: &str| {
        let mnemonic = token.split_whitespace().next()?;
        condition(mnemonic)
    };
    let (Some(old), Some(new)) = (old.last(), new.last()) else {
        return false;
    };
    if !old
        .token
        .split_whitespace()
        .skip(1)
        .eq(new.token.split_whitespace().skip(1))
    {
        return false;
    }
    matches!((last_condition(&old.token), last_condition(&new.token)),
        (Some((old_family, old_polarity)), Some((new_family, new_polarity)))
            if old_family == new_family && old_polarity != new_polarity)
}

fn condition(mnemonic: &str) -> Option<(&'static str, bool)> {
    Some(match mnemonic {
        "je" | "jz" | "b.eq" => ("equal", true),
        "jne" | "jnz" | "b.ne" => ("equal", false),
        "ja" | "jnbe" | "b.hi" => ("unsigned-above", true),
        "jbe" | "jna" | "b.ls" => ("unsigned-above", false),
        "jae" | "jnb" | "jnc" | "b.cs" | "b.hs" => ("unsigned-at-least", true),
        "jb" | "jnae" | "jc" | "b.cc" | "b.lo" => ("unsigned-at-least", false),
        "jg" | "jnle" | "b.gt" => ("signed-greater", true),
        "jle" | "jng" | "b.le" => ("signed-greater", false),
        "jge" | "jnl" | "b.ge" => ("signed-at-least", true),
        "jl" | "jnge" | "b.lt" => ("signed-at-least", false),
        "js" | "b.mi" => ("negative", true),
        "jns" | "b.pl" => ("negative", false),
        "jo" | "b.vs" => ("overflow", true),
        "jno" | "b.vc" => ("overflow", false),
        "jp" | "jpe" => ("parity", true),
        "jnp" | "jpo" => ("parity", false),
        "cbz" => ("register-zero", true),
        "cbnz" => ("register-zero", false),
        "tbz" => ("bit-zero", true),
        "tbnz" => ("bit-zero", false),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use plx::{Block, Call, Edge, FuncId, FunctionInfo, Instruction};

    use super::*;

    fn branches(id: i64, first: i64, mnemonic: &str, swap_targets: bool) -> FunctionDetail {
        let ids = [first, first + 1, first + 2];
        let start = first * 0x10;
        let function_id = FuncId(id);
        let blocks = ids
            .into_iter()
            .enumerate()
            .map(|(index, id)| Block {
                id,
                function_id,
                start_rva: start + index as i64 * 2,
                end_rva: start + index as i64 * 2 + 2,
                n_insns: 1,
                flags: 0,
            })
            .collect();
        let (true_target, false_target) = if swap_targets {
            (ids[2], ids[1])
        } else {
            (ids[1], ids[2])
        };
        let instructions = [
            (mnemonic, format!("bb:{}", true_target - first)),
            ("ret", "0x10".to_owned()),
            ("ret", "0x20".to_owned()),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (mnemonic, operands))| Instruction {
            block_id: ids[index],
            idx: 0,
            rva: start + index as i64 * 2,
            bytes: vec![0, 0],
            mnemonic: mnemonic.to_owned(),
            norm: format!("{mnemonic} {operands}"),
            operands,
        })
        .collect();
        FunctionDetail {
            function: FunctionInfo {
                id: function_id,
                entry_rva: start,
                name: None,
                name_source: "inferred".to_owned(),
                demangled: None,
                size: 6,
                n_blocks: 3,
                n_insns: 3,
                flags: 0,
            },
            chunks: Vec::new(),
            blocks,
            instructions,
            edges: [("true", true_target), ("false", false_target)]
                .into_iter()
                .map(|(kind, dst_block)| Edge {
                    src_block: first,
                    dst_block,
                    kind: kind.to_owned(),
                    case_idx: -1,
                })
                .collect(),
            calls: Vec::new(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn only_complementary_conditions_make_swapped_edges_layout_only() {
        let old = branches(1, 1, "jz", false);
        let same_condition = branches(2, 11, "jz", true);
        let opposite_condition = branches(2, 11, "jnz", true);
        let callees = CalleeMap::default();
        let config = DiffConfig::default();

        let inversion = diff_function(&old, &opposite_condition, &callees, &config);
        assert!(!inversion.changed);
        assert!(inversion.layout_only);
        assert!(inversion.insns.is_empty());
        assert_eq!(inversion.edges.len(), 2);
        assert!(
            inversion
                .edges
                .iter()
                .all(|edge| edge.kind == EdgeChangeKind::Inverted)
        );

        let changed = diff_function(&old, &same_condition, &callees, &config);
        assert!(changed.changed);
        assert!(!changed.layout_only);
        assert!(changed.insns.is_empty());
        assert_eq!(changed.edges.len(), 2);
    }

    fn call_block(id: i64, start: i64, callee: i64, extra_call: bool) -> FunctionDetail {
        let mut detail = branches(id, 1, "jz", false);
        let mut sequence = vec![
            ("mov", "eax 0x1".to_owned()),
            ("call", format!("fn:{callee}")),
            ("ret", String::new()),
        ];
        if extra_call {
            sequence.insert(0, ("call", format!("fn:{callee}")));
        }
        let count = sequence.len() as i64;
        detail.function.entry_rva = start;
        detail.function.size = count;
        detail.function.n_blocks = 1;
        detail.function.n_insns = count;
        detail.blocks.truncate(1);
        detail.blocks[0].start_rva = start;
        detail.blocks[0].end_rva = start + count;
        detail.blocks[0].n_insns = count;
        detail.edges.clear();
        detail.instructions = sequence
            .into_iter()
            .enumerate()
            .map(|(index, (mnemonic, operands))| Instruction {
                block_id: 1,
                idx: index as i64,
                rva: start + index as i64,
                bytes: vec![0x90],
                mnemonic: mnemonic.to_owned(),
                norm: format!("{mnemonic} {operands}").trim_end().to_owned(),
                operands,
            })
            .collect();
        detail.calls = detail
            .instructions
            .iter()
            .filter(|insn| insn.mnemonic == "call")
            .enumerate()
            .map(|(index, insn)| Call {
                caller_id: FuncId(id),
                site_index: index as i64,
                site_rva: insn.rva,
                callee_id: Some(FuncId(callee)),
                callee_ext: None,
                kind: "direct".to_owned(),
            })
            .collect();
        detail
    }

    #[test]
    fn reports_the_inserted_call_site_when_the_same_target_already_exists() {
        let old = call_block(1, 0x10, 4, false);
        let new = call_block(2, 0x80, 9, true);
        let callees = CalleeMap {
            old_to_new: BTreeMap::from([(FuncId(4), FuncId(9))]),
            ..CalleeMap::default()
        };
        let result = diff_function(&old, &new, &callees, &DiffConfig::default());
        assert!(result.changed);
        assert_eq!(result.summary.calls_added.len(), 1);
        assert_eq!(result.summary.calls_added[0].rva, 0x80);
        assert!(result.summary.calls_removed.is_empty());
        assert_eq!(result.insns.len(), 1);
        assert_eq!(result.insns[0].new.as_ref().unwrap().rva, 0x80);

        // Every resolved site stays available to rules, including retained calls.
        let rvas = |sites: &[CallSite]| sites.iter().map(|site| site.rva).collect::<Vec<_>>();
        let sites = |detail: &FunctionDetail| {
            detail
                .calls
                .iter()
                .map(|call| call.site_rva)
                .collect::<Vec<_>>()
        };
        assert_eq!(rvas(&result.summary.old_calls), sites(&old));
        assert_eq!(rvas(&result.summary.new_calls), sites(&new));
        assert_eq!(
            result.summary.new_calls.len(),
            result.summary.old_calls.len() + 1
        );
        assert!(
            result
                .summary
                .new_calls
                .iter()
                .all(|site| site.target == result.summary.new_calls[0].target)
        );
    }

    #[test]
    fn a_relocated_recursive_call_needs_no_external_callee_mapping() {
        let old = call_block(1, 0x10, 1, false);
        let new = call_block(2, 0x80, 2, false);
        let result = diff_function(&old, &new, &CalleeMap::default(), &DiffConfig::default());
        assert!(!result.changed);
        assert!(result.insns.is_empty());
        assert!(result.summary.calls_added.is_empty());
        assert!(result.summary.calls_removed.is_empty());
    }
}
