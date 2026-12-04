//! Myers alignment over canonical instruction and operand tokens.

use similar::{Algorithm, DiffOp, DiffTag, capture_diff_slices};

use crate::{EditKind, InsnEdit, InstructionView, OperandEdit, PreparedInsn};

// Limit secondary replacement alignment to nearby rows within a Myers hunk.
const REPLACEMENT_WINDOW: usize = 8;

pub(crate) fn normalized_edit_distance(old: &[&str], new: &[&str]) -> usize {
    capture_diff_slices(Algorithm::Myers, old, new)
        .into_iter()
        .map(|op| match op {
            DiffOp::Equal { .. } => 0,
            _ => op.old_range().len() + op.new_range().len(),
        })
        .sum()
}

pub(crate) fn diff(old: &[PreparedInsn<'_>], new: &[PreparedInsn<'_>]) -> Vec<InsnEdit> {
    diff_with_equal_rows(old, new, |_, _| {})
}

pub(crate) fn diff_with_equal_rows(
    old: &[PreparedInsn<'_>],
    new: &[PreparedInsn<'_>],
    mut on_equal: impl FnMut(&PreparedInsn<'_>, &PreparedInsn<'_>),
) -> Vec<InsnEdit> {
    let old_tokens: Vec<_> = old.iter().map(|row| row.token.as_str()).collect();
    let new_tokens: Vec<_> = new.iter().map(|row| row.token.as_str()).collect();
    let mut edits = Vec::new();
    for op in capture_diff_slices(Algorithm::Myers, &old_tokens, &new_tokens) {
        let (tag, old_range, new_range) = op.as_tag_tuple();
        match tag {
            DiffTag::Equal => {
                for (left, right) in old[old_range].iter().zip(&new[new_range]) {
                    on_equal(left, right);
                }
            }
            DiffTag::Delete => edits.extend(old[old_range].iter().map(|row| edit(Some(row), None))),
            DiffTag::Insert => edits.extend(new[new_range].iter().map(|row| edit(None, Some(row)))),
            DiffTag::Replace => replace(&old[old_range], &new[new_range], &mut edits),
        }
    }
    edits
}

struct Tokens<'a> {
    mnemonic: &'a str,
    operands: Vec<&'a str>,
}

impl<'a> Tokens<'a> {
    fn from_row(row: &'a PreparedInsn<'_>) -> Self {
        let mut words = row.token.split_whitespace();
        Self {
            mnemonic: words.next().unwrap_or(&row.instruction.mnemonic),
            operands: words.collect(),
        }
    }

    fn affinity(&self, other: &Self) -> u16 {
        if self.mnemonic == other.mnemonic {
            let same_arity = u16::from(self.operands.len() == other.operands.len());
            let shared = self
                .operands
                .iter()
                .zip(&other.operands)
                .filter(|(old, new)| old == new)
                .take(3)
                .count() as u16;
            4 + same_arity + shared
        } else if !self.operands.is_empty() && self.operands == other.operands {
            3
        } else {
            0
        }
    }
}

fn replace(old: &[PreparedInsn<'_>], new: &[PreparedInsn<'_>], edits: &mut Vec<InsnEdit>) {
    let old_tokens: Vec<_> = old.iter().map(Tokens::from_row).collect();
    let new_tokens: Vec<_> = new.iter().map(Tokens::from_row).collect();
    let (mut left, mut right) = (0, 0);
    while left < old.len() && right < new.len() {
        let old_nearby = &old_tokens[left..(left + REPLACEMENT_WINDOW).min(old.len())];
        let new_nearby = &new_tokens[right..(right + REPLACEMENT_WINDOW).min(new.len())];
        let scores = replacement_scores(old_nearby, new_nearby);
        let paired = old_tokens[left].affinity(&new_tokens[right]);
        if paired > 0 && scores[0][0] == paired + scores[1][1] {
            edits.push(edit(Some(&old[left]), Some(&new[right])));
            left += 1;
            right += 1;
        } else if scores[0][0] == 0 {
            edits.push(edit(Some(&old[left]), None));
            edits.push(edit(None, Some(&new[right])));
            left += 1;
            right += 1;
        } else if scores[1][0] >= scores[0][1] {
            edits.push(edit(Some(&old[left]), None));
            left += 1;
        } else {
            edits.push(edit(None, Some(&new[right])));
            right += 1;
        }
    }
    edits.extend(old[left..].iter().map(|row| edit(Some(row), None)));
    edits.extend(new[right..].iter().map(|row| edit(None, Some(row))));
}

fn replacement_scores(
    old: &[Tokens<'_>],
    new: &[Tokens<'_>],
) -> [[u16; REPLACEMENT_WINDOW + 1]; REPLACEMENT_WINDOW + 1] {
    let mut scores = [[0; REPLACEMENT_WINDOW + 1]; REPLACEMENT_WINDOW + 1];
    for left in (0..old.len()).rev() {
        for right in (0..new.len()).rev() {
            let paired = old[left].affinity(&new[right]) + scores[left + 1][right + 1];
            scores[left][right] = paired
                .max(scores[left + 1][right])
                .max(scores[left][right + 1]);
        }
    }
    scores
}

fn edit(old: Option<&PreparedInsn<'_>>, new: Option<&PreparedInsn<'_>>) -> InsnEdit {
    let kind = match (old.is_some(), new.is_some()) {
        (true, true) => EditKind::Modified,
        (true, false) => EditKind::Removed,
        (false, true) => EditKind::Added,
        (false, false) => unreachable!("an edit must contain an instruction"),
    };
    InsnEdit {
        kind,
        old: old.map(view),
        new: new.map(view),
        operands: operand_edits(old, new),
    }
}

fn view(row: &PreparedInsn<'_>) -> InstructionView {
    let instruction = row.instruction;
    let text = if instruction.operands.is_empty() {
        instruction.mnemonic.clone()
    } else {
        format!("{} {}", instruction.mnemonic, instruction.operands)
    };
    InstructionView {
        block: instruction.block_id,
        rva: instruction.rva,
        mnemonic: instruction.mnemonic.clone(),
        text,
        normalized: instruction.norm.clone(),
    }
}

fn operand_edits(
    old: Option<&PreparedInsn<'_>>,
    new: Option<&PreparedInsn<'_>>,
) -> Vec<OperandEdit> {
    let before = old
        .map(|row| operand_tokens(&row.token))
        .unwrap_or_default();
    let after = new
        .map(|row| operand_tokens(&row.token))
        .unwrap_or_default();
    let old_source = old
        .map(|row| operand_tokens(&row.instruction.norm))
        .unwrap_or_default();
    let new_source = new
        .map(|row| operand_tokens(&row.instruction.norm))
        .unwrap_or_default();
    let mut edits = Vec::new();
    for op in capture_diff_slices(Algorithm::Myers, &before, &after) {
        let (tag, old_range, new_range) = op.as_tag_tuple();
        if tag == DiffTag::Equal {
            continue;
        }
        for offset in 0..old_range.len().max(new_range.len()) {
            let old_index = (offset < old_range.len()).then_some(old_range.start + offset);
            let new_index = (offset < new_range.len()).then_some(new_range.start + offset);
            let kind = match (old_index, new_index) {
                (Some(_), Some(_)) => EditKind::Modified,
                (Some(_), None) => EditKind::Removed,
                (None, Some(_)) => EditKind::Added,
                (None, None) => unreachable!("an operand edit must contain a token"),
            };
            // Canonical targets establish equality and keep layout changes quiet.
            // The values in an actual edit retain the IDs from each source PLX.
            edits.push(OperandEdit {
                kind,
                old_index,
                new_index,
                old: old_index.map(|index| operand_value(&old_source, &before, index)),
                new: new_index.map(|index| operand_value(&new_source, &after, index)),
            });
        }
    }
    edits
}

fn operand_tokens(instruction: &str) -> Vec<&str> {
    instruction.split_whitespace().skip(1).collect()
}

fn operand_value(source: &[&str], canonical: &[&str], index: usize) -> String {
    if source.len() == canonical.len() {
        source[index].to_owned()
    } else {
        canonical[index].to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use plx::Instruction;

    use super::*;

    fn instruction(
        block_id: i64,
        rva: i64,
        mnemonic: &str,
        operands: &str,
        norm: &str,
    ) -> Instruction {
        Instruction {
            block_id,
            idx: 0,
            rva,
            bytes: Vec::new(),
            mnemonic: mnemonic.to_owned(),
            operands: operands.to_owned(),
            norm: norm.to_owned(),
        }
    }

    fn prepare(instructions: &[Instruction]) -> Vec<PreparedInsn<'_>> {
        instructions
            .iter()
            .map(|instruction| PreparedInsn {
                instruction,
                token: instruction.norm.clone(),
            })
            .collect()
    }

    #[test]
    fn highlights_mnemonic_operand_and_row_edits() {
        let before = [
            instruction(1, 16, "CMP", "eax, 0x10", "cmp eax 0x10"),
            instruction(1, 19, "JL", "0x20", "jl bb:8"),
            instruction(1, 21, "PUSH", "rcx", "push rcx"),
            instruction(1, 22, "RET", "", "ret"),
        ];
        let after = [
            instruction(9, 32, "CMP", "eax, 0x20", "cmp eax 0x20"),
            instruction(9, 35, "JB", "0x50", "jb bb:9"),
            instruction(9, 37, "MOV", "edx, 0x2", "mov edx 0x2"),
            instruction(9, 42, "CALL", "0x66", "call fn:23"),
            instruction(9, 47, "RET", "", "ret"),
        ];
        let old = prepare(&before);
        let mut new = prepare(&after);
        new[1].token = "jb bb:8".to_owned();
        new[3].token = "call fn:42".to_owned();
        let edits = diff(&old, &new);
        let mut rendered = String::new();
        for edit in edits {
            let old = edit.old.as_ref().map_or("-", |view| view.text.as_str());
            let new = edit.new.as_ref().map_or("-", |view| view.text.as_str());
            writeln!(rendered, "{:?} {old} -> {new}", edit.kind).unwrap();
            for operand in edit.operands {
                let old = operand.old_index.zip(operand.old).map_or_else(
                    || "-".to_owned(),
                    |(index, value)| format!("{index}:{value}"),
                );
                let new = operand.new_index.zip(operand.new).map_or_else(
                    || "-".to_owned(),
                    |(index, value)| format!("{index}:{value}"),
                );
                writeln!(rendered, "  {:?} {old} -> {new}", operand.kind).unwrap();
            }
        }
        insta::assert_snapshot!(rendered, @r"
        Modified CMP eax, 0x10 -> CMP eax, 0x20
          Modified 1:0x10 -> 1:0x20
        Modified JL 0x20 -> JB 0x50
        Removed PUSH rcx -> -
          Removed 0:rcx -> -
        Added - -> MOV edx, 0x2
          Added - -> 0:edx
          Added - -> 1:0x2
        Added - -> CALL 0x66
          Added - -> 0:fn:23
        ");
    }

    #[test]
    fn prefers_the_same_operands_when_a_mnemonic_repeats() {
        let before = [instruction(1, 10, "CMP", "eax, 0x10", "cmp eax 0x10")];
        let after = [
            instruction(2, 20, "CMP", "edx, 0x20", "cmp edx 0x20"),
            instruction(2, 24, "CMP", "eax, 0x20", "cmp eax 0x20"),
        ];
        let edits = diff(&prepare(&before), &prepare(&after));
        assert_eq!(edits.len(), 2);
        assert_eq!(edits[0].kind, EditKind::Added);
        assert_eq!(edits[0].new.as_ref().unwrap().rva, 20);
        assert_eq!(edits[1].kind, EditKind::Modified);
        assert_eq!(edits[1].new.as_ref().unwrap().rva, 24);
    }

    #[test]
    fn canonical_targets_preserve_equality_across_layout_changes() {
        let before = [instruction(1, 10, "CALL", "0x20", "call fn:5")];
        let after = [instruction(2, 44, "CALL", "0x50", "call fn:11")];
        let old = prepare(&before);
        let mut new = prepare(&after);
        new[0].token = "call fn:5".to_owned();
        assert!(diff(&old, &new).is_empty());
        assert_eq!(
            normalized_edit_distance(&[&old[0].token], &[&new[0].token]),
            0
        );
        assert_eq!(
            normalized_edit_distance(&["cmp eax 0x10", "ret"], &["cmp eax 0x20", "ret"]),
            2
        );
    }
}
