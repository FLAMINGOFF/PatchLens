//! Evidence that a host gained an independent function body.

use std::collections::BTreeSet;

use features::{FunctionFeatures, ReferenceFeatures};

const MIN_ADDED_INSTRUCTIONS: u64 = 2;
const MIN_BODY_COVERAGE: f64 = 0.60;
const MIN_TRANSITIONS_WITHOUT_REFERENCES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct BodyEvidence {
    pub(super) score: f64,
    pub(super) body_instructions: u64,
    pub(super) added_instructions: u64,
    pub(super) added_transitions: usize,
    pub(super) added_references: usize,
}

/// Compares the body with operations and references gained by the host.
/// The relation planner restricts the comparison to a host that called the body.
pub(super) fn moved_body(
    body: &FunctionFeatures,
    before: &FunctionFeatures,
    after: &FunctionFeatures,
) -> Option<BodyEvidence> {
    let previous = &before.instructions.mnemonic_histogram;
    let current = &after.instructions.mnemonic_histogram;
    let mut body_instructions = 0;
    let mut added_instructions = 0;
    for (mnemonic, &count) in &body.instructions.mnemonic_histogram {
        if !is_body_operation(mnemonic) {
            continue;
        }
        let before_count = previous.get(mnemonic).copied().unwrap_or(0);
        let after_count = current.get(mnemonic).copied().unwrap_or(0);
        body_instructions += u64::from(count);
        added_instructions += u64::from(count.min(after_count.saturating_sub(before_count)));
    }
    // A call and its stack frame can disappear, leaving the total size smaller
    // even when the host gained the operations that were executed by its callee.
    if added_instructions < MIN_ADDED_INSTRUCTIONS {
        return None;
    }
    let coverage = added_instructions as f64 / body_instructions as f64;
    if coverage < MIN_BODY_COVERAGE {
        return None;
    }

    let body_transitions = transitions(body);
    let previous_transitions = transitions(before);
    let current_transitions = transitions(after);
    let added_transitions = body_transitions
        .intersection(&current_transitions)
        .filter(|transition| !previous_transitions.contains(*transition))
        .count();
    let added_references =
        added_references(&body.references, &before.references, &after.references);
    if added_references == 0 && added_transitions < MIN_TRANSITIONS_WITHOUT_REFERENCES {
        return None;
    }

    let ordered_coverage = added_transitions as f64 / body_transitions.len().max(1) as f64;
    let reference_score = f64::from(added_references > 0);
    Some(BodyEvidence {
        score: 0.65 * coverage + 0.25 * ordered_coverage + 0.10 * reference_score,
        body_instructions,
        added_instructions,
        added_transitions,
        added_references,
    })
}

fn transitions(function: &FunctionFeatures) -> BTreeSet<(&str, &str)> {
    // Recover adjacent pairs from the block-local n-grams. Removing boundary
    // opcodes from a gram must not create adjacency between distant operations.
    function
        .instructions
        .mnemonic_ngrams
        .keys()
        .flat_map(|gram| gram.windows(2))
        .filter_map(|pair| {
            let (first, second) = (pair[0].as_str(), pair[1].as_str());
            (first != second && is_body_operation(first) && is_body_operation(second))
                .then_some((first, second))
        })
        .collect()
}

fn added_references(
    body: &ReferenceFeatures,
    before: &ReferenceFeatures,
    after: &ReferenceFeatures,
) -> usize {
    [
        (&body.strings, &before.strings, &after.strings),
        (&body.constants, &before.constants, &after.constants),
        (&body.imports, &before.imports, &after.imports),
    ]
    .into_iter()
    .map(|(body, before, after)| {
        body.intersection(after)
            .filter(|value| !before.contains(*value))
            .count()
    })
    .sum()
}

fn is_body_operation(mnemonic: &str) -> bool {
    !matches!(
        mnemonic,
        "call"
            | "callq"
            | "bl"
            | "blr"
            | "b"
            | "br"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
            | "ret"
            | "retq"
            | "retn"
            | "retf"
            | "eret"
            | "nop"
            | "endbr32"
            | "endbr64"
            | "push"
            | "pop"
            | "enter"
            | "leave"
    ) && !mnemonic.starts_with('j')
        && !mnemonic.starts_with("b.")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use features::{GraphFeatures, InstructionFeatures};

    use super::*;

    fn function(mnemonics: &[&str], constants: &[&str]) -> FunctionFeatures {
        let mut histogram = BTreeMap::new();
        for mnemonic in mnemonics {
            *histogram.entry((*mnemonic).to_owned()).or_insert(0) += 1;
        }
        let mut ngrams = BTreeMap::new();
        for gram in mnemonics.windows(3) {
            *ngrams
                .entry(gram.iter().map(|part| (*part).to_owned()).collect())
                .or_insert(0) += 1;
        }
        FunctionFeatures {
            instructions: InstructionFeatures {
                byte_hash: 0,
                normalized_hash: String::new(),
                mnemonic_histogram: histogram,
                mnemonic_ngrams: ngrams,
                prime_product: 1,
            },
            blocks: BTreeMap::new(),
            graph: GraphFeatures::default(),
            references: ReferenceFeatures {
                constants: constants
                    .iter()
                    .map(|constant| (*constant).to_owned())
                    .collect(),
                ..ReferenceFeatures::default()
            },
            minhash: Vec::new(),
        }
    }

    #[test]
    fn finds_body_even_as_replaced_call_frame_gets_smaller() {
        let body = function(&["imul", "xor", "ret"], &["0x52"]);
        let before = function(&["push", "call", "and", "pop", "ret"], &["0x100"]);
        let after = function(&["imul", "xor", "and", "ret"], &["0x52", "0x100"]);
        assert_eq!(
            moved_body(&body, &before, &after),
            Some(BodyEvidence {
                score: 1.0,
                body_instructions: 2,
                added_instructions: 2,
                added_transitions: 1,
                added_references: 1,
            })
        );
    }

    #[test]
    fn references_corroborate_body_with_an_existing_move_instruction() {
        let body = function(&["mov", "eor", "lsl", "ret"], &["0x52"]);
        let before = function(&["stp", "mov", "bl", "and", "ldp", "ret"], &["0x100"]);
        let after = function(&["mov", "eor", "lsl", "and", "ret"], &["0x52", "0x100"]);
        let evidence = moved_body(&body, &before, &after).expect("moved operations");
        assert_eq!(evidence.body_instructions, 3);
        assert_eq!(evidence.added_instructions, 2);
        assert_eq!(evidence.added_transitions, 2);
        assert_eq!(evidence.added_references, 1);
        assert!(evidence.score > 0.75 && evidence.score < 0.80);
    }

    #[test]
    fn ordered_fresh_operations_support_a_move_without_references() {
        let body = function(&["imul", "xor", "add", "ret"], &[]);
        let before = function(&["call", "and", "ret"], &[]);
        let after = function(&["imul", "xor", "add", "and", "ret"], &[]);
        let reordered = function(&["add", "xor", "imul", "and", "ret"], &[]);
        let interrupted = function(&["imul", "nop", "xor", "add", "and", "ret"], &[]);
        assert_eq!(
            moved_body(&body, &before, &after)
                .unwrap()
                .added_transitions,
            2
        );
        assert!(moved_body(&body, &before, &reordered).is_none());
        assert!(moved_body(&body, &before, &interrupted).is_none());
    }

    #[test]
    fn excludes_operations_and_references_the_host_already_contained() {
        let body = function(&["imul", "xor", "ret"], &["0x52"]);
        let before = function(&["call", "imul", "xor", "and", "ret"], &["0x52"]);
        let after = function(&["imul", "xor", "and", "shl", "ret"], &["0x52"]);
        assert!(moved_body(&body, &before, &after).is_none());
    }
}
