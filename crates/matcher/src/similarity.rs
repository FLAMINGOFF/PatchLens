//! Weighted comparison of function features.

use std::collections::BTreeMap;

use features::{FunctionFeatures, GraphFeatures, ReferenceFeatures};

/// Relative weights for evidence used in function similarity.
#[derive(Clone, Debug)]
pub struct MatchWeights {
    pub mnemonic_histogram: f64,
    pub mnemonic_ngrams: f64,
    pub cfg: f64,
    pub references: f64,
    pub minhash: f64,
    pub normalized: f64,
}

impl Default for MatchWeights {
    fn default() -> Self {
        Self {
            mnemonic_histogram: 0.25,
            mnemonic_ngrams: 0.24,
            cfg: 0.24,
            references: 0.17,
            minhash: 0.07,
            normalized: 0.03,
        }
    }
}

pub(crate) fn similarity(
    old: &FunctionFeatures,
    new: &FunctionFeatures,
    weights: &MatchWeights,
) -> f64 {
    let old_instructions = &old.instructions;
    let new_instructions = &new.instructions;
    let has_instructions = !old_instructions.mnemonic_histogram.is_empty()
        && !new_instructions.mnemonic_histogram.is_empty();
    let normalized = (has_instructions
        && !old_instructions.normalized_hash.is_empty()
        && !new_instructions.normalized_hash.is_empty())
    .then_some(f64::from(
        old_instructions.normalized_hash == new_instructions.normalized_hash,
    ));
    let signals = [
        (
            weights.mnemonic_histogram,
            count_jaccard(
                &old_instructions.mnemonic_histogram,
                &new_instructions.mnemonic_histogram,
            ),
        ),
        (
            weights.mnemonic_ngrams,
            count_jaccard(
                &old_instructions.mnemonic_ngrams,
                &new_instructions.mnemonic_ngrams,
            ),
        ),
        (weights.cfg, graph_similarity(&old.graph, &new.graph)),
        (
            weights.references,
            reference_jaccard(&old.references, &new.references),
        ),
        (
            weights.minhash,
            sketch_similarity(&old.minhash, &new.minhash),
        ),
        (weights.normalized, normalized),
    ];
    let available = signals.into_iter().filter_map(|(weight, signal)| {
        signal
            .filter(|_| weight.is_finite() && weight > 0.0)
            .map(|value| (weight, value))
    });
    // Scale first so a finite custom weight cannot overflow the weighted sum.
    let largest = available
        .clone()
        .map(|(weight, _)| weight)
        .fold(0.0, f64::max);
    if largest == 0.0 {
        return 0.0;
    }
    let (weighted, total) = available.fold((0.0, 0.0), |(weighted, total), (weight, score)| {
        let scaled = weight / largest;
        (weighted + scaled * score, total + scaled)
    });
    (weighted / total).clamp(0.0, 1.0)
}

fn count_jaccard<K: Ord>(old: &BTreeMap<K, u32>, new: &BTreeMap<K, u32>) -> Option<f64> {
    let old_total: u64 = old.values().map(|&count| u64::from(count)).sum();
    let new_total: u64 = new.values().map(|&count| u64::from(count)).sum();
    let intersection: u64 = old
        .iter()
        .filter_map(|(key, &count)| new.get(key).map(|&other| u64::from(count.min(other))))
        .sum();
    jaccard(intersection, old_total, new_total)
}

fn reference_jaccard(old: &ReferenceFeatures, new: &ReferenceFeatures) -> Option<f64> {
    let (intersection, old_count, new_count) = [
        (&old.strings, &new.strings),
        (&old.constants, &new.constants),
        (&old.imports, &new.imports),
    ]
    .into_iter()
    .fold((0, 0, 0), |(common, left, right), (old, new)| {
        (
            common + old.intersection(new).count() as u64,
            left + old.len() as u64,
            right + new.len() as u64,
        )
    });
    jaccard(intersection, old_count, new_count)
}

fn jaccard(intersection: u64, old: u64, new: u64) -> Option<f64> {
    let union = old + new - intersection;
    (union > 0).then(|| intersection as f64 / union as f64)
}

fn graph_similarity(old: &GraphFeatures, new: &GraphFeatures) -> Option<f64> {
    if old.blocks == 0 || new.blocks == 0 {
        return (old.blocks != new.blocks).then_some(0.0);
    }
    let structural = [
        (old.blocks, new.blocks),
        (old.edges, new.edges),
        (old.cyclomatic, new.cyclomatic),
        (old.loops, new.loops),
    ]
    .into_iter()
    .map(|(left, right)| relative_similarity(left as f64, right as f64))
    .sum::<f64>()
        / 4.0;
    let wl = f64::from(old.wl_hash == new.wl_hash);
    let has_md_index = old.md_index.is_finite()
        && new.md_index.is_finite()
        && old.md_index >= 0.0
        && new.md_index >= 0.0;
    Some(if has_md_index {
        0.35 * structural + 0.15 * wl + 0.50 * relative_similarity(old.md_index, new.md_index)
    } else {
        0.70 * structural + 0.30 * wl
    })
}

fn relative_similarity(old: f64, new: f64) -> f64 {
    let largest = old.max(new);
    if largest == 0.0 {
        1.0
    } else {
        old.min(new) / largest
    }
}

fn sketch_similarity(old: &[u64], new: &[u64]) -> Option<f64> {
    if old.len() != new.len() {
        return None;
    }
    let (common, observed) = old
        .iter()
        .zip(new)
        .filter(|&(&old, &new)| old != u64::MAX || new != u64::MAX)
        .fold((0, 0), |(common, observed), (old, new)| {
            (common + usize::from(old == new), observed + 1)
        });
    (observed > 0).then(|| common as f64 / observed as f64)
}

#[cfg(test)]
mod tests {
    use features::InstructionFeatures;

    use super::*;

    fn sample() -> FunctionFeatures {
        FunctionFeatures {
            instructions: InstructionFeatures {
                byte_hash: 1,
                normalized_hash: "sample".into(),
                mnemonic_histogram: BTreeMap::from([("ret".into(), 1), ("mov".into(), 2)]),
                mnemonic_ngrams: BTreeMap::from([(
                    vec!["mov".into(), "mov".into(), "ret".into()],
                    1,
                )]),
                prime_product: 51,
            },
            blocks: BTreeMap::new(),
            graph: GraphFeatures {
                blocks: 2,
                edges: 1,
                cyclomatic: 1,
                md_index: 0.2,
                wl_hash: 25,
                ..GraphFeatures::default()
            },
            references: ReferenceFeatures {
                strings: ["sample".into()].into(),
                ..ReferenceFeatures::default()
            },
            minhash: vec![3, 5, 8, 13],
        }
    }

    #[test]
    fn calculates_weighted_multiset_graph_and_sketch_similarity() {
        let old = sample();
        let mut new = old.clone();
        new.instructions.mnemonic_histogram.insert("mov".into(), 3);
        new.instructions.mnemonic_ngrams.clear();
        new.instructions.normalized_hash = "other".into();
        new.graph.md_index = 0.4;
        new.graph.wl_hash = 26;
        new.references.imports.insert("sample".into());
        new.minhash[3] = 21;
        let weights = MatchWeights::default();
        let expected = 0.25 * 0.75 + 0.24 * 0.60 + 0.17 * 0.50 + 0.07 * 0.75;
        assert!((similarity(&old, &new, &weights) - expected).abs() < 1e-12);
        assert!((similarity(&new, &old, &weights) - expected).abs() < 1e-12);
        assert_eq!(similarity(&old, &old, &weights), 1.0);
    }

    #[test]
    fn ignores_unobserved_features_and_unusable_weights() {
        let mut empty = sample();
        empty.instructions.mnemonic_histogram.clear();
        empty.instructions.mnemonic_ngrams.clear();
        empty.graph = GraphFeatures::default();
        empty.references = ReferenceFeatures::default();
        empty.minhash = vec![u64::MAX; 4];
        assert_eq!(similarity(&empty, &empty, &MatchWeights::default()), 0.0);

        let mut old = sample();
        old.graph.md_index = f64::NAN;
        let weights = MatchWeights {
            mnemonic_histogram: f64::MAX,
            mnemonic_ngrams: f64::MAX,
            cfg: 1.0,
            references: f64::INFINITY,
            minhash: -1.0,
            normalized: f64::NAN,
        };
        assert_eq!(similarity(&old, &old, &weights), 1.0);
    }
}
