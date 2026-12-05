//! Sparse candidate retrieval with bounded reads from each posting list.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use features::FunctionFeatures;
use plx::FuncId;

const BAND_WIDTH: usize = 4;
const MAX_SKETCH_COMPONENTS: usize = 64;
// The caller applies full similarity before keeping the final top k.
const PRESCORE_FACTOR: usize = 4;

type Band<'a> = (usize, &'a [u64]);
type CfgShape = (usize, usize);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Shape {
    size: u64,
    blocks: usize,
}

impl Shape {
    fn new(function: &FunctionFeatures) -> Self {
        Self {
            size: function
                .instructions
                .mnemonic_histogram
                .values()
                .map(|&count| u64::from(count))
                .sum(),
            blocks: function.graph.blocks,
        }
    }
}

#[derive(Clone, Copy)]
struct Location {
    shape: Shape,
    id: FuncId,
}

#[derive(Default)]
pub(crate) struct RecallIndex<'a> {
    // Posting indices also encode the stable content order used to break ties.
    locations: Vec<Location>,
    bands: BTreeMap<Band<'a>, Vec<usize>>,
    normalized: BTreeMap<&'a str, Vec<usize>>,
    prime_products: BTreeMap<u64, Vec<usize>>,
    cfg: BTreeMap<CfgShape, Vec<usize>>,
    sizes: Vec<usize>,
}

impl<'a> RecallIndex<'a> {
    pub(crate) fn new(
        functions: &'a BTreeMap<FuncId, FunctionFeatures>,
        matched: &BTreeMap<FuncId, FuncId>,
    ) -> Self {
        let mut locations: Vec<_> = functions
            .iter()
            .filter(|(id, _)| !matched.contains_key(id))
            .map(|(&id, function)| (Shape::new(function), id, function))
            .collect();
        locations.sort_unstable_by_key(|&(shape, id, function)| {
            let instructions = &function.instructions;
            let graph = &function.graph;
            let references = &function.references;
            (
                shape,
                &instructions.normalized_hash,
                graph.wl_hash,
                &function.minhash,
                (
                    graph.edges,
                    graph.cyclomatic,
                    graph.loops,
                    graph.md_index.to_bits(),
                    instructions.prime_product,
                ),
                (
                    &references.strings,
                    &references.constants,
                    &references.imports,
                ),
                (
                    &instructions.mnemonic_histogram,
                    &instructions.mnemonic_ngrams,
                ),
                id,
            )
        });
        let mut index = Self::default();
        index.locations.reserve(locations.len());
        // Inserting in size order gives each list the same binary-search order.
        for (location, (shape, id, function)) in locations.into_iter().enumerate() {
            index.locations.push(Location { shape, id });
            for band in bands(&function.minhash) {
                index.bands.entry(band).or_default().push(location);
            }
            if shape.size > 0 {
                if !function.instructions.normalized_hash.is_empty() {
                    index
                        .normalized
                        .entry(&function.instructions.normalized_hash)
                        .or_default()
                        .push(location);
                }
                index
                    .prime_products
                    .entry(function.instructions.prime_product)
                    .or_default()
                    .push(location);
            }
            if shape.blocks > 0 {
                index
                    .cfg
                    .entry(cfg_shape(function))
                    .or_default()
                    .push(location);
            }
            if shape.size > 0 || shape.blocks > 0 {
                index.sizes.push(location);
            }
        }
        index
    }

    pub(crate) fn candidates(&self, function: &FunctionFeatures, top_k: usize) -> Vec<FuncId> {
        candidates(self, Shape::new(function), function, top_k)
    }
}

#[derive(Default)]
struct Hits {
    normalized: bool,
    band_count: usize,
    prime_product: bool,
    broad: bool,
}

#[cfg(test)]
fn recall(
    old: &BTreeMap<FuncId, FunctionFeatures>,
    new: &BTreeMap<FuncId, FunctionFeatures>,
    matched_old: &BTreeMap<FuncId, FuncId>,
    matched_new: &BTreeMap<FuncId, FuncId>,
    top_k: usize,
) -> BTreeMap<FuncId, Vec<FuncId>> {
    if top_k == 0 {
        return BTreeMap::new();
    }
    let index = RecallIndex::new(new, matched_new);
    old.iter()
        .filter(|(id, _)| !matched_old.contains_key(id))
        .filter_map(|(&id, function)| {
            let candidates = index.candidates(function, top_k);
            (!candidates.is_empty()).then_some((id, candidates))
        })
        .collect()
}

fn candidates(
    index: &RecallIndex<'_>,
    shape: Shape,
    function: &FunctionFeatures,
    top_k: usize,
) -> Vec<FuncId> {
    let limit = top_k.saturating_mul(PRESCORE_FACTOR);
    let mut hits = BTreeMap::<usize, Hits>::new();
    for posting in bands(&function.minhash).filter_map(|band| index.bands.get(&band)) {
        for candidate in nearby(&index.locations, posting, shape, limit) {
            hits.entry(candidate).or_default().band_count += 1;
        }
    }
    if shape.size > 0 {
        if let Some(posting) = index
            .normalized
            .get(function.instructions.normalized_hash.as_str())
        {
            for candidate in nearby(&index.locations, posting, shape, limit) {
                hits.entry(candidate).or_default().normalized = true;
            }
        }
        if let Some(posting) = index
            .prime_products
            .get(&function.instructions.prime_product)
        {
            for candidate in nearby(&index.locations, posting, shape, limit) {
                hits.entry(candidate).or_default().prime_product = true;
            }
        }
    }
    if let Some(posting) = index.cfg.get(&cfg_shape(function)) {
        for candidate in nearby(&index.locations, posting, shape, limit) {
            hits.entry(candidate).or_default();
        }
    }
    let mut broad_count = 0;
    if shape.size > 0 || shape.blocks > 0 {
        // Reserve a slice of the budget for edits that disturb every sketch band.
        for candidate in nearby(&index.locations, &index.sizes, shape, top_k) {
            hits.entry(candidate).or_default().broad = true;
            broad_count += 1;
        }
    }
    let mut ranked: Vec<_> = hits.into_iter().collect();
    ranked.sort_unstable_by_key(|(candidate, hits)| {
        (
            Reverse(hits.normalized),
            Reverse(hits.band_count),
            Reverse(hits.prime_product),
            distance(&index.locations, *candidate, shape),
        )
    });
    let mut other_slots = limit - broad_count;
    ranked
        .into_iter()
        .filter_map(|(entry, hits)| {
            if hits.broad {
                Some(index.locations[entry].id)
            } else if other_slots > 0 {
                other_slots -= 1;
                Some(index.locations[entry].id)
            } else {
                None
            }
        })
        .collect()
}

fn bands(sketch: &[u64]) -> impl Iterator<Item = Band<'_>> {
    sketch[..sketch.len().min(MAX_SKETCH_COMPONENTS)]
        .chunks(BAND_WIDTH)
        .enumerate()
        .filter(|(_, components)| components.iter().any(|&component| component != u64::MAX))
}

fn cfg_shape(function: &FunctionFeatures) -> CfgShape {
    (function.graph.blocks, function.graph.edges)
}

fn distance(locations: &[Location], index: usize, target: Shape) -> (u64, usize, usize) {
    let shape = locations[index].shape;
    (
        shape.size.abs_diff(target.size),
        shape.blocks.abs_diff(target.blocks),
        index,
    )
}

fn nearby<'a>(
    locations: &'a [Location],
    posting: &'a [usize],
    target: Shape,
    limit: usize,
) -> impl Iterator<Item = usize> + 'a {
    // Seek to the first posting with this structural shape or a larger one.
    // Only the two ends of the growing window need to be compared on each step.
    let mut right = posting.partition_point(|&index| locations[index].shape < target);
    let mut left = right;
    (0..posting.len().min(limit)).map(move |_| {
        let take_left = left > 0
            && (right == posting.len()
                || distance(locations, posting[left - 1], target)
                    <= distance(locations, posting[right], target));
        if take_left {
            left -= 1;
            posting[left]
        } else {
            let entry = posting[right];
            right += 1;
            entry
        }
    })
}

#[cfg(test)]
mod tests {
    use features::{GraphFeatures, InstructionFeatures, ReferenceFeatures};

    use super::*;

    fn function(size: u32, sketch: Vec<u64>) -> FunctionFeatures {
        FunctionFeatures {
            instructions: InstructionFeatures {
                byte_hash: u64::from(size),
                normalized_hash: size.to_string(),
                mnemonic_histogram: BTreeMap::from([("mov".into(), size)]),
                mnemonic_ngrams: BTreeMap::new(),
                prime_product: u64::from(size),
            },
            blocks: BTreeMap::new(),
            graph: GraphFeatures {
                blocks: 1,
                ..GraphFeatures::default()
            },
            references: ReferenceFeatures::default(),
            minhash: sketch,
        }
    }

    #[test]
    fn sketch_bands_and_the_size_window_both_supply_candidates() {
        let sketch = vec![2, 3, 5, 7, 11, 13, 17, 19];
        let old = BTreeMap::from([(FuncId(1), function(10, sketch.clone()))]);
        let mut new: BTreeMap<_, _> = (2..100)
            .map(|id| {
                let mut decoy = function(10, vec![0; 8]);
                decoy.instructions.normalized_hash = format!("decoy-{id:03}");
                (FuncId(id), decoy)
            })
            .collect();
        // The shared second band brings this ID into a tight structural window.
        let mut shared_band = sketch;
        shared_band[..4].fill(0);
        new.insert(FuncId(100), function(100, shared_band));
        let already_matched = BTreeMap::from([(FuncId(2), FuncId(900))]);
        let output = recall(&old, &new, &BTreeMap::new(), &already_matched, 1);
        let candidates = &output[&FuncId(1)];
        assert!(candidates.contains(&FuncId(100)));
        assert!(candidates.contains(&FuncId(3)));
        assert!(!candidates.contains(&FuncId(2)));
        assert_eq!(candidates.len(), 4);

        let matched_old = BTreeMap::from([(FuncId(1), FuncId(900))]);
        assert!(recall(&old, &new, &matched_old, &already_matched, 1).is_empty());
    }

    #[test]
    fn uniform_postings_have_a_bounded_deterministic_result() {
        let empty_sketch = vec![u64::MAX; MAX_SKETCH_COMPONENTS];
        assert_eq!(bands(&empty_sketch).count(), 0);
        let old: BTreeMap<_, _> = (0..512)
            .map(|id| (FuncId(id), function(10, vec![5; MAX_SKETCH_COMPONENTS])))
            .collect();
        let unmatched = BTreeMap::new();
        let candidates = recall(&old, &old, &unmatched, &unmatched, 2);
        assert_eq!(candidates, recall(&old, &old, &unmatched, &unmatched, 2));
        assert_eq!(candidates.len(), old.len());
        let expected: Vec<_> = (0..8).map(FuncId).collect();
        for nearby in candidates.values() {
            assert_eq!(nearby, &expected);
        }
        assert!(recall(&old, &old, &unmatched, &unmatched, 0).is_empty());
    }

    #[test]
    fn content_order_at_the_budget_boundary_survives_renumbering() {
        let old = BTreeMap::from([(FuncId(1), function(10, vec![5; 8]))]);
        let new: BTreeMap<_, _> = (0..20)
            .map(|id| {
                let mut candidate = function(10, vec![2; 8]);
                candidate.instructions.normalized_hash = format!("candidate-{id:02}");
                (FuncId(id), candidate)
            })
            .collect();
        let unmatched = BTreeMap::new();
        let before = recall(&old, &new, &unmatched, &unmatched, 1);
        let relaid_old = BTreeMap::from([(FuncId(100), old[&FuncId(1)].clone())]);
        let relaid_new = new
            .into_iter()
            .map(|(id, value)| (FuncId(50 - id.0), value))
            .collect();
        let after = recall(&relaid_old, &relaid_new, &unmatched, &unmatched, 1);
        assert_eq!(before[&FuncId(1)], (0..4).map(FuncId).collect::<Vec<_>>());
        assert_eq!(
            after[&FuncId(100)],
            before[&FuncId(1)]
                .iter()
                .map(|id| FuncId(50 - id.0))
                .collect::<Vec<_>>()
        );
    }
}
