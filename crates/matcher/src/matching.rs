use std::collections::{BTreeMap, BTreeSet};

use features::FeatureSet;
use plx::{CallGraph, FuncId, FunctionInfo};
use rayon::prelude::*;

use crate::anchors::anchors;
use crate::assignment::assign;
use crate::names::canonical_name;
use crate::propagation::{Graph, agreement, nearby};
use crate::recall::RecallIndex;
use crate::relations::{self, Context, RelationSide};
use crate::similarity::similarity;
use crate::{
    Candidate, ConfidenceInputs, Evidence, FunctionMatch, MatchConfig, MatchKind, MatchResult,
    Stage,
};

type Pair = (FuncId, FuncId);
type Partners = BTreeMap<FuncId, FuncId>;
type Proposals = BTreeMap<Pair, Vec<Evidence>>;

pub(crate) struct Input<'a> {
    pub(crate) functions: &'a [FunctionInfo],
    pub(crate) calls: &'a CallGraph,
    pub(crate) features: &'a FeatureSet,
}

pub(crate) fn run(old: Input<'_>, new: Input<'_>, config: &MatchConfig) -> MatchResult {
    let seeds = anchors(old.functions, new.functions, old.features, new.features);
    let mut matcher = Matcher::new(&old, &new, config);

    let provided = plugin_pairs(&config.seed_pairs, &matcher.old, &matcher.new);
    let mut frontier = provided
        .into_iter()
        .map(|pair| matcher.seed(pair, Stage::Plugin, vec![Evidence::PluginSeed]))
        .collect::<Vec<_>>();
    for anchor in seeds {
        let pair = (anchor.old, anchor.new);
        if matcher.available(pair) {
            frontier.push(matcher.seed(pair, anchor.stage, anchor.evidence));
        }
    }
    matcher.calibrate_seeds(&frontier);

    loop {
        while !frontier.is_empty() {
            frontier = matcher.propagate(&frontier);
        }
        frontier = matcher.assign_remaining();
        if frontier.is_empty() {
            break;
        }
    }
    relations::complete(
        Context {
            old: RelationSide {
                functions: old.functions,
                features: old.features,
                graph: &matcher.old.graph,
                names: &matcher.old.names,
            },
            new: RelationSide {
                functions: new.functions,
                features: new.features,
                graph: &matcher.new.graph,
                names: &matcher.new.names,
            },
            old_to_new: &matcher.matched_old,
            new_to_old: &matcher.matched_new,
        },
        &mut matcher.result,
    );
    matcher
        .result
        .matches
        .sort_by_key(|pair| (pair.old.is_none(), pair.old, pair.new));
    matcher.result
}

struct MatchingSide<'a> {
    ids: BTreeSet<FuncId>,
    features: &'a FeatureSet,
    names: BTreeMap<FuncId, String>,
    graph: Graph,
}

impl<'a> MatchingSide<'a> {
    fn new(input: &Input<'a>) -> Self {
        Self {
            ids: input.functions.iter().map(|function| function.id).collect(),
            features: input.features,
            names: input
                .functions
                .iter()
                .filter_map(|function| canonical_name(function).map(|name| (function.id, name)))
                .collect(),
            graph: Graph::new(input.calls),
        }
    }
}

struct Matcher<'a> {
    old: MatchingSide<'a>,
    new: MatchingSide<'a>,
    matched_old: Partners,
    matched_new: Partners,
    config: &'a MatchConfig,
    threshold: f64,
    result: MatchResult,
}

impl<'a> Matcher<'a> {
    fn new(old: &Input<'a>, new: &Input<'a>, config: &'a MatchConfig) -> Self {
        let mut result = MatchResult::default();
        result.stats.old_functions = old.functions.len();
        result.stats.new_functions = new.functions.len();
        let threshold = if config.min_similarity.is_finite() {
            config.min_similarity.clamp(0.0, 1.0)
        } else {
            MatchConfig::default().min_similarity
        };
        Self {
            old: MatchingSide::new(old),
            new: MatchingSide::new(new),
            matched_old: BTreeMap::new(),
            matched_new: BTreeMap::new(),
            config,
            threshold,
            result,
        }
    }

    fn available(&self, (old, new): Pair) -> bool {
        self.old.ids.contains(&old)
            && self.new.ids.contains(&new)
            && !self.matched_old.contains_key(&old)
            && !self.matched_new.contains_key(&new)
    }

    fn compatible(&self, (old, new): Pair) -> bool {
        self.available((old, new))
            && !matches!((self.old.names.get(&old), self.new.names.get(&new)),
                         (Some(old_name), Some(new_name)) if old_name != new_name)
    }

    fn similarity(&self, (old, new): Pair) -> f64 {
        match (
            self.old.features.functions.get(&old),
            self.new.features.functions.get(&new),
        ) {
            (Some(old), Some(new)) => similarity(old, new, &self.config.weights),
            _ => 0.0,
        }
    }

    fn agreement(&self, pair: Pair) -> f64 {
        agreement(
            &self.old.graph,
            &self.new.graph,
            pair,
            &self.matched_old,
            &self.matched_new,
        )
    }

    fn seed(&mut self, pair: Pair, stage: Stage, evidence: Vec<Evidence>) -> Pair {
        let candidate = Candidate {
            old: pair.0,
            new: pair.1,
            similarity: self.similarity(pair),
            confidence: 0.0,
            inputs: ConfidenceInputs::default(),
            evidence,
        };
        self.record(candidate, stage)
    }

    fn calibrate_seeds(&mut self, seeds: &[Pair]) {
        // Use the complete seed graph so insertion order cannot affect confidence.
        for (entry, &pair) in self.result.matches.iter_mut().zip(seeds) {
            let agreement = agreement(
                &self.old.graph,
                &self.new.graph,
                pair,
                &self.matched_old,
                &self.matched_new,
            );
            let inputs = ConfidenceInputs {
                margin: 0.0,
                neighbor_agreement: agreement,
            };
            entry.confidence = self.config.confidence.confidence(
                entry.stage.expect("recorded seed stage"),
                entry.similarity,
                inputs,
            );
            entry.inputs = Some(inputs);
        }
    }

    fn record(&mut self, candidate: Candidate, stage: Stage) -> Pair {
        let pair = (candidate.old, candidate.new);
        debug_assert!(self.available(pair));
        self.matched_old.insert(pair.0, pair.1);
        self.matched_new.insert(pair.1, pair.0);
        match stage {
            Stage::AnchorName | Stage::AnchorHash | Stage::AnchorRef => {
                self.result.stats.anchors += 1
            }
            Stage::Propagation => self.result.stats.propagated += 1,
            Stage::Assignment => self.result.stats.assigned += 1,
            Stage::Plugin => self.result.stats.plugin_seeds += 1,
        }
        self.result.matches.push(FunctionMatch {
            old: Some(pair.0),
            new: Some(pair.1),
            kind: MatchKind::Matched,
            stage: Some(stage),
            similarity: candidate.similarity,
            confidence: candidate.confidence,
            inputs: Some(candidate.inputs),
            evidence: candidate.evidence,
        });
        pair
    }

    fn propagate(&mut self, frontier: &[Pair]) -> Vec<Pair> {
        let mut proposals = nearby(
            &self.old.graph,
            &self.new.graph,
            frontier,
            &self.matched_old,
            &self.matched_new,
        );
        proposals.retain(|&pair, _| self.compatible(pair));
        let (old_counts, new_counts) = endpoint_counts(proposals.keys().copied());
        let mut candidates = self.score(proposals, Stage::Propagation, |(old, new), evidence| {
            let narrow = old_counts[&old] <= 2 && new_counts[&new] <= 2;
            let ordinal = evidence
                .iter()
                .any(|item| matches!(item, Evidence::CallSite { .. }));
            let allowance = match (narrow, ordinal) {
                (true, true) => 0.22,
                (true, false) => 0.12,
                (false, _) => 0.04,
            };
            (self.threshold - allowance).max(0.0)
        });
        candidates.sort_by(prefer_confident);
        let mut added = Vec::new();
        for candidate in candidates {
            if self.available((candidate.old, candidate.new)) {
                added.push(self.record(candidate, Stage::Propagation));
            }
        }
        added
    }

    fn assign_remaining(&mut self) -> Vec<Pair> {
        let remaining_old = self.old.ids.len() - self.matched_old.len();
        if remaining_old == 0
            || self.matched_new.len() == self.new.ids.len()
            || self.config.top_k == 0
        {
            return Vec::new();
        }
        let index = RecallIndex::new(&self.new.features.functions, &self.matched_new);
        let state = &*self;
        let score_old = |(&old, function): (&FuncId, &features::FunctionFeatures)| {
            let recalled = if state.matched_old.contains_key(&old) {
                Vec::new()
            } else {
                index.candidates(function, state.config.top_k)
            };
            recalled.into_iter().filter_map(move |new| {
                let pair = (old, new);
                if state.compatible(pair) {
                    state.score_pair(pair, Vec::new())
                } else {
                    None
                }
            })
        };
        // Consume one recall list per old function. The global endpoint
        // alternatives below still include candidates below the threshold.
        let scored = if remaining_old.saturating_mul(self.config.top_k) < 128 {
            self.old
                .features
                .functions
                .iter()
                .flat_map(score_old)
                .collect()
        } else {
            self.old
                .features
                .functions
                .par_iter()
                .flat_map_iter(score_old)
                .collect()
        };
        let mut candidates = self.calibrate(scored, Stage::Assignment, |_, _| self.threshold);
        candidates.sort_by(|a, b| a.old.cmp(&b.old).then_with(|| prefer_confident(a, b)));
        let mut previous = None;
        let mut count = 0;
        candidates.retain(|candidate| {
            if previous != Some(candidate.old) {
                previous = Some(candidate.old);
                count = 0;
            }
            count += 1;
            count <= self.config.top_k
        });
        assign(candidates)
            .into_iter()
            .map(|mut candidate| {
                candidate.evidence.push(Evidence::FeatureSimilarity);
                self.record(candidate, Stage::Assignment)
            })
            .collect()
    }

    fn score_pair(&self, pair: Pair, evidence: Vec<Evidence>) -> Option<Candidate> {
        let similarity = self.similarity(pair);
        (similarity > 0.0).then_some(Candidate {
            old: pair.0,
            new: pair.1,
            similarity,
            confidence: 0.0,
            inputs: ConfidenceInputs::default(),
            evidence,
        })
    }

    fn score(
        &self,
        proposals: Proposals,
        stage: Stage,
        minimum: impl Fn(Pair, &[Evidence]) -> f64,
    ) -> Vec<Candidate> {
        let score_pair = |(pair, evidence)| self.score_pair(pair, evidence);
        let candidates = if proposals.len() < 128 {
            proposals.into_iter().filter_map(score_pair).collect()
        } else {
            proposals.into_par_iter().filter_map(score_pair).collect()
        };
        self.calibrate(candidates, stage, minimum)
    }

    fn calibrate(
        &self,
        mut candidates: Vec<Candidate>,
        stage: Stage,
        minimum: impl Fn(Pair, &[Evidence]) -> f64,
    ) -> Vec<Candidate> {
        let mut old_scores = BestAlternatives::default();
        let mut new_scores = BestAlternatives::default();
        for candidate in &candidates {
            old_scores.record(candidate.old, candidate.similarity);
            new_scores.record(candidate.new, candidate.similarity);
        }
        candidates.retain(|candidate| {
            candidate.similarity >= minimum((candidate.old, candidate.new), &candidate.evidence)
        });
        for candidate in &mut candidates {
            let similarity = candidate.similarity;
            let alternative = old_scores
                .other(candidate.old, similarity)
                .max(new_scores.other(candidate.new, similarity));
            candidate.inputs = ConfidenceInputs {
                margin: similarity - alternative,
                neighbor_agreement: self.agreement((candidate.old, candidate.new)),
            };
            candidate.confidence =
                self.config
                    .confidence
                    .confidence(stage, similarity, candidate.inputs);
        }
        candidates
    }
}

fn endpoint_counts(
    pairs: impl IntoIterator<Item = Pair>,
) -> (BTreeMap<FuncId, usize>, BTreeMap<FuncId, usize>) {
    let mut old_counts = BTreeMap::new();
    let mut new_counts = BTreeMap::new();
    for (old, new) in pairs {
        *old_counts.entry(old).or_default() += 1;
        *new_counts.entry(new).or_default() += 1;
    }
    (old_counts, new_counts)
}

fn plugin_pairs(seeds: &[Pair], old: &MatchingSide<'_>, new: &MatchingSide<'_>) -> Vec<Pair> {
    let unique: BTreeSet<_> = seeds
        .iter()
        .copied()
        .filter(|(a, b)| old.ids.contains(a) && new.ids.contains(b))
        .collect();
    let (old_counts, new_counts) = endpoint_counts(unique.iter().copied());
    unique
        .into_iter()
        .filter(|(old, new)| old_counts[old] == 1 && new_counts[new] == 1)
        .collect()
}

#[derive(Default)]
struct BestAlternatives(BTreeMap<FuncId, (f64, f64)>);

impl BestAlternatives {
    fn record(&mut self, id: FuncId, similarity: f64) {
        let (first, second) = self.0.entry(id).or_default();
        if similarity >= *first {
            *second = *first;
            *first = similarity;
        } else {
            *second = second.max(similarity);
        }
    }

    fn other(&self, id: FuncId, similarity: f64) -> f64 {
        let (first, second) = self.0[&id];
        if similarity == first { second } else { first }
    }
}

fn prefer_confident(a: &Candidate, b: &Candidate) -> std::cmp::Ordering {
    b.confidence
        .total_cmp(&a.confidence)
        .then_with(|| b.similarity.total_cmp(&a.similarity))
        .then_with(|| (a.old, a.new).cmp(&(b.old, b.new)))
}

#[cfg(test)]
mod tests {
    use features::{FunctionFeatures, GraphFeatures, InstructionFeatures, ReferenceFeatures};
    use plx::Call;
    use proptest::prelude::*;
    use rayon::ThreadPoolBuilder;

    use super::*;

    struct Fixture {
        functions: Vec<FunctionInfo>,
        features: FeatureSet,
        calls: CallGraph,
    }

    impl Fixture {
        fn new(base: i64, entries: &[(Option<&str>, &'static str, u32)]) -> Self {
            let mut functions = Vec::new();
            let mut features = BTreeMap::new();
            for (index, &(name, mnemonic, count)) in entries.iter().enumerate() {
                let id = FuncId(base + index as i64);
                functions.push(FunctionInfo {
                    id,
                    entry_rva: id.0 * 32,
                    name: name.map(str::to_owned),
                    name_source: if name.is_some() { "dwarf" } else { "inferred" }.to_owned(),
                    demangled: None,
                    size: i64::from(count),
                    n_blocks: 1,
                    n_insns: i64::from(count),
                    flags: 0,
                });
                features.insert(
                    id,
                    FunctionFeatures {
                        instructions: InstructionFeatures {
                            byte_hash: id.0 as u64,
                            normalized_hash: format!("function-{}", id.0),
                            mnemonic_histogram: BTreeMap::from([(mnemonic.to_owned(), count)]),
                            mnemonic_ngrams: if count >= 3 {
                                BTreeMap::from([(vec![mnemonic.to_owned(); 3], count - 2)])
                            } else {
                                BTreeMap::new()
                            },
                            prime_product: count.into(),
                        },
                        blocks: BTreeMap::new(),
                        graph: GraphFeatures {
                            blocks: 1,
                            cyclomatic: 1,
                            ..GraphFeatures::default()
                        },
                        references: ReferenceFeatures::default(),
                        minhash: Vec::new(),
                    },
                );
            }
            Self {
                calls: CallGraph {
                    function_ids: functions.iter().map(|function| function.id).collect(),
                    calls: Vec::new(),
                },
                functions,
                features: FeatureSet {
                    functions: features,
                    call_graph_md_index: 0.0,
                },
            }
        }

        fn call(&mut self, caller: i64, callee: i64, index: i64) {
            self.calls.calls.push(Call {
                caller_id: FuncId(caller),
                site_index: index,
                site_rva: caller * 32 + index,
                callee_id: Some(FuncId(callee)),
                callee_ext: None,
                kind: "direct".to_owned(),
            });
        }

        fn input(&self) -> Input<'_> {
            Input {
                functions: &self.functions,
                features: &self.features,
                calls: &self.calls,
            }
        }
    }

    #[test]
    fn assignment_returns_a_new_seed_to_propagation() {
        let mut old = Fixture::new(1, &[(None, "mov", 5), (None, "xor", 9)]);
        let mut new = Fixture::new(11, &[(None, "mov", 5), (None, "xor", 6)]);
        old.call(1, 2, 0);
        new.call(11, 12, 0);
        let config = MatchConfig {
            min_similarity: 0.9,
            ..MatchConfig::default()
        };

        let result = run(old.input(), new.input(), &config);
        let pairs: Vec<_> = result
            .matches
            .iter()
            .map(|pair| (pair.old, pair.new, pair.stage))
            .collect();
        assert_eq!(
            pairs,
            vec![
                (Some(FuncId(1)), Some(FuncId(11)), Some(Stage::Assignment)),
                (Some(FuncId(2)), Some(FuncId(12)), Some(Stage::Propagation)),
            ]
        );
        assert!(result.matches[1].evidence.contains(&Evidence::CallSite {
            old_caller: FuncId(1),
            new_caller: FuncId(11),
            index: 0,
        }));
        assert_eq!(result.stats.assigned, 1);
        assert_eq!(result.stats.propagated, 1);
    }

    #[test]
    fn a_valid_plugin_seed_overrides_names_and_conflicting_seeds_are_ignored() {
        let old = Fixture::new(1, &[(Some("one"), "mov", 4), (Some("two"), "xor", 4)]);
        let new = Fixture::new(11, &[(Some("one"), "mov", 4), (Some("two"), "xor", 4)]);
        let config = MatchConfig {
            seed_pairs: vec![
                (FuncId(1), FuncId(12)),
                (FuncId(1), FuncId(12)),
                (FuncId(1), FuncId(999)),
            ],
            ..MatchConfig::default()
        };
        let result = run(old.input(), new.input(), &config);
        assert_eq!(result.stats.plugin_seeds, 1);
        assert_eq!(result.stats.added, 1);
        assert_eq!(result.stats.removed, 1);
        assert_eq!(result.matches.len(), 3);
        assert_eq!(result.matches[0].stage, Some(Stage::Plugin));
        assert_eq!(result.matches[0].new, Some(FuncId(12)));
        assert!(result.matches[0].confidence > result.matches[0].similarity);
        assert_eq!(result.matches[1].kind, MatchKind::Removed);
        assert_eq!(result.matches[1].old, Some(FuncId(2)));
        assert_eq!(result.matches[1].new, None);
        assert_eq!(result.matches[2].kind, MatchKind::Added);
        assert_eq!(result.matches[2].old, None);
        assert_eq!(result.matches[2].new, Some(FuncId(11)));

        let config = MatchConfig {
            seed_pairs: vec![(FuncId(1), FuncId(12)), (FuncId(1), FuncId(11))],
            ..MatchConfig::default()
        };
        let result = run(old.input(), new.input(), &config);
        assert_eq!(result.stats.plugin_seeds, 0);
        assert_eq!(result.stats.anchors, 2);
    }

    #[test]
    fn parallel_candidate_scoring_preserves_the_complete_result() {
        let entries = std::iter::once((Some("anchor"), "ret", 1))
            .chain((4..20).map(|count| (None, "xor", count)))
            .collect::<Vec<_>>();
        let mut old = Fixture::new(1, &entries);
        let mut new = Fixture::new(101, &entries);
        for index in 0..16 {
            old.call(1, 2 + index, index);
            new.call(101, 102 + index, index);
        }
        let config = MatchConfig::default();
        let run_with_threads = |count| {
            ThreadPoolBuilder::new()
                .num_threads(count)
                .build()
                .unwrap()
                .install(|| run(old.input(), new.input(), &config))
        };
        let single_thread = run_with_threads(1);
        assert_eq!(single_thread.stats.propagated, 16);
        assert_eq!(run_with_threads(8), single_thread);
    }

    #[test]
    fn parallel_recall_preserves_assignment_scores_and_evidence() {
        let entries = (4..52)
            .map(|count| (None, "xor", count))
            .collect::<Vec<_>>();
        let old = Fixture::new(1, &entries);
        let new = Fixture::new(101, &entries);
        let config = MatchConfig::default();
        let run_with_threads = |count| {
            ThreadPoolBuilder::new()
                .num_threads(count)
                .build()
                .unwrap()
                .install(|| run(old.input(), new.input(), &config))
        };
        let expected = run_with_threads(1);
        assert!(expected.stats.assigned > 0);
        for matched in &expected.matches {
            if matched.stage == Some(Stage::Assignment) {
                assert_eq!(matched.evidence, vec![Evidence::FeatureSimilarity]);
            }
        }
        assert_eq!(run_with_threads(4), expected);
    }

    proptest! {
        #[test]
        fn matching_is_independent_of_function_and_call_iteration_order(
            rows in prop::collection::vec((4..15u32, 4..15u32, any::<u16>(), any::<u16>()), 3..24),
        ) {
            let mut old_schema = vec![(Some("anchor"), "ret", 1)];
            let mut new_schema = old_schema.clone();
            for &(old_count, new_count, _, _) in &rows {
                old_schema.push((None, "xor", old_count));
                new_schema.push((None, "xor", new_count));
            }
            let mut old = Fixture::new(1, &old_schema);
            let mut new = Fixture::new(101, &new_schema);
            for index in 0..rows.len() as i64 {
                old.call(1, 2 + index, index);
                new.call(101, 102 + index, index);
            }
            let config = MatchConfig::default();
            let expected = run(old.input(), new.input(), &config);
            old.functions[1..].sort_by_key(|function| rows[(function.id.0 - 2) as usize].2);
            new.functions[1..].sort_by_key(|function| rows[(function.id.0 - 102) as usize].3);
            old.functions.rotate_left(1);
            new.functions.rotate_right(1);
            old.calls.calls.reverse();
            new.calls.function_ids.reverse();
            let actual = run(old.input(), new.input(), &config);
            prop_assert_eq!(&actual, &expected);
            let paired = actual.matches.iter().filter(|pair| pair.kind == MatchKind::Matched);
            prop_assert_eq!(paired.clone().count(), paired.clone().map(|pair| pair.old).collect::<BTreeSet<_>>().len());
            prop_assert_eq!(paired.clone().count(), paired.map(|pair| pair.new).collect::<BTreeSet<_>>().len());
            prop_assert_eq!(actual.matches.iter().filter_map(|pair| pair.old).collect::<BTreeSet<_>>().len(), old.functions.len());
            prop_assert_eq!(actual.matches.iter().filter_map(|pair| pair.new).collect::<BTreeSet<_>>().len(), new.functions.len());
            prop_assert_eq!(actual.stats.anchors, 1);
        }
    }
}
