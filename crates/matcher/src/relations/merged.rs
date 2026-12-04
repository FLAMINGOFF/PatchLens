//! Recognize identical function bodies folded into an already paired target.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use features::InstructionFeatures;
use plx::FuncId;

use super::{Context, RelationSide};
use crate::{Evidence, FunctionMatch, MatchKind};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Signature<'a> {
    Bytes(u64),
    Normalized(&'a str),
}

fn signatures(body: &InstructionFeatures) -> impl Iterator<Item = Signature<'_>> {
    let normalized = body.normalized_hash.as_str();
    std::iter::once(Signature::Bytes(body.byte_hash))
        .chain((!normalized.is_empty()).then_some(Signature::Normalized(normalized)))
}

fn bodies<'a>(
    side: &'a RelationSide<'_>,
) -> impl Iterator<Item = (FuncId, &'a InstructionFeatures)> {
    side.functions.iter().filter_map(|function| {
        let features = side.features.functions.get(&function.id)?;
        (function.n_insns > 0).then_some((function.id, &features.instructions))
    })
}

#[derive(Default)]
struct Support {
    callers: Vec<(FuncId, FuncId)>,
    ordinals: Vec<(FuncId, FuncId, i64)>,
    callers_with_ordinals: usize,
}

impl Support {
    fn add(&mut self, old_caller: FuncId, new_caller: FuncId, ordinals: &[i64]) {
        self.callers.push((old_caller, new_caller));
        self.callers_with_ordinals += usize::from(!ordinals.is_empty());
        self.ordinals.extend(
            ordinals
                .iter()
                .map(|&index| (old_caller, new_caller, index)),
        );
    }
}

type RewiredSites = BTreeMap<(FuncId, FuncId, FuncId), Vec<i64>>;

fn rewired_sites(context: &Context<'_>, affected_callers: &BTreeSet<FuncId>) -> RewiredSites {
    let mut rewired = RewiredSites::new();
    for &old_caller in affected_callers {
        let new_caller = context.old_to_new[&old_caller];
        let mut new_sites = context.new.graph.sites_of(new_caller).peekable();
        for (index, old_callee) in context.old.graph.sites_of(old_caller) {
            while new_sites.next_if(|(other, _)| *other < index).is_some() {}
            if let Some((_, new_callee)) = new_sites.next_if(|(other, _)| *other == index)
                && context.new_to_old.contains_key(&new_callee)
            {
                rewired
                    .entry((old_caller, old_callee, new_callee))
                    .or_default()
                    .push(index);
            }
        }
    }
    rewired
}

pub(super) fn merged(context: &Context<'_>) -> Vec<FunctionMatch> {
    let disappearing: Vec<_> = bodies(&context.old)
        .filter(|(id, _)| !context.old_to_new.contains_key(id))
        .collect();
    let affected_callers: BTreeSet<_> = disappearing
        .iter()
        .flat_map(|&(id, _)| context.old.graph.callers_of(id))
        .filter(|id| context.old_to_new.contains_key(id))
        .collect();
    if affected_callers.is_empty() {
        return Vec::new();
    }
    let targets: BTreeMap<_, _> = bodies(&context.new)
        .filter(|(id, _)| context.new_to_old.contains_key(id))
        .collect();
    let mut index = BTreeMap::<_, Vec<_>>::new();
    for old_caller in &affected_callers {
        let caller = context.old_to_new[old_caller];
        for callee in context.new.graph.callees_of(caller) {
            if let Some(body) = targets.get(&callee) {
                for signature in signatures(body) {
                    index.entry((caller, signature)).or_default().push(callee);
                }
            }
        }
    }
    if index.is_empty() {
        return Vec::new();
    }

    let sites = rewired_sites(context, &affected_callers);
    let mut result = Vec::new();
    for (old, body) in disappearing {
        let mut proposals = BTreeMap::<_, Support>::new();
        for old_caller in context.old.graph.callers_of(old) {
            let Some(&new_caller) = context.old_to_new.get(&old_caller) else {
                continue;
            };
            let candidates: BTreeSet<_> = signatures(body)
                .filter_map(|signature| index.get(&(new_caller, signature)))
                .flatten()
                .copied()
                .collect();
            for new in candidates {
                let redirected = sites
                    .get(&(old_caller, old, new))
                    .map_or(&[][..], Vec::as_slice);
                let survivor = context.new_to_old[&new];
                if context.old.graph.calls(old_caller, survivor)
                    && (redirected.is_empty() || !sites.contains_key(&(old_caller, survivor, new)))
                {
                    // A call to the matched survivor can already explain this
                    // edge. Require the old sibling calls to retain separate sites.
                    continue;
                }
                proposals
                    .entry(new)
                    .or_default()
                    .add(old_caller, new_caller, redirected);
            }
        }

        let mut candidates = proposals
            .into_iter()
            .map(|(new, support)| {
                let target = targets[&new];
                let byte_identical = body.byte_hash == target.byte_hash;
                let normalized = !body.normalized_hash.is_empty()
                    && body.normalized_hash == target.normalized_hash;
                let rank = (
                    support.callers_with_ordinals,
                    support.callers.len(),
                    byte_identical && normalized,
                );
                (rank, new, support, byte_identical, normalized)
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by_key(|candidate| Reverse(candidate.0));
        let mut candidates = candidates.into_iter();
        let Some((rank, new, support, byte_identical, normalized)) = candidates.next() else {
            continue;
        };
        if candidates
            .next()
            .is_some_and(|runner_up| runner_up.0 == rank)
        {
            continue;
        }
        let (ordinal_callers, callers, both_signatures) = rank;

        let mut evidence = vec![Evidence::MergedBody {
            normalized,
            byte_identical,
        }];
        evidence.extend(support.callers.into_iter().map(|(old_caller, new_caller)| {
            Evidence::ChangedCall {
                old_caller,
                new_caller,
                old_callee: Some(old),
                new_callee: Some(new),
            }
        }));
        evidence.extend(
            support
                .ordinals
                .into_iter()
                .map(|(old_caller, new_caller, index)| Evidence::CallSite {
                    old_caller,
                    new_caller,
                    index,
                }),
        );
        result.push(FunctionMatch {
            old: Some(old),
            new: Some(new),
            kind: MatchKind::Merged,
            stage: None,
            similarity: 1.0,
            confidence: 0.80
                + 0.05 * f64::from(ordinal_callers > 0)
                + 0.04 * f64::from(callers > 1)
                + 0.05 * f64::from(both_signatures),
            inputs: None,
            evidence,
        });
    }
    result.sort_unstable_by_key(|entry| (entry.old, entry.new));
    result
}

#[cfg(test)]
mod tests {
    use features::{FeatureSet, FunctionFeatures, GraphFeatures, ReferenceFeatures};
    use plx::{Call, CallGraph, FunctionInfo};

    use super::*;
    use crate::propagation::Graph;

    type Body = (i64, i64, u64, &'static str);
    type Site = (i64, i64, i64);

    struct FixtureSide {
        functions: Vec<FunctionInfo>,
        features: FeatureSet,
        graph: Graph,
    }

    impl FixtureSide {
        fn new(bodies: &[Body], sites: &[Site]) -> Self {
            let functions = bodies
                .iter()
                .map(|&(id, n_insns, _, _)| FunctionInfo {
                    id: FuncId(id),
                    entry_rva: id * 32,
                    name: None,
                    name_source: "inferred".to_owned(),
                    demangled: None,
                    size: n_insns * 4,
                    n_blocks: i64::from(n_insns > 0),
                    n_insns,
                    flags: 0,
                })
                .collect::<Vec<_>>();
            let features = FeatureSet {
                functions: bodies
                    .iter()
                    .map(|&(id, n_insns, byte_hash, normalized_hash)| {
                        (
                            FuncId(id),
                            FunctionFeatures {
                                instructions: InstructionFeatures {
                                    byte_hash,
                                    normalized_hash: normalized_hash.to_owned(),
                                    mnemonic_histogram: BTreeMap::from([(
                                        "add".to_owned(),
                                        n_insns as u32,
                                    )]),
                                    mnemonic_ngrams: BTreeMap::new(),
                                    prime_product: 1,
                                },
                                blocks: BTreeMap::new(),
                                graph: GraphFeatures::default(),
                                references: ReferenceFeatures::default(),
                                minhash: Vec::new(),
                            },
                        )
                    })
                    .collect(),
                call_graph_md_index: 0.0,
            };
            let graph = Graph::new(&CallGraph {
                function_ids: functions.iter().map(|function| function.id).collect(),
                calls: sites
                    .iter()
                    .map(|&(caller, callee, index)| Call {
                        caller_id: FuncId(caller),
                        callee_id: Some(FuncId(callee)),
                        callee_ext: None,
                        site_index: index,
                        site_rva: caller * 32 + index * 4,
                        kind: "direct".to_owned(),
                    })
                    .collect(),
            });
            Self {
                functions,
                features,
                graph,
            }
        }

        fn side(&self) -> RelationSide<'_> {
            static NAMES: BTreeMap<FuncId, String> = BTreeMap::new();
            RelationSide {
                functions: &self.functions,
                features: &self.features,
                graph: &self.graph,
                names: &NAMES,
            }
        }
    }

    fn detect(old: &FixtureSide, new: &FixtureSide, pairs: &[(i64, i64)]) -> Vec<FunctionMatch> {
        let old_to_new = pairs
            .iter()
            .map(|&(old, new)| (FuncId(old), FuncId(new)))
            .collect();
        let new_to_old = pairs
            .iter()
            .map(|&(old, new)| (FuncId(new), FuncId(old)))
            .collect();
        merged(&Context {
            old: old.side(),
            new: new.side(),
            old_to_new: &old_to_new,
            new_to_old: &new_to_old,
        })
    }

    #[test]
    fn redirected_calls_support_many_old_bodies_folded_into_one_target() {
        let old = FixtureSide::new(
            &[
                (1, 4, 1, "caller-1"),
                (2, 4, 2, "caller-2"),
                (3, 3, 3, "survivor"),
                (5, 3, 40, "folded"),
                (4, 3, 50, "folded"),
            ],
            &[(2, 5, 1), (1, 4, 0)],
        );
        let new = FixtureSide::new(
            &[
                (11, 4, 11, "caller-1"),
                (12, 4, 12, "caller-2"),
                (13, 3, 50, "folded"),
            ],
            &[(12, 13, 1), (11, 13, 0)],
        );
        let matches = detect(&old, &new, &[(1, 11), (2, 12), (3, 13)]);
        assert_eq!(
            matches
                .iter()
                .map(|relation| (relation.old, relation.new))
                .collect::<Vec<_>>(),
            [
                (Some(FuncId(4)), Some(FuncId(13))),
                (Some(FuncId(5)), Some(FuncId(13))),
            ]
        );
        assert!(
            matches
                .iter()
                .all(|relation| relation.kind == MatchKind::Merged
                    && relation.stage.is_none()
                    && relation.confidence < 1.0)
        );
        assert_eq!(
            matches[0].evidence,
            [
                Evidence::MergedBody {
                    normalized: true,
                    byte_identical: true
                },
                Evidence::ChangedCall {
                    old_caller: FuncId(1),
                    new_caller: FuncId(11),
                    old_callee: Some(FuncId(4)),
                    new_callee: Some(FuncId(13))
                },
                Evidence::CallSite {
                    old_caller: FuncId(1),
                    new_caller: FuncId(11),
                    index: 0
                },
            ]
        );
        assert_eq!(
            matches[1].evidence[0],
            Evidence::MergedBody {
                normalized: true,
                byte_identical: false
            }
        );
    }

    #[test]
    fn a_preexisting_call_to_the_survivor_alone_cannot_prove_a_merge() {
        let old = FixtureSide::new(
            &[(1, 4, 1, "caller"), (2, 3, 10, "kept"), (3, 3, 10, "lost")],
            &[(1, 2, 0), (1, 3, 1)],
        );
        let bodies = [(11, 4, 11, "caller"), (12, 3, 10, "kept")];
        let pairs = [(1, 11), (2, 12)];
        assert!(detect(&old, &FixtureSide::new(&bodies, &[(11, 12, 0)]), &pairs).is_empty());
        assert!(detect(&old, &FixtureSide::new(&bodies, &[(11, 12, 1)]), &pairs).is_empty());
        let matches = detect(
            &old,
            &FixtureSide::new(&bodies, &[(11, 12, 0), (11, 12, 1)]),
            &pairs,
        );
        assert_eq!(matches.len(), 1);
        assert!(matches[0].evidence.contains(&Evidence::MergedBody {
            normalized: false,
            byte_identical: true
        }));
    }

    #[test]
    fn equally_supported_targets_are_ambiguous_until_a_call_site_distinguishes_them() {
        let old = FixtureSide::new(
            &[
                (1, 4, 1, "caller"),
                (2, 3, 5, "left"),
                (3, 3, 6, "right"),
                (4, 3, 10, "candidate"),
            ],
            &[(1, 4, 1)],
        );
        let bodies = [
            (11, 4, 1, "caller"),
            (12, 3, 10, "candidate"),
            (13, 3, 10, "candidate"),
        ];
        let pairs = [(1, 11), (2, 12), (3, 13)];
        let tied = FixtureSide::new(&bodies, &[(11, 12, 0), (11, 13, 2)]);
        assert!(detect(&old, &tied, &pairs).is_empty());
        let rewired = FixtureSide::new(&bodies, &[(11, 13, 2), (11, 12, 1)]);
        let matches = detect(&old, &rewired, &pairs);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].new, Some(FuncId(12)));
    }

    #[test]
    fn empty_bodies_and_unpaired_targets_are_ignored_even_with_rewired_calls() {
        let old = FixtureSide::new(
            &[
                (1, 4, 1, "caller"),
                (2, 0, 10, "same"),
                (3, 3, 10, "same"),
                (4, 3, 11, "survivor"),
            ],
            &[(1, 2, 0), (1, 3, 1)],
        );
        let new = FixtureSide::new(
            &[
                (11, 4, 1, "caller"),
                (12, 0, 10, "same"),
                (13, 3, 10, "same"),
            ],
            &[(11, 12, 0), (11, 13, 1)],
        );
        assert!(detect(&old, &new, &[(1, 11), (4, 12)]).is_empty());
    }
}
