//! Detect bodies transferred between a standalone function and a matched host.

use std::collections::BTreeSet;

use plx::FuncId;

use super::{Context, body::moved_body};
use crate::{Evidence, FunctionMatch, MatchKind};

pub(super) fn moves(context: &Context<'_>, merged: &BTreeSet<FuncId>) -> Vec<FunctionMatch> {
    let mut result = Vec::new();
    for (standalone, embedded, matches, kind) in [
        (
            &context.old,
            &context.new,
            context.old_to_new,
            MatchKind::Inlined,
        ),
        (
            &context.new,
            &context.old,
            context.new_to_old,
            MatchKind::Extracted,
        ),
    ] {
        let embedded_names: BTreeSet<_> = embedded.names.values().collect();
        for function in standalone.functions {
            let body_id = function.id;
            if matches.contains_key(&body_id)
                || (kind == MatchKind::Inlined && merged.contains(&body_id))
                || standalone
                    .names
                    .get(&body_id)
                    .is_some_and(|name| embedded_names.contains(name))
            {
                continue;
            }
            let Some(body) = standalone.features.functions.get(&body_id) else {
                continue;
            };
            for caller in standalone.graph.callers_of(body_id) {
                let Some(&host) = matches.get(&caller) else {
                    continue;
                };
                let (Some(before), Some(after)) = (
                    standalone.features.functions.get(&caller),
                    embedded.features.functions.get(&host),
                ) else {
                    continue;
                };
                let Some(overlap) = moved_body(body, before, after) else {
                    continue;
                };

                let (old, new, old_caller, new_caller, old_callee, new_callee) =
                    if kind == MatchKind::Inlined {
                        (body_id, host, caller, host, Some(body_id), None)
                    } else {
                        (host, body_id, host, caller, None, Some(body_id))
                    };
                result.push(FunctionMatch {
                    old: Some(old),
                    new: Some(new),
                    kind,
                    stage: None,
                    similarity: overlap.score,
                    // Even complete overlap of the measured features is circumstantial.
                    confidence: 0.55 + 0.35 * overlap.score,
                    inputs: None,
                    evidence: vec![
                        Evidence::ChangedCall {
                            old_caller,
                            new_caller,
                            old_callee,
                            new_callee,
                        },
                        Evidence::MovedBody {
                            body_instructions: overlap.body_instructions,
                            added_instructions: overlap.added_instructions,
                            added_transitions: overlap.added_transitions,
                            added_references: overlap.added_references,
                        },
                    ],
                });
            }
        }
    }
    result.sort_by_key(|relation| (relation.old, relation.new));
    result
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use features::{FeatureSet, FunctionFeatures, GraphFeatures, InstructionFeatures};
    use plx::{Call, CallGraph, FunctionInfo};

    use super::super::RelationSide;
    use super::*;
    use crate::propagation::Graph;

    fn instructions(mnemonics: &[&str]) -> FunctionFeatures {
        let mut mnemonic_histogram = BTreeMap::new();
        for mnemonic in mnemonics {
            *mnemonic_histogram
                .entry((*mnemonic).to_owned())
                .or_default() += 1;
        }
        let mut mnemonic_ngrams = BTreeMap::new();
        for gram in mnemonics.windows(3) {
            *mnemonic_ngrams
                .entry(gram.iter().copied().map(str::to_owned).collect())
                .or_default() += 1;
        }
        FunctionFeatures {
            instructions: InstructionFeatures {
                byte_hash: 0,
                normalized_hash: String::new(),
                mnemonic_histogram,
                mnemonic_ngrams,
                prime_product: 1,
            },
            blocks: BTreeMap::new(),
            graph: GraphFeatures::default(),
            references: Default::default(),
            minhash: vec![],
        }
    }

    fn function(id: i64, n_insns: i64) -> FunctionInfo {
        FunctionInfo {
            id: FuncId(id),
            entry_rva: id * 16,
            name: None,
            name_source: "inferred".into(),
            demangled: None,
            size: n_insns,
            n_blocks: 1,
            n_insns,
            flags: 0,
        }
    }

    #[test]
    fn detects_each_supported_host_and_reverses_for_extraction() {
        let standalone = [function(1, 4), function(2, 4), function(3, 4)];
        let embedded = [function(11, 6), function(12, 6), function(13, 1)];
        let body = FuncId(3);
        let without_body = instructions(&["cmp", "call", "test", "ret"]);
        let with_body = instructions(&["cmp", "xor", "lea", "imul", "test", "ret"]);
        let standalone_features = FeatureSet {
            functions: [
                (FuncId(1), without_body.clone()),
                (FuncId(2), without_body),
                (body, instructions(&["xor", "lea", "imul", "ret"])),
            ]
            .into(),
            call_graph_md_index: 0.0,
        };
        let embedded_features = FeatureSet {
            functions: [
                (FuncId(11), with_body.clone()),
                (FuncId(12), with_body),
                (FuncId(13), instructions(&["ret"])),
            ]
            .into(),
            call_graph_md_index: 0.0,
        };
        let standalone_graph = Graph::new(&CallGraph {
            function_ids: standalone.iter().map(|function| function.id).collect(),
            calls: [FuncId(1), FuncId(2)]
                .map(|caller_id| Call {
                    caller_id,
                    site_index: 0,
                    site_rva: 0,
                    callee_id: Some(body),
                    callee_ext: None,
                    kind: "direct".into(),
                })
                .into(),
        });
        let embedded_graph = Graph::new(&CallGraph {
            function_ids: embedded.iter().map(|function| function.id).collect(),
            calls: vec![],
        });
        let old_to_new = [(FuncId(1), FuncId(11)), (FuncId(2), FuncId(12))].into();
        let new_to_old = [(FuncId(11), FuncId(1)), (FuncId(12), FuncId(2))].into();
        let old_names = [(body, "fixture_helper".into())].into();
        let no_names = BTreeMap::new();
        let mut context = Context {
            old: RelationSide {
                functions: &standalone,
                features: &standalone_features,
                graph: &standalone_graph,
                names: &old_names,
            },
            new: RelationSide {
                functions: &embedded,
                features: &embedded_features,
                graph: &embedded_graph,
                names: &no_names,
            },
            old_to_new: &old_to_new,
            new_to_old: &new_to_old,
        };
        let none_merged = BTreeSet::new();
        let inlined = moves(&context, &none_merged);
        assert_eq!(inlined.len(), 2, "{inlined:?}");
        for (relation, (old_caller, host)) in inlined.iter().zip([(1, 11), (2, 12)]) {
            assert_eq!(
                (relation.old, relation.new, relation.kind),
                (Some(body), Some(FuncId(host)), MatchKind::Inlined)
            );
            assert_eq!(relation.stage, None);
            assert!(relation.confidence > 0.0 && relation.confidence < 1.0);
            assert_eq!(
                relation.evidence[0],
                Evidence::ChangedCall {
                    old_caller: FuncId(old_caller),
                    new_caller: FuncId(host),
                    old_callee: Some(body),
                    new_callee: None,
                }
            );
            assert_eq!(
                relation.evidence[1],
                Evidence::MovedBody {
                    body_instructions: 3,
                    added_instructions: 3,
                    added_transitions: 2,
                    added_references: 0,
                }
            );
        }

        assert!(moves(&context, &[body].into()).is_empty());
        let surviving_names = [(FuncId(13), "fixture_helper".into())].into();
        context.new.names = &surviving_names;
        assert!(moves(&context, &none_merged).is_empty());
        context.new.names = &no_names;

        let reversed = Context {
            old: context.new,
            new: context.old,
            old_to_new: context.new_to_old,
            new_to_old: context.old_to_new,
        };
        let extracted = moves(&reversed, &none_merged);
        assert_eq!(extracted.len(), 2, "{extracted:?}");
        for (relation, (host, new_caller)) in extracted.iter().zip([(11, 1), (12, 2)]) {
            assert_eq!(
                (relation.old, relation.new, relation.kind),
                (Some(FuncId(host)), Some(body), MatchKind::Extracted)
            );
            assert_eq!(
                relation.evidence[0],
                Evidence::ChangedCall {
                    old_caller: FuncId(host),
                    new_caller: FuncId(new_caller),
                    old_callee: None,
                    new_callee: Some(body),
                }
            );
        }
    }
}
