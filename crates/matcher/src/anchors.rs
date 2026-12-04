//! Select independent, one-to-one anchors with explicit matching evidence.

use std::collections::{BTreeMap, BTreeSet};

use features::{FeatureSet, FunctionFeatures, ReferenceFeatures};
use plx::{FuncId, FunctionInfo};

use crate::names::canonical_name;
use crate::{Anchor, Evidence, Stage};

type Pair = (FuncId, FuncId);
type Names = BTreeMap<FuncId, String>;
type ReferenceKey<'a> = (
    &'a BTreeSet<String>,
    &'a BTreeSet<String>,
    &'a BTreeSet<String>,
);

pub(crate) fn anchors(
    old: &[FunctionInfo],
    new: &[FunctionInfo],
    old_features: &FeatureSet,
    new_features: &FeatureSet,
) -> Vec<Anchor> {
    let old_names = trusted_names(old);
    let new_names = trusted_names(new);
    let mut selection = Selection::default();
    let names = (&old_names, &new_names);
    selection.add(
        Stage::AnchorName,
        unique_pairs(
            old_names.iter().map(|(&id, name)| (name, id)),
            new_names.iter().map(|(&id, name)| (name, id)),
        )
        .map(|(pair, name)| (pair, Evidence::Name(name.clone()))),
        names,
    );

    let old_code = || available_features(old, old_features).filter(|(f, _)| f.n_insns > 0);
    let new_code = || available_features(new, new_features).filter(|(f, _)| f.n_insns > 0);
    let byte_matches = unique_pairs(
        old_code().map(|(f, features)| (features.instructions.byte_hash, f.id)),
        new_code().map(|(f, features)| (features.instructions.byte_hash, f.id)),
    )
    .map(|(pair, hash)| (pair, Evidence::ByteHash(hash)));
    let normalized_matches = unique_pairs(
        old_code().filter_map(normalized_key),
        new_code().filter_map(normalized_key),
    )
    .map(|(pair, hash)| (pair, Evidence::NormalizedHash(hash.to_owned())));
    selection.add(
        Stage::AnchorHash,
        byte_matches.chain(normalized_matches),
        names,
    );

    let references = unique_pairs(
        available_features(old, old_features).filter_map(reference_key),
        available_features(new, new_features).filter_map(reference_key),
    );
    selection.add(
        Stage::AnchorRef,
        references.filter_map(|(pair @ (old, new), (strings, constants, imports))| {
            if strings.is_empty()
                && imports.is_empty()
                && !similar_mnemonics(&old_features.functions[&old], &new_features.functions[&new])
            {
                return None;
            }
            Some((
                pair,
                Evidence::UniqueReferences(ReferenceFeatures {
                    strings: strings.clone(),
                    constants: constants.clone(),
                    imports: imports.clone(),
                }),
            ))
        }),
        names,
    );

    selection
        .anchors
        .sort_by_key(|anchor| (anchor.old, anchor.new));
    selection.anchors
}

fn trusted_names(functions: &[FunctionInfo]) -> Names {
    functions
        .iter()
        .filter_map(|function| canonical_name(function).map(|name| (function.id, name)))
        .collect()
}

fn available_features<'a>(
    functions: &'a [FunctionInfo],
    features: &'a FeatureSet,
) -> impl Iterator<Item = (&'a FunctionInfo, &'a FunctionFeatures)> {
    functions.iter().filter_map(|function| {
        features
            .functions
            .get(&function.id)
            .map(|features| (function, features))
    })
}

fn normalized_key<'a>(
    (function, features): (&FunctionInfo, &'a FunctionFeatures),
) -> Option<(&'a str, FuncId)> {
    let hash = &features.instructions.normalized_hash;
    (!hash.is_empty()).then_some((hash.as_str(), function.id))
}

fn reference_key<'a>(
    (function, features): (&FunctionInfo, &'a FunctionFeatures),
) -> Option<(ReferenceKey<'a>, FuncId)> {
    let ReferenceFeatures {
        strings,
        constants,
        imports,
    } = &features.references;
    (!strings.is_empty() || !constants.is_empty() || !imports.is_empty())
        .then_some(((strings, constants, imports), function.id))
}

fn similar_mnemonics(old: &FunctionFeatures, new: &FunctionFeatures) -> bool {
    // Literal constants can coincide in unrelated code. Corroborate them with
    // equal mnemonic counts, allowing a simple frame setup/teardown to change
    // the counts for a single-block function.
    let old_counts = &old.instructions.mnemonic_histogram;
    let new_counts = &new.instructions.mnemonic_histogram;
    !old_counts.is_empty()
        && !new_counts.is_empty()
        && (old_counts == new_counts
            || (old.graph.blocks == 1
                && new.graph.blocks == 1
                && (adds_frame_mnemonics(old_counts, new_counts)
                    || adds_frame_mnemonics(new_counts, old_counts))))
}

fn adds_frame_mnemonics(base: &BTreeMap<String, u32>, framed: &BTreeMap<String, u32>) -> bool {
    let frame = ["push", "mov", "pop"];
    frame.into_iter().all(|mnemonic| {
        let base = base.get(mnemonic).copied().unwrap_or(0);
        let framed = framed.get(mnemonic).copied().unwrap_or(0);
        framed.checked_sub(base) == Some(1)
    }) && base
        .iter()
        .filter(|(mnemonic, _)| !frame.contains(&mnemonic.as_str()))
        .eq(framed
            .iter()
            .filter(|(mnemonic, _)| !frame.contains(&mnemonic.as_str())))
}

fn unique_keys<K: Ord>(keys: impl IntoIterator<Item = (K, FuncId)>) -> BTreeMap<K, Option<FuncId>> {
    let mut unique = BTreeMap::new();
    for (key, id) in keys {
        unique
            .entry(key)
            .and_modify(|id| *id = None)
            .or_insert(Some(id));
    }
    unique
}

fn unique_pairs<K: Ord>(
    old: impl IntoIterator<Item = (K, FuncId)>,
    new: impl IntoIterator<Item = (K, FuncId)>,
) -> impl Iterator<Item = (Pair, K)> {
    // Build uniqueness indexes before considering matches from stronger stages.
    let new = unique_keys(new);
    unique_keys(old).into_iter().filter_map(move |(key, old)| {
        let old = old?;
        let new = new.get(&key).copied().flatten()?;
        Some(((old, new), key))
    })
}

#[derive(Default)]
struct Selection {
    reserved_old: BTreeSet<FuncId>,
    reserved_new: BTreeSet<FuncId>,
    anchors: Vec<Anchor>,
}

impl Selection {
    fn add(
        &mut self,
        stage: Stage,
        proposals: impl IntoIterator<Item = (Pair, Evidence)>,
        (old_names, new_names): (&Names, &Names),
    ) {
        let mut candidates = BTreeMap::<Pair, Vec<Evidence>>::new();
        for ((old, new), evidence) in proposals {
            if self.reserved_old.contains(&old) || self.reserved_new.contains(&new) {
                continue;
            }
            if let (Some(old_name), Some(new_name)) = (old_names.get(&old), new_names.get(&new))
                && old_name != new_name
            {
                continue;
            }
            candidates.entry((old, new)).or_default().push(evidence);
        }

        let mut old_counts = BTreeMap::<_, usize>::new();
        let mut new_counts = BTreeMap::<_, usize>::new();
        for &(old, new) in candidates.keys() {
            *old_counts.entry(old).or_default() += 1;
            *new_counts.entry(new).or_default() += 1;
        }
        for ((old, new), evidence) in candidates {
            // A weaker stage must not decide a conflicting stronger anchor.
            self.reserved_old.insert(old);
            self.reserved_new.insert(new);
            if old_counts[&old] == 1 && new_counts[&new] == 1 {
                self.anchors.push(Anchor {
                    old,
                    new,
                    stage,
                    evidence,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use features::{GraphFeatures, InstructionFeatures};
    use proptest::prelude::*;

    use super::*;

    fn function(id: i64, name: Option<&str>) -> FunctionInfo {
        FunctionInfo {
            id: FuncId(id),
            entry_rva: id * 4,
            name: name.map(str::to_owned),
            name_source: if name.is_some() { "pdb" } else { "inferred" }.to_owned(),
            demangled: None,
            size: 4,
            n_blocks: 1,
            n_insns: 1,
            flags: 0,
        }
    }

    fn features(rows: &[(i64, u64, &str)]) -> FeatureSet {
        FeatureSet {
            functions: rows
                .iter()
                .map(|&(id, byte_hash, normalized_hash)| {
                    (
                        FuncId(id),
                        FunctionFeatures {
                            instructions: InstructionFeatures {
                                byte_hash,
                                normalized_hash: normalized_hash.to_owned(),
                                mnemonic_histogram: BTreeMap::new(),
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
        }
    }

    fn set_refs(features: &mut FeatureSet, id: i64, refs: ReferenceFeatures) {
        features.functions.get_mut(&FuncId(id)).unwrap().references = refs;
    }

    fn string_refs(value: &str) -> ReferenceFeatures {
        ReferenceFeatures {
            strings: BTreeSet::from([value.to_owned()]),
            ..ReferenceFeatures::default()
        }
    }

    type CandidateKeys = (u8, u64, u8, u8, u16);

    fn candidate_keys() -> impl Strategy<Value = Vec<CandidateKeys>> {
        // Small key spaces produce duplicate evidence and conflicting targets.
        prop::collection::vec((0..8u8, 0..8u64, 0..8u8, 0..8u8, any::<u16>()), 0..16)
    }

    fn candidate_side(
        first_id: i64,
        keys: &[CandidateKeys],
    ) -> (Vec<FunctionInfo>, Vec<FunctionInfo>, FeatureSet) {
        let names = [
            None,
            None,
            None,
            None,
            None,
            Some("a"),
            Some("b"),
            Some("c"),
        ];
        let hashes = ["", "", "h2", "h3", "h4", "h5", "h6", "h7"];
        let functions: Vec<_> = (first_id..)
            .zip(keys)
            .map(|(id, &(name, ..))| function(id, names[usize::from(name)]))
            .collect();
        let rows: Vec<_> = functions
            .iter()
            .zip(keys)
            .map(|(function, &(_, bytes, hash, _, _))| {
                (function.id.0, bytes, hashes[usize::from(hash)])
            })
            .collect();
        let mut features = features(&rows);
        for (function, &(_, _, _, reference, _)) in functions.iter().zip(keys) {
            if reference != 0 {
                set_refs(
                    &mut features,
                    function.id.0,
                    string_refs(&reference.to_string()),
                );
            }
        }

        let mut by_priority: Vec<_> = functions.iter().cloned().zip(keys).collect();
        by_priority.sort_by_key(|(_, key)| key.4);
        let permuted = by_priority
            .into_iter()
            .map(|(function, _)| function)
            .collect();
        (functions, permuted, features)
    }

    proptest! {
        #[test]
        fn anchors_are_permutation_invariant_and_one_to_one(
            old_keys in candidate_keys(),
            new_keys in candidate_keys(),
        ) {
            let (old, permuted_old, old_features) = candidate_side(1, &old_keys);
            let (new, permuted_new, new_features) = candidate_side(101, &new_keys);
            let result = anchors(&old, &new, &old_features, &new_features);
            let permuted = anchors(&permuted_old, &permuted_new, &old_features, &new_features);
            prop_assert_eq!(&result, &permuted);
            prop_assert_eq!(result.len(), result.iter().map(|anchor| anchor.old).collect::<BTreeSet<_>>().len());
            prop_assert_eq!(result.len(), result.iter().map(|anchor| anchor.new).collect::<BTreeSet<_>>().len());
        }
    }

    #[test]
    fn combines_independent_evidence_from_three_stages_in_id_order() {
        let old = [
            function(3, None),
            function(2, Some("label")),
            function(1, None),
        ];
        let new = [
            function(13, None),
            function(12, Some("label")),
            function(11, None),
        ];
        let mut old_features = features(&[(1, 71, "same"), (2, 72, "old"), (3, 73, "case-old")]);
        let mut new_features = features(&[(11, 71, "same"), (12, 74, "new"), (13, 75, "case-new")]);
        let refs = ReferenceFeatures {
            strings: BTreeSet::from(["example".to_owned()]),
            constants: BTreeSet::from(["0x23".to_owned()]),
            imports: BTreeSet::from(["test!label".to_owned()]),
        };
        set_refs(&mut old_features, 3, refs.clone());
        set_refs(&mut new_features, 13, refs.clone());

        let expected = [
            Anchor {
                old: FuncId(1),
                new: FuncId(11),
                stage: Stage::AnchorHash,
                evidence: vec![
                    Evidence::ByteHash(71),
                    Evidence::NormalizedHash("same".to_owned()),
                ],
            },
            Anchor {
                old: FuncId(2),
                new: FuncId(12),
                stage: Stage::AnchorName,
                evidence: vec![Evidence::Name("label".to_owned())],
            },
            Anchor {
                old: FuncId(3),
                new: FuncId(13),
                stage: Stage::AnchorRef,
                evidence: vec![Evidence::UniqueReferences(refs)],
            },
        ];
        assert_eq!(anchors(&old, &new, &old_features, &new_features), expected);
        let (mut old, mut new) = (old, new);
        old.reverse();
        new.reverse();
        assert_eq!(anchors(&old, &new, &old_features, &new_features), expected);
    }

    #[test]
    fn consumed_name_anchor_does_not_make_duplicate_hashes_or_references_unique() {
        let old = [function(1, Some("label")), function(2, None)];
        let new = [function(11, Some("label")), function(12, None)];
        let mut old_features = features(&[(1, 42, "same"), (2, 42, "same")]);
        let mut new_features = features(&[(11, 99, "other"), (12, 42, "same")]);
        set_refs(&mut old_features, 1, string_refs("duplicate"));
        set_refs(&mut old_features, 2, string_refs("duplicate"));
        set_refs(&mut new_features, 12, string_refs("duplicate"));

        let result = anchors(&old, &new, &old_features, &new_features);
        assert!(matches!(
            result.as_slice(),
            [Anchor {
                old: FuncId(1),
                new: FuncId(11),
                stage: Stage::AnchorName,
                ..
            }]
        ));
    }

    #[test]
    fn contradictory_hashes_leave_endpoints_unresolved_by_references() {
        let old = [function(1, None)];
        let new = [function(11, None), function(12, None)];
        let mut old_features = features(&[(1, 50, "normalized")]);
        let mut new_features = features(&[(11, 50, "differing"), (12, 70, "normalized")]);
        set_refs(&mut old_features, 1, string_refs("ref"));
        set_refs(&mut new_features, 11, string_refs("ref"));

        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());
        assert!(anchors(&new, &old, &new_features, &old_features).is_empty());
    }

    #[test]
    fn incompatible_trusted_names_block_equal_lower_stage_evidence() {
        let old = [function(1, Some("left_name"))];
        let mut new = [function(11, Some("right_name"))];
        let mut old_features = features(&[(1, 50, "same")]);
        let mut new_features = features(&[(11, 50, "same")]);
        set_refs(&mut old_features, 1, string_refs("same"));
        set_refs(&mut new_features, 11, string_refs("same"));

        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());
        new[0].name_source = "inferred".to_owned();
        assert!(matches!(
            anchors(&old, &new, &old_features, &new_features).as_slice(),
            [Anchor {
                stage: Stage::AnchorHash,
                ..
            }]
        ));
    }

    #[test]
    fn constant_only_anchors_need_corroborating_mnemonics() {
        let old = [function(1, None)];
        let new = [function(11, None)];
        let mut old_features = features(&[(1, 50, "old")]);
        let mut new_features = features(&[(11, 60, "new")]);
        let refs = ReferenceFeatures {
            constants: BTreeSet::from(["0x20".to_owned()]),
            ..ReferenceFeatures::default()
        };
        set_refs(&mut old_features, 1, refs.clone());
        set_refs(&mut new_features, 11, refs);
        old_features
            .functions
            .get_mut(&FuncId(1))
            .unwrap()
            .instructions
            .mnemonic_histogram = BTreeMap::from([("ret".to_owned(), 1)]);
        let new_histogram = &mut new_features
            .functions
            .get_mut(&FuncId(11))
            .unwrap()
            .instructions
            .mnemonic_histogram;
        new_histogram.insert("nop".to_owned(), 1);
        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());

        new_features
            .functions
            .get_mut(&FuncId(11))
            .unwrap()
            .instructions
            .mnemonic_histogram = BTreeMap::from([("ret".to_owned(), 1)]);
        assert!(matches!(
            anchors(&old, &new, &old_features, &new_features).as_slice(),
            [Anchor {
                stage: Stage::AnchorRef,
                ..
            }]
        ));
    }

    #[test]
    fn constant_only_anchors_tolerate_single_block_frame_mnemonics() {
        let old = [function(1, None)];
        let new = [function(11, None)];
        let mut old_features = features(&[(1, 50, "old")]);
        let mut new_features = features(&[(11, 60, "new")]);
        let refs = ReferenceFeatures {
            constants: BTreeSet::from(["0x20".to_owned()]),
            ..ReferenceFeatures::default()
        };
        set_refs(&mut old_features, 1, refs.clone());
        set_refs(&mut new_features, 11, refs);
        let old_body = old_features.functions.get_mut(&FuncId(1)).unwrap();
        old_body.graph.blocks = 1;
        old_body.instructions.mnemonic_histogram = BTreeMap::from([("ret".to_owned(), 1)]);
        let new_body = new_features.functions.get_mut(&FuncId(11)).unwrap();
        new_body.graph.blocks = 1;
        new_body.instructions.mnemonic_histogram = ["push", "mov", "pop", "ret"]
            .map(|mnemonic| (mnemonic.to_owned(), 1))
            .into();

        assert!(matches!(
            anchors(&old, &new, &old_features, &new_features).as_slice(),
            [Anchor {
                stage: Stage::AnchorRef,
                ..
            }]
        ));
        assert!(matches!(
            anchors(&new, &old, &new_features, &old_features).as_slice(),
            [Anchor {
                stage: Stage::AnchorRef,
                ..
            }]
        ));

        let new_body = new_features.functions.get_mut(&FuncId(11)).unwrap();
        new_body.graph.blocks = 2;
        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());
        let new_body = new_features.functions.get_mut(&FuncId(11)).unwrap();
        new_body.graph.blocks = 1;
        new_body.instructions.mnemonic_histogram.remove("pop");
        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());
    }

    #[test]
    fn empty_bodies_and_uncategorized_reference_values_are_not_hash_anchors() {
        let mut old = [function(1, None)];
        let mut new = [function(11, None)];
        old[0].n_insns = 0;
        new[0].n_insns = 0;
        let mut old_features = features(&[(1, 50, "empty")]);
        let mut new_features = features(&[(11, 50, "empty")]);
        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());

        set_refs(&mut old_features, 1, string_refs("0x20"));
        set_refs(
            &mut new_features,
            11,
            ReferenceFeatures {
                constants: BTreeSet::from(["0x20".to_owned()]),
                ..ReferenceFeatures::default()
            },
        );
        assert!(anchors(&old, &new, &old_features, &new_features).is_empty());
    }
}
