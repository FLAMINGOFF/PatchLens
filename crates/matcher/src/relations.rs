//! Classify functions left over after one-to-one matching.

mod body;
mod merged;
mod moves;

use std::collections::{BTreeMap, BTreeSet};

use features::FeatureSet;
use plx::{FuncId, FunctionInfo};

use crate::propagation::Graph;
use crate::{FunctionMatch, MatchKind, MatchResult};

pub(crate) struct RelationSide<'a> {
    pub(crate) functions: &'a [FunctionInfo],
    pub(crate) features: &'a FeatureSet,
    pub(crate) graph: &'a Graph,
    pub(crate) names: &'a BTreeMap<FuncId, String>,
}

pub(crate) struct Context<'a> {
    pub(crate) old: RelationSide<'a>,
    pub(crate) new: RelationSide<'a>,
    pub(crate) old_to_new: &'a BTreeMap<FuncId, FuncId>,
    pub(crate) new_to_old: &'a BTreeMap<FuncId, FuncId>,
}

pub(crate) fn complete(context: Context<'_>, result: &mut MatchResult) {
    if context.old.functions.len() == context.old_to_new.len()
        && context.new.functions.len() == context.new_to_old.len()
    {
        return;
    }

    let merged = merged::merged(&context);
    let mut explained_old: BTreeSet<_> =
        merged.iter().filter_map(|relation| relation.old).collect();
    let moved = moves::moves(&context, &explained_old);
    let mut explained_new = BTreeSet::new();
    for relation in &moved {
        match relation.kind {
            MatchKind::Inlined => {
                explained_old.extend(relation.old);
                result.stats.inlined += 1;
            }
            MatchKind::Extracted => {
                explained_new.extend(relation.new);
                result.stats.extracted += 1;
            }
            _ => unreachable!("moved bodies have an inline or extraction relation"),
        }
    }
    result.stats.merged = merged.len();
    result.matches.extend(merged);
    result.matches.extend(moved);

    for function in context.old.functions {
        let id = function.id;
        if !context.old_to_new.contains_key(&id) && !explained_old.contains(&id) {
            result
                .matches
                .push(unmatched(Some(id), None, MatchKind::Removed));
            result.stats.removed += 1;
        }
    }
    for function in context.new.functions {
        let id = function.id;
        if !context.new_to_old.contains_key(&id) && !explained_new.contains(&id) {
            result
                .matches
                .push(unmatched(None, Some(id), MatchKind::Added));
            result.stats.added += 1;
        }
    }
}

fn unmatched(old: Option<FuncId>, new: Option<FuncId>, kind: MatchKind) -> FunctionMatch {
    FunctionMatch {
        old,
        new,
        kind,
        stage: None,
        similarity: 0.0,
        confidence: 0.0,
        inputs: None,
        evidence: Vec::new(),
    }
}
