//! Function matching.

mod anchors;
mod assignment;
mod confidence;
mod matching;
mod names;
mod propagation;
mod recall;
mod relations;
mod similarity;

use features::{FeatureSet, ReferenceFeatures};
use plx::{FuncId, Plx, PlxError};

pub use confidence::{ConfidenceInputs, ConfidenceWeights};
pub use similarity::MatchWeights;

/// An analyzed artifact and the features computed from that artifact.
pub struct Side<'a> {
    pub plx: &'a Plx,
    pub features: &'a FeatureSet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    AnchorName,
    AnchorHash,
    AnchorRef,
    Propagation,
    Assignment,
    Plugin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    Name(String),
    ByteHash(u64),
    NormalizedHash(String),
    UniqueReferences(ReferenceFeatures),
    Caller(FuncId, FuncId),
    Callee(FuncId, FuncId),
    CallSite {
        old_caller: FuncId,
        new_caller: FuncId,
        index: i64,
    },
    FeatureSimilarity,
    PluginSeed,
    ChangedCall {
        old_caller: FuncId,
        new_caller: FuncId,
        old_callee: Option<FuncId>,
        new_callee: Option<FuncId>,
    },
    MovedBody {
        body_instructions: u64,
        added_instructions: u64,
        added_transitions: usize,
        added_references: usize,
    },
    MergedBody {
        normalized: bool,
        byte_identical: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub old: FuncId,
    pub new: FuncId,
    pub stage: Stage,
    pub evidence: Vec<Evidence>,
}

/// Finds one-to-one anchors in name, exact hash, and unique reference stages.
/// The result is ordered by the old and new function identifiers.
pub fn match_anchors(old: Side<'_>, new: Side<'_>) -> Result<Vec<Anchor>, PlxError> {
    let old_functions = old.plx.functions()?;
    let new_functions = new.plx.functions()?;
    Ok(anchors::anchors(
        &old_functions,
        &new_functions,
        old.features,
        new.features,
    ))
}

#[derive(Clone, Debug)]
pub struct MatchConfig {
    /// Minimum feature similarity for candidates without call graph support.
    pub min_similarity: f64,
    /// Maximum number of assignment candidates kept per old function.
    pub top_k: usize,
    /// Caller-supplied one-to-one seeds, applied before the automatic anchors.
    pub seed_pairs: Vec<(FuncId, FuncId)>,
    pub weights: MatchWeights,
    pub confidence: ConfidenceWeights,
}

impl Default for MatchConfig {
    fn default() -> Self {
        Self {
            min_similarity: 0.56,
            top_k: 16,
            seed_pairs: Vec::new(),
            weights: MatchWeights::default(),
            confidence: ConfidenceWeights::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchKind {
    Matched,
    Added,
    Removed,
    Inlined,
    Extracted,
    Merged,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FunctionMatch {
    pub old: Option<FuncId>,
    pub new: Option<FuncId>,
    pub kind: MatchKind,
    pub stage: Option<Stage>,
    pub similarity: f64,
    pub confidence: f64,
    /// Margin and neighbor agreement behind `confidence` for one-to-one matches.
    pub inputs: Option<ConfidenceInputs>,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MatchStats {
    pub old_functions: usize,
    pub new_functions: usize,
    pub anchors: usize,
    pub propagated: usize,
    pub assigned: usize,
    pub plugin_seeds: usize,
    pub inlined: usize,
    pub extracted: usize,
    pub merged: usize,
    pub added: usize,
    pub removed: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatchResult {
    pub matches: Vec<FunctionMatch>,
    pub stats: MatchStats,
}

/// Finds one-to-one pairs, then records additional function relations and changes.
/// Sorted by old and new function ID, with new-only entries last. Missing and
/// conflicting plugin seeds are ignored.
pub fn match_functions(
    old: Side<'_>,
    new: Side<'_>,
    config: &MatchConfig,
) -> Result<MatchResult, PlxError> {
    let read = |side: &Side<'_>| {
        side.plx
            .with_snapshot(|plx| Ok((plx.functions()?, plx.call_graph()?)))
    };
    let (old_functions, old_calls) = read(&old)?;
    let (new_functions, new_calls) = read(&new)?;
    Ok(matching::run(
        matching::Input {
            functions: &old_functions,
            calls: &old_calls,
            features: old.features,
        },
        matching::Input {
            functions: &new_functions,
            calls: &new_calls,
            features: new.features,
        },
        config,
    ))
}

pub(crate) struct Candidate {
    pub(crate) old: FuncId,
    pub(crate) new: FuncId,
    pub(crate) similarity: f64,
    pub(crate) confidence: f64,
    pub(crate) inputs: ConfidenceInputs,
    pub(crate) evidence: Vec<Evidence>,
}
