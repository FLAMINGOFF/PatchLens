//! Function matching.

mod anchors;
mod names;

use features::{FeatureSet, ReferenceFeatures};
use plx::{FuncId, Plx, PlxError};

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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    Name(String),
    ByteHash(u64),
    NormalizedHash(String),
    UniqueReferences(ReferenceFeatures),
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
