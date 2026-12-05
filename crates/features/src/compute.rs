use std::collections::BTreeMap;

use plx::{FuncId, FunctionDetail, Plx, PlxError};
use rayon::prelude::{IntoParallelIterator, ParallelIterator};
use thiserror::Error;

use crate::graph::{call_graph_md_index, graph_features};
use crate::instructions::instruction_features;
use crate::references::{minhash, reference_features};
use crate::{GraphFeatures, InstructionFeatures, ReferenceFeatures};

// Bound live function bodies while retaining whole-program feature and symbol indexes.
const FEATURE_BATCH: usize = 512;

/// Parameters that determine the contents of function signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeatureConfig {
    pub ngram_size: usize,
    pub wl_rounds: usize,
    pub minhash_size: usize,
}

impl Default for FeatureConfig {
    fn default() -> Self {
        Self {
            ngram_size: 3,
            wl_rounds: 3,
            minhash_size: 64,
        }
    }
}

#[derive(Debug, Error)]
pub enum FeatureError {
    #[error(transparent)]
    Read(#[from] PlxError),
    #[error("feature configuration must use a positive {0}")]
    InvalidConfig(&'static str),
}

#[derive(Clone, Debug, PartialEq)]
pub struct FunctionFeatures {
    pub instructions: InstructionFeatures,
    pub blocks: BTreeMap<i64, InstructionFeatures>,
    pub graph: GraphFeatures,
    pub references: ReferenceFeatures,
    pub minhash: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FeatureSet {
    pub functions: BTreeMap<FuncId, FunctionFeatures>,
    pub call_graph_md_index: f64,
}

/// Computes features for a single consistent PLX snapshot in function ID order.
pub fn compute(plx: &Plx, cfg: &FeatureConfig) -> Result<FeatureSet, FeatureError> {
    compute_impl(plx, cfg, true)
}

/// Computes the whole-program signatures used by function matching.
///
/// Per-block instruction features are omitted; CFG hashing and every aggregate
/// feature retain the same values as [`compute`].
pub fn compute_for_matching(plx: &Plx, cfg: &FeatureConfig) -> Result<FeatureSet, FeatureError> {
    compute_impl(plx, cfg, false)
}

fn compute_impl(
    plx: &Plx,
    cfg: &FeatureConfig,
    keep_blocks: bool,
) -> Result<FeatureSet, FeatureError> {
    if cfg.ngram_size == 0 {
        return Err(FeatureError::InvalidConfig("n-gram size"));
    }
    if cfg.minhash_size == 0 {
        return Err(FeatureError::InvalidConfig("MinHash size"));
    }

    Ok(plx.with_snapshot(|reader| {
        let metadata = reader.functions()?;
        let ids: Vec<_> = metadata.iter().map(|function| function.id).collect();
        let symbols = metadata
            .into_iter()
            .filter_map(|function| {
                let name = function.name.filter(|name| !name.is_empty())?;
                matches!(
                    function.name_source.as_str(),
                    "pdb" | "dwarf" | "export" | "import" | "fid"
                )
                .then_some((function.id.0, name))
            })
            .collect();

        let mut functions = BTreeMap::new();
        for ids in ids.chunks(FEATURE_BATCH) {
            let batch: Vec<_> = reader
                .details_for_ids(ids)?
                .into_par_iter()
                .map(|detail| {
                    (
                        detail.function.id,
                        function_features(&detail, &symbols, cfg, keep_blocks),
                    )
                })
                .collect();
            functions.extend(batch);
        }
        Ok(FeatureSet {
            functions,
            call_graph_md_index: call_graph_md_index(&reader.call_graph()?),
        })
    })?)
}

fn function_features(
    detail: &FunctionDetail,
    symbols: &BTreeMap<i64, String>,
    cfg: &FeatureConfig,
    keep_blocks: bool,
) -> FunctionFeatures {
    let (instructions, blocks, labels) =
        instruction_features(detail, symbols, cfg.ngram_size, keep_blocks);
    let graph = graph_features(detail, &labels, cfg.wl_rounds);
    let references = reference_features(detail);
    let minhash = minhash(&instructions, &references, cfg.minhash_size);
    FunctionFeatures {
        instructions,
        blocks,
        graph,
        references,
        minhash,
    }
}
