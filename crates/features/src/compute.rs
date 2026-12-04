use std::collections::BTreeMap;

use plx::{FuncId, FunctionDetail, Plx, PlxError};
use rayon::prelude::{IntoParallelIterator, ParallelIterator};
use thiserror::Error;

use crate::graph::{call_graph_md_index, graph_features};
use crate::instructions::instruction_features;
use crate::references::{minhash, reference_features};
use crate::{GraphFeatures, InstructionFeatures, ReferenceFeatures};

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
    if cfg.ngram_size == 0 {
        return Err(FeatureError::InvalidConfig("n-gram size"));
    }
    if cfg.minhash_size == 0 {
        return Err(FeatureError::InvalidConfig("MinHash size"));
    }

    let (details, call_graph) =
        plx.with_snapshot(|reader| Ok((reader.all_details()?, reader.call_graph()?)))?;
    let symbols = details
        .iter()
        .filter_map(|detail| {
            let function = &detail.function;
            let name = function.name.as_ref().filter(|name| !name.is_empty())?;
            matches!(
                function.name_source.as_str(),
                "pdb" | "dwarf" | "export" | "import" | "fid"
            )
            .then(|| (function.id.0, name.clone()))
        })
        .collect();

    let functions: Vec<_> = details
        .into_par_iter()
        .map(|detail| {
            (
                detail.function.id,
                function_features(&detail, &symbols, cfg),
            )
        })
        .collect();
    Ok(FeatureSet {
        functions: functions.into_iter().collect(),
        call_graph_md_index: call_graph_md_index(&call_graph),
    })
}

fn function_features(
    detail: &FunctionDetail,
    symbols: &BTreeMap<i64, String>,
    cfg: &FeatureConfig,
) -> FunctionFeatures {
    let (instructions, blocks, labels) = instruction_features(detail, symbols, cfg.ngram_size);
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
