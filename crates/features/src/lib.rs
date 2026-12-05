//! Function and basic block features.

mod compute;
mod graph;
mod instructions;
mod normalization;
mod references;

pub use compute::{
    FeatureConfig, FeatureError, FeatureSet, FunctionFeatures, compute, compute_for_matching,
};
pub use graph::GraphFeatures;
pub use instructions::InstructionFeatures;
pub use normalization::{MissingStackSlot, Operand, normalize_insn, normalized_hash};
pub use references::ReferenceFeatures;
