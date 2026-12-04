//! Function and basic block features.

mod normalization;

pub use normalization::{MissingStackSlot, Operand, normalize_insn, normalized_hash};
