//! Structural diffs for a pair of functions.

mod assignment;
mod ast;
mod blocks;
mod edges;
mod function;
mod inlining;
mod instructions;
mod prepare;

use std::collections::{BTreeMap, BTreeSet};

use plx::{Block, Edge, FuncId, FunctionDetail, Instruction};

pub use ast::{AstEdit, AstEditDetail, AstEditEndpoint, AstEditKind, diff_ast};
pub use function::diff_function;
pub use inlining::equivalent_after_inlining;

/// Names and pairings used to identify the same callee across the two PLXs.
#[derive(Clone, Debug, Default)]
pub struct CalleeMap {
    pub old_names: BTreeMap<FuncId, String>,
    pub new_names: BTreeMap<FuncId, String>,
    pub old_to_new: BTreeMap<FuncId, FuncId>,
}

/// Borrows a callee map and indexes its reverse pairs once for a batch of diffs.
pub struct CalleeLookup<'a> {
    map: &'a CalleeMap,
    new_to_old: BTreeMap<FuncId, FuncId>,
}

impl CalleeMap {
    pub fn lookup(&self) -> CalleeLookup<'_> {
        let mut new_to_old = BTreeMap::new();
        for (&old, &new) in &self.old_to_new {
            new_to_old.entry(new).or_insert(old);
        }
        CalleeLookup {
            map: self,
            new_to_old,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DiffConfig {
    /// Maximum number of candidates retained per old block before assignment.
    pub top_k: usize,
    /// Cost of leaving a block unmatched on either side.
    pub deletion_cost: f64,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            top_k: 8,
            deletion_cost: 0.38,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockStatus {
    Unchanged,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BlockMatch {
    pub old: Option<i64>,
    pub new: Option<i64>,
    pub status: BlockStatus,
    pub cost: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeChangeKind {
    Added,
    Removed,
    Retargeted,
    Inverted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EdgeChange {
    pub kind: EdgeChangeKind,
    pub old: Option<Edge>,
    pub new: Option<Edge>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditKind {
    Added,
    Removed,
    Modified,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstructionView {
    pub block: i64,
    pub rva: i64,
    pub mnemonic: String,
    pub text: String,
    pub normalized: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperandEdit {
    pub kind: EditKind,
    /// Index within the normalized operand tokens, excluding the mnemonic.
    pub old_index: Option<usize>,
    pub new_index: Option<usize>,
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InsnEdit {
    pub kind: EditKind,
    pub old: Option<InstructionView>,
    pub new: Option<InstructionView>,
    pub operands: Vec<OperandEdit>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallSite {
    pub rva: i64,
    pub target: String,
    pub kind: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DiffSummary {
    pub old_blocks: usize,
    pub new_blocks: usize,
    pub blocks_added: usize,
    pub blocks_removed: usize,
    pub blocks_modified: usize,
    pub edges_changed: usize,
    pub insns_changed: usize,
    /// Minimum insertion/deletion distance, counting a replacement as two edits.
    pub instruction_distance: usize,
    pub calls_added: Vec<CallSite>,
    pub calls_removed: Vec<CallSite>,
    /// Every resolved call site in the old function, ordered by RVA.
    pub old_calls: Vec<CallSite>,
    /// Every resolved call site in the new function, ordered by RVA.
    pub new_calls: Vec<CallSite>,
    pub ir_changed: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FunctionDiff {
    pub old: FuncId,
    pub new: FuncId,
    pub changed: bool,
    pub layout_only: bool,
    pub blocks: Vec<BlockMatch>,
    pub edges: Vec<EdgeChange>,
    pub insns: Vec<InsnEdit>,
    pub summary: DiffSummary,
}

#[derive(Clone)]
pub(crate) struct PreparedInsn<'a> {
    pub(crate) instruction: &'a Instruction,
    pub(crate) token: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct RefKey {
    pub(crate) kind: String,
    pub(crate) value: String,
}

pub(crate) struct PreparedBlock<'a> {
    pub(crate) block: &'a Block,
    pub(crate) instructions: Vec<PreparedInsn<'a>>,
    pub(crate) references: BTreeSet<RefKey>,
    pub(crate) calls: BTreeSet<String>,
}

pub(crate) struct Prepared<'a> {
    pub(crate) detail: &'a FunctionDetail,
    pub(crate) blocks: BTreeMap<i64, PreparedBlock<'a>>,
    calls: BTreeMap<String, Vec<CallSite>>,
}
