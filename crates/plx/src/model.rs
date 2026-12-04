/// The function identifier stored in a PLX database.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FuncId(pub i64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub sha256: String,
    pub file_name: String,
    pub file_size: i64,
    pub format: String,
    pub arch: String,
    pub bits: i64,
    pub endian: String,
    pub image_base: i64,
    pub compiler: Option<String>,
    pub symbol_source: String,
    pub debug_id: Option<String>,
    pub version_info: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionInfo {
    pub id: FuncId,
    pub entry_rva: i64,
    pub name: Option<String>,
    pub name_source: String,
    pub demangled: Option<String>,
    pub size: i64,
    pub n_blocks: i64,
    pub n_insns: i64,
    pub flags: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionChunk {
    pub function_id: FuncId,
    pub start_rva: i64,
    /// Exclusive end of the chunk.
    pub end_rva: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub id: i64,
    pub function_id: FuncId,
    pub start_rva: i64,
    /// Exclusive end of the block.
    pub end_rva: i64,
    pub n_insns: i64,
    pub flags: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Instruction {
    pub block_id: i64,
    pub idx: i64,
    pub rva: i64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub norm: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Edge {
    pub src_block: i64,
    pub dst_block: i64,
    pub kind: String,
    pub case_idx: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Call {
    pub caller_id: FuncId,
    pub site_index: i64,
    pub site_rva: i64,
    pub callee_id: Option<FuncId>,
    pub callee_ext: Option<String>,
    pub kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reference {
    pub function_id: FuncId,
    pub block_id: i64,
    pub insn_rva: i64,
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IrSummary {
    pub function_id: FuncId,
    pub ir_kind: String,
    /// JSON object mapping opcode names to counts.
    pub op_hist: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pseudocode {
    pub status: String,
    /// A complete zstd frame containing UTF-8 text when present.
    pub text_zst: Option<Vec<u8>>,
}

/// A saved pseudocode syntax node with its function-local preorder ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AstNode {
    pub id: i64,
    pub parent: Option<i64>,
    pub kind: String,
    pub label: Option<String>,
    pub line: Option<i64>,
    pub min_rva: Option<i64>,
    pub max_rva: Option<i64>,
}

/// An addressed leaf token on a one-based pseudocode line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PseudocodeLine {
    pub line: i64,
    /// Inclusive lower address bound.
    pub min_rva: i64,
    /// Inclusive upper address bound.
    pub max_rva: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tag {
    pub function_id: FuncId,
    pub block_id: Option<i64>,
    pub tag: String,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallGraph {
    /// All function IDs, including functions without call edges.
    pub function_ids: Vec<FuncId>,
    pub calls: Vec<Call>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionDetail {
    pub function: FunctionInfo,
    pub chunks: Vec<FunctionChunk>,
    pub blocks: Vec<Block>,
    pub instructions: Vec<Instruction>,
    pub edges: Vec<Edge>,
    pub calls: Vec<Call>,
    pub references: Vec<Reference>,
    pub ir_summary: Option<IrSummary>,
    pub tags: Vec<Tag>,
}
