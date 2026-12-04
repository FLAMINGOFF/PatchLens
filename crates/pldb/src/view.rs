//! Versioned, self-contained views for functions stored in a session.

use std::io::{self, Read};

use differ::{
    BlockMatch, BlockStatus, CallSite, DiffSummary, EdgeChange, EdgeChangeKind, EditKind,
    FunctionDiff, InsnEdit, InstructionView, OperandEdit,
};
use matcher::{ConfidenceInputs, Evidence};
use plx::{
    Block, Call, Edge, FunctionChunk, FunctionDetail, Instruction, Program, Pseudocode,
    PseudocodeLine, Reference, Tag,
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use crate::PldbError;

const VIEW_SCHEMA: &str = "patchlens.function_view/v1";
const COMPRESSION_LEVEL: i32 = 3;

pub(crate) fn program(program: &Program) -> Value {
    json!({
        "sha256": program.sha256,
        "file_name": program.file_name,
        "file_size": program.file_size,
        "format": program.format,
        "arch": program.arch,
        "bits": program.bits,
        "endian": program.endian,
        "image_base": program.image_base,
        "compiler": program.compiler,
        "symbol_source": program.symbol_source,
        "debug_id": program.debug_id,
        "version_info": program.version_info,
    })
}

/// Match evidence followed by the inputs behind its confidence, when recorded.
pub(crate) fn match_evidence(items: &[Evidence], inputs: Option<ConfidenceInputs>) -> Value {
    let mut values: Vec<Value> = items.iter().map(evidence_item).collect();
    if let Some(inputs) = inputs {
        values.push(json!({
            "kind": "confidence_inputs",
            "margin": inputs.margin,
            "neighbor_agreement": inputs.neighbor_agreement,
        }));
    }
    Value::Array(values)
}

fn evidence_item(evidence: &Evidence) -> Value {
    match evidence {
        Evidence::Name(name) => json!({ "kind": "name", "name": name }),
        Evidence::ByteHash(hash) => json!({ "kind": "byte_hash", "hash": format!("{hash:016x}") }),
        Evidence::NormalizedHash(hash) => json!({ "kind": "normalized_hash", "hash": hash }),
        Evidence::UniqueReferences(references) => json!({
            "kind": "unique_references",
            "strings": references.strings,
            "constants": references.constants,
            "imports": references.imports,
        }),
        Evidence::Caller(old, new) => json!({ "kind": "caller", "old": old.0, "new": new.0 }),
        Evidence::Callee(old, new) => json!({ "kind": "callee", "old": old.0, "new": new.0 }),
        Evidence::CallSite {
            old_caller,
            new_caller,
            index,
        } => json!({
            "kind": "call_site",
            "old_caller": old_caller.0,
            "new_caller": new_caller.0,
            "index": index,
        }),
        Evidence::FeatureSimilarity => json!({ "kind": "feature_similarity" }),
        Evidence::PluginSeed => json!({ "kind": "plugin_seed" }),
        Evidence::ChangedCall {
            old_caller,
            new_caller,
            old_callee,
            new_callee,
        } => json!({
            "kind": "changed_call",
            "old_caller": old_caller.0,
            "new_caller": new_caller.0,
            "old_callee": old_callee.map(|id| id.0),
            "new_callee": new_callee.map(|id| id.0),
        }),
        Evidence::MovedBody {
            body_instructions,
            added_instructions,
            added_transitions,
            added_references,
        } => json!({
            "kind": "moved_body",
            "body_instructions": body_instructions,
            "added_instructions": added_instructions,
            "added_transitions": added_transitions,
            "added_references": added_references,
        }),
        Evidence::MergedBody {
            normalized,
            byte_identical,
        } => json!({
            "kind": "merged_body",
            "normalized": normalized,
            "byte_identical": byte_identical,
        }),
    }
}

/// Serializes the ordered PLX rows one at a time without cloning whole functions.
struct Rows<'a, T>(&'a [T], fn(&T) -> Value);

impl<T> Serialize for Rows<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(self.1))
    }
}

#[derive(Serialize)]
struct View<'a> {
    schema: &'static str,
    old: Option<Side<'a>>,
    new: Option<Side<'a>>,
    diff: Option<Diff<'a>>,
}

#[derive(Serialize)]
struct Side<'a> {
    function: Value,
    chunks: Rows<'a, FunctionChunk>,
    blocks: Rows<'a, Block>,
    edges: Rows<'a, Edge>,
    instructions: Rows<'a, Instruction>,
    calls: Rows<'a, Call>,
    references: Rows<'a, Reference>,
    tags: Rows<'a, Tag>,
    ir_summary: Option<Value>,
    pseudocode: Option<PseudocodeView<'a>>,
}

#[derive(Serialize)]
struct PseudocodeView<'a> {
    status: &'a str,
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<Rows<'a, PseudocodeLine>>,
}

#[derive(Serialize)]
struct Diff<'a> {
    old: i64,
    new: i64,
    changed: bool,
    layout_only: bool,
    blocks: Rows<'a, BlockMatch>,
    edges: Rows<'a, EdgeChange>,
    insns: Rows<'a, InsnEdit>,
    summary: Value,
}

pub(crate) fn encode(
    old: Option<&FunctionDetail>,
    new: Option<&FunctionDetail>,
    diff: Option<&FunctionDiff>,
    old_code: Option<&Pseudocode>,
    new_code: Option<&Pseudocode>,
    old_lines: &[PseudocodeLine],
    new_lines: &[PseudocodeLine],
) -> Result<Vec<u8>, PldbError> {
    let view = View {
        schema: VIEW_SCHEMA,
        old: old
            .map(|detail| side(detail, old_code, old_lines))
            .transpose()?,
        new: new
            .map(|detail| side(detail, new_code, new_lines))
            .transpose()?,
        diff: diff.map(|diff| Diff {
            old: diff.old.0,
            new: diff.new.0,
            changed: diff.changed,
            layout_only: diff.layout_only,
            blocks: Rows(&diff.blocks, block_match),
            edges: Rows(&diff.edges, edge_change),
            insns: Rows(&diff.insns, insn_edit),
            summary: summary(&diff.summary),
        }),
    };
    let json = serde_json::to_vec(&view)?;
    Ok(zstd::bulk::compress(&json, COMPRESSION_LEVEL)?)
}

fn side<'a>(
    detail: &'a FunctionDetail,
    code: Option<&'a Pseudocode>,
    lines: &'a [PseudocodeLine],
) -> Result<Side<'a>, PldbError> {
    let function = &detail.function;
    Ok(Side {
        function: json!({
            "id": function.id.0,
            "entry_rva": function.entry_rva,
            "name": function.name,
            "name_source": function.name_source,
            "demangled": function.demangled,
            "size": function.size,
            "n_blocks": function.n_blocks,
            "n_insns": function.n_insns,
            "flags": function.flags,
        }),
        chunks: Rows(&detail.chunks, |chunk| {
            json!({
                "function_id": chunk.function_id.0,
                "start_rva": chunk.start_rva,
                "end_rva": chunk.end_rva,
            })
        }),
        blocks: Rows(&detail.blocks, |block| {
            json!({
                "id": block.id,
                "function_id": block.function_id.0,
                "start_rva": block.start_rva,
                "end_rva": block.end_rva,
                "n_insns": block.n_insns,
                "flags": block.flags,
            })
        }),
        edges: Rows(&detail.edges, edge),
        instructions: Rows(&detail.instructions, |insn| {
            json!({
                "block_id": insn.block_id,
                "idx": insn.idx,
                "rva": insn.rva,
                "bytes": hex_bytes(&insn.bytes),
                "mnemonic": insn.mnemonic,
                "operands": insn.operands,
                "norm": insn.norm,
            })
        }),
        calls: Rows(&detail.calls, |call| {
            json!({
                "caller_id": call.caller_id.0,
                "site_index": call.site_index,
                "site_rva": call.site_rva,
                "callee_id": call.callee_id.map(|id| id.0),
                "callee_ext": call.callee_ext,
                "kind": call.kind,
            })
        }),
        references: Rows(&detail.references, |reference| {
            json!({
                "function_id": reference.function_id.0,
                "block_id": reference.block_id,
                "insn_rva": reference.insn_rva,
                "kind": reference.kind,
                "value": reference.value,
            })
        }),
        tags: Rows(&detail.tags, |tag| {
            json!({
                "function_id": tag.function_id.0,
                "block_id": tag.block_id,
                "tag": tag.tag,
                "detail": tag.detail,
            })
        }),
        ir_summary: detail.ir_summary.as_ref().map(|summary| {
            json!({
                "function_id": summary.function_id.0,
                "ir_kind": summary.ir_kind,
                "op_hist": summary.op_hist,
            })
        }),
        pseudocode: code.map(|code| pseudocode(code, lines)).transpose()?,
    })
}

fn pseudocode<'a>(
    code: &'a Pseudocode,
    lines: &'a [PseudocodeLine],
) -> io::Result<PseudocodeView<'a>> {
    let text = match (code.status.as_str(), code.text_zst.as_deref()) {
        ("ok", Some(bytes)) => {
            let mut text = String::new();
            zstd::stream::read::Decoder::new(bytes)?.read_to_string(&mut text)?;
            Some(text)
        }
        ("ok", None) | ("timeout" | "error", _) => None,
        (status, _) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown PLX pseudocode status {status:?}"),
            ));
        }
    };
    let lines = text
        .as_deref()
        .filter(|_| !lines.is_empty())
        .and_then(|text| {
            let line_count = text.lines().count();
            let end = lines.partition_point(|span| {
                usize::try_from(span.line).is_ok_and(|line| line <= line_count)
            });
            (end > 0).then_some(Rows(&lines[..end], pseudocode_line))
        });
    Ok(PseudocodeView {
        status: &code.status,
        text,
        lines,
    })
}

fn pseudocode_line(span: &PseudocodeLine) -> Value {
    json!({ "line": span.line, "min_rva": span.min_rva, "max_rva": span.max_rva })
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hex
}

fn edge(edge: &Edge) -> Value {
    json!({
        "src_block": edge.src_block,
        "dst_block": edge.dst_block,
        "kind": edge.kind,
        "case_idx": edge.case_idx,
    })
}

fn block_match(block: &BlockMatch) -> Value {
    let status = match block.status {
        BlockStatus::Unchanged => "unchanged",
        BlockStatus::Modified => "modified",
        BlockStatus::Added => "added",
        BlockStatus::Removed => "removed",
    };
    json!({
        "old": block.old,
        "new": block.new,
        "status": status,
        "cost": block.cost,
    })
}

fn edge_change(change: &EdgeChange) -> Value {
    let kind = match change.kind {
        EdgeChangeKind::Added => "added",
        EdgeChangeKind::Removed => "removed",
        EdgeChangeKind::Retargeted => "retargeted",
        EdgeChangeKind::Inverted => "inverted",
    };
    json!({
        "kind": kind,
        "old": change.old.as_ref().map(edge),
        "new": change.new.as_ref().map(edge),
    })
}

fn edit_kind(kind: EditKind) -> &'static str {
    match kind {
        EditKind::Added => "added",
        EditKind::Removed => "removed",
        EditKind::Modified => "modified",
    }
}

fn instruction_view(insn: &InstructionView) -> Value {
    json!({
        "block": insn.block,
        "rva": insn.rva,
        "mnemonic": insn.mnemonic,
        "text": insn.text,
        "normalized": insn.normalized,
    })
}

fn operand_edit(edit: &OperandEdit) -> Value {
    json!({
        "kind": edit_kind(edit.kind),
        "old_index": edit.old_index,
        "new_index": edit.new_index,
        "old": edit.old,
        "new": edit.new,
    })
}

fn insn_edit(insn: &InsnEdit) -> Value {
    json!({
        "kind": edit_kind(insn.kind),
        "old": insn.old.as_ref().map(instruction_view),
        "new": insn.new.as_ref().map(instruction_view),
        "operands": insn.operands.iter().map(operand_edit).collect::<Vec<_>>(),
    })
}

fn call_site(call: &CallSite) -> Value {
    json!({
        "rva": call.rva,
        "target": call.target,
        "kind": call.kind,
    })
}

fn summary(summary: &DiffSummary) -> Value {
    json!({
        "old_blocks": summary.old_blocks,
        "new_blocks": summary.new_blocks,
        "blocks_added": summary.blocks_added,
        "blocks_removed": summary.blocks_removed,
        "blocks_modified": summary.blocks_modified,
        "edges_changed": summary.edges_changed,
        "insns_changed": summary.insns_changed,
        "instruction_distance": summary.instruction_distance,
        "calls_added": summary.calls_added.iter().map(call_site).collect::<Vec<_>>(),
        "calls_removed": summary.calls_removed.iter().map(call_site).collect::<Vec<_>>(),
        "old_calls": summary.old_calls.iter().map(call_site).collect::<Vec<_>>(),
        "new_calls": summary.new_calls.iter().map(call_site).collect::<Vec<_>>(),
        "ir_changed": summary.ir_changed,
    })
}

#[cfg(test)]
mod tests {
    use differ::{CalleeMap, DiffConfig, diff_function};
    use plx::{FuncId, FunctionInfo, IrSummary};

    use super::*;

    fn fixture(immediate: u8) -> FunctionDetail {
        let owner = FuncId(1);
        let value = format!("0x{immediate:x}");
        FunctionDetail {
            function: FunctionInfo {
                id: owner,
                entry_rva: 16,
                name: Some("fixture_value".into()),
                name_source: "export".into(),
                demangled: None,
                size: 6,
                n_blocks: 2,
                n_insns: 2,
                flags: 64,
            },
            chunks: vec![FunctionChunk {
                function_id: owner,
                start_rva: 16,
                end_rva: 22,
            }],
            blocks: vec![
                Block {
                    id: 2,
                    function_id: owner,
                    start_rva: 16,
                    end_rva: 21,
                    n_insns: 1,
                    flags: 1,
                },
                Block {
                    id: 3,
                    function_id: owner,
                    start_rva: 21,
                    end_rva: 22,
                    n_insns: 1,
                    flags: 2,
                },
            ],
            instructions: vec![
                Instruction {
                    block_id: 2,
                    idx: 0,
                    rva: 16,
                    bytes: vec![0xb8, immediate, 0, 0, 0],
                    mnemonic: "mov".into(),
                    operands: format!("eax, {value}"),
                    norm: format!("mov eax {value}"),
                },
                Instruction {
                    block_id: 3,
                    idx: 0,
                    rva: 21,
                    bytes: vec![0xc3],
                    mnemonic: "ret".into(),
                    operands: String::new(),
                    norm: "ret".into(),
                },
            ],
            edges: vec![Edge {
                src_block: 2,
                dst_block: 3,
                kind: "fallthrough".into(),
                case_idx: -1,
            }],
            calls: vec![],
            references: vec![Reference {
                function_id: owner,
                block_id: 2,
                insn_rva: 16,
                kind: "const".into(),
                value,
            }],
            ir_summary: Some(IrSummary {
                function_id: owner,
                ir_kind: "pcode".into(),
                op_hist: r#"{"COPY":1}"#.into(),
            }),
            tags: vec![],
        }
    }

    fn decode(payload: &[u8]) -> Value {
        serde_json::from_slice(&zstd::stream::decode_all(payload).unwrap()).unwrap()
    }

    #[test]
    fn round_trips_self_contained_views_and_operand_edits() {
        let old = fixture(1);
        let new = fixture(2);
        let diff = diff_function(&old, &new, &CalleeMap::default(), &DiffConfig::default());
        let text = "return 1; /* 常量 */\n";
        let old_code = Pseudocode {
            status: "ok".into(),
            text_zst: Some(zstd::bulk::compress(text.as_bytes(), 1).unwrap()),
        };
        let new_code = Pseudocode {
            status: "timeout".into(),
            text_zst: None,
        };
        let encode_view = || {
            encode(
                Some(&old),
                Some(&new),
                Some(&diff),
                Some(&old_code),
                Some(&new_code),
                &[],
                &[],
            )
            .unwrap()
        };
        let payload = encode_view();
        assert_eq!(payload, encode_view());
        let view = decode(&payload);

        assert_eq!(view["schema"], VIEW_SCHEMA);
        assert_eq!(view["old"]["function"]["name"], "fixture_value");
        assert_eq!(view["old"]["chunks"][0]["end_rva"], 22);
        assert_eq!(view["old"]["blocks"][0]["id"], 2);
        assert_eq!(view["old"]["edges"][0]["dst_block"], 3);
        assert_eq!(view["old"]["instructions"][0]["bytes"], "b801000000");
        assert_eq!(view["new"]["instructions"][0]["bytes"], "b802000000");
        assert_eq!(view["new"]["references"][0]["value"], "0x2");
        assert_eq!(view["old"]["ir_summary"]["op_hist"], r#"{"COPY":1}"#);
        assert_eq!(
            view["old"]["pseudocode"],
            json!({ "status": "ok", "text": text })
        );
        assert_eq!(
            view["new"]["pseudocode"],
            json!({ "status": "timeout", "text": null })
        );
        assert_eq!(view["diff"]["blocks"][0]["status"], "modified");
        assert_eq!(view["diff"]["summary"]["instruction_distance"], 2);
        assert_eq!(
            view["diff"]["insns"][0]["operands"],
            json!([{
                "kind": "modified", "old_index": 1, "new_index": 1, "old": "0x1", "new": "0x2"
            }])
        );
    }

    #[test]
    fn missing_sides_and_code_are_null_and_invalid_code_fails() {
        let detail = fixture(1);
        let view = decode(&encode(None, Some(&detail), None, None, None, &[], &[]).unwrap());
        assert!(view["old"].is_null());
        assert!(view["diff"].is_null());
        assert!(view["new"]["pseudocode"].is_null());

        for data in [
            b"invalid zstd".to_vec(),
            zstd::bulk::compress(&[0xff], 1).unwrap(),
        ] {
            let bad = Pseudocode {
                status: "ok".into(),
                text_zst: Some(data),
            };
            assert!(encode(None, Some(&detail), None, None, Some(&bad), &[], &[]).is_err());
        }
        let bad = Pseudocode {
            status: "unknown".into(),
            text_zst: None,
        };
        assert!(encode(None, Some(&detail), None, None, Some(&bad), &[], &[]).is_err());
    }

    #[test]
    fn evidence_preserves_hash_precision_and_missing_callee() {
        assert_eq!(
            match_evidence(
                &[
                    Evidence::ByteHash(u64::MAX),
                    Evidence::ChangedCall {
                        old_caller: FuncId(1),
                        new_caller: FuncId(2),
                        old_callee: Some(FuncId(3)),
                        new_callee: None,
                    },
                    Evidence::MovedBody {
                        body_instructions: 3,
                        added_instructions: 2,
                        added_transitions: 1,
                        added_references: 1,
                    },
                ],
                None
            ),
            json!([
                { "kind": "byte_hash", "hash": "ffffffffffffffff" },
                { "kind": "changed_call", "old_caller": 1, "new_caller": 2, "old_callee": 3, "new_callee": null },
                { "kind": "moved_body", "body_instructions": 3, "added_instructions": 2, "added_transitions": 1, "added_references": 1 },
            ])
        );
        assert_eq!(
            match_evidence(
                &[Evidence::FeatureSimilarity],
                Some(ConfidenceInputs {
                    margin: 0.25,
                    neighbor_agreement: 0.5,
                }),
            ),
            json!([
                { "kind": "feature_similarity" },
                { "kind": "confidence_inputs", "margin": 0.25, "neighbor_agreement": 0.5 },
            ])
        );
    }
}
