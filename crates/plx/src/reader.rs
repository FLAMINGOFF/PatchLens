use std::collections::{BTreeMap, HashMap};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, Params, Row, params_from_iter};

use crate::{
    AstNode, Block, Call, CallGraph, Edge, FuncId, FunctionChunk, FunctionDetail, FunctionInfo,
    Instruction, IrSummary, Plx, PlxError, Program, Pseudocode, PseudocodeLine, Reference, Tag,
};

const READ_BATCH: usize = 512;

struct Selection<'a> {
    ids: &'a [FuncId],
    placeholders: Option<String>,
}

impl<'a> Selection<'a> {
    fn all() -> Self {
        Self {
            ids: &[],
            placeholders: None,
        }
    }

    fn ids(ids: &'a [FuncId]) -> Self {
        let placeholders = (1..=ids.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(",");
        Self {
            ids,
            placeholders: Some(placeholders),
        }
    }

    fn predicate(&self, column: &str) -> String {
        self.placeholders.as_ref().map_or_else(
            || "1".to_owned(),
            |parameters| format!("{column} IN ({parameters})"),
        )
    }

    fn parameters(&self) -> impl Params + '_ {
        params_from_iter(self.ids.iter().map(|id| id.0))
    }
}

fn distinct_ids(ids: &[FuncId]) -> Vec<FuncId> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids
}

impl Plx {
    /// Reads pseudocode already stored by the analysis backend.
    pub fn pseudocode(&self) -> Result<BTreeMap<FuncId, Pseudocode>, PlxError> {
        Ok(read_pseudocode(&self.connection, &Selection::all())?
            .into_iter()
            .collect())
    }

    /// Reads saved pseudocode only for the requested functions.
    pub fn pseudocode_for_ids(
        &self,
        ids: &[FuncId],
    ) -> Result<BTreeMap<FuncId, Pseudocode>, PlxError> {
        self.with_snapshot(|reader| {
            let mut code = BTreeMap::new();
            for ids in distinct_ids(ids).chunks(READ_BATCH) {
                code.extend(read_pseudocode(&reader.connection, &Selection::ids(ids))?);
            }
            Ok(code)
        })
    }

    /// Reads the saved AST in preorder, or an empty vector when there is no tree.
    pub fn ast_nodes(&self, function_id: FuncId) -> Result<Vec<AstNode>, PlxError> {
        self.with_snapshot(|reader| {
            let connection = &reader.connection;
            if !has_ast_table(connection)? {
                return Ok(Vec::new());
            }
            let nodes = read_rows(
                connection,
                "SELECT id, parent, kind, label, line, min_rva, max_rva
                 FROM ast_node WHERE function_id = ?1 ORDER BY id",
                [function_id.0],
                |row| {
                    Ok(AstNode {
                        id: row.get(0)?,
                        parent: row.get(1)?,
                        kind: row.get(2)?,
                        label: row.get(3)?,
                        line: row.get(4)?,
                        min_rva: row.get(5)?,
                        max_rva: row.get(6)?,
                    })
                },
            )?;
            check_ast(function_id, &nodes)?;
            Ok(nodes)
        })
    }

    /// Reads unique, ordered line spans from addressed AST leaves with saved pseudocode.
    pub fn pseudocode_lines(&self) -> Result<BTreeMap<FuncId, Vec<PseudocodeLine>>, PlxError> {
        self.with_snapshot(|reader| {
            let mut lines: BTreeMap<FuncId, Vec<PseudocodeLine>> = BTreeMap::new();
            if has_ast_table(&reader.connection)? {
                read_pseudocode_lines(&reader.connection, &Selection::all(), &mut lines)?;
            }
            Ok(lines)
        })
    }

    /// Reads saved pseudocode line spans only for the requested functions.
    pub fn pseudocode_lines_for_ids(
        &self,
        ids: &[FuncId],
    ) -> Result<BTreeMap<FuncId, Vec<PseudocodeLine>>, PlxError> {
        self.with_snapshot(|reader| {
            let mut lines = BTreeMap::new();
            if !ids.is_empty() && has_ast_table(&reader.connection)? {
                for ids in distinct_ids(ids).chunks(READ_BATCH) {
                    read_pseudocode_lines(&reader.connection, &Selection::ids(ids), &mut lines)?;
                }
            }
            Ok(lines)
        })
    }

    /// Reads the program metadata, which must contain exactly one row.
    pub fn program(&self) -> Result<Program, PlxError> {
        let program = self
            .connection
            .prepare_cached(
                "SELECT sha256, file_name, file_size, format, arch, bits, endian, image_base,
                        compiler, symbol_source, debug_id, version_info FROM program",
            )?
            .query_one([], |row| {
                Ok(Program {
                    sha256: row.get(0)?,
                    file_name: row.get(1)?,
                    file_size: row.get(2)?,
                    format: row.get(3)?,
                    arch: row.get(4)?,
                    bits: row.get(5)?,
                    endian: row.get(6)?,
                    image_base: row.get(7)?,
                    compiler: row.get(8)?,
                    symbol_source: row.get(9)?,
                    debug_id: row.get(10)?,
                    version_info: row.get(11)?,
                })
            })?;
        Ok(program)
    }

    /// Reads the function summaries in entry address order.
    pub fn functions(&self) -> Result<Vec<FunctionInfo>, PlxError> {
        let functions = read_rows(
            &self.connection,
            "SELECT id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags
             FROM function ORDER BY entry_rva",
            [],
            read_function,
        )?;
        Ok(functions)
    }

    /// Reads the entry RVA of a function if the ID exists in this PLX.
    pub fn function_entry_rva(&self, function_id: FuncId) -> Result<Option<i64>, PlxError> {
        Ok(self
            .connection
            .prepare_cached("SELECT entry_rva FROM function WHERE id = ?1")?
            .query_row([function_id.0], |row| row.get(0))
            .optional()?)
    }

    /// Reads all function IDs and calls in caller-ID and call-site order.
    pub fn call_graph(&self) -> Result<CallGraph, PlxError> {
        self.with_snapshot(|reader| {
            let snapshot = &reader.connection;
            let function_ids =
                read_rows(snapshot, "SELECT id FROM function ORDER BY id", [], |row| {
                    Ok(FuncId(row.get(0)?))
                })?;
            let calls = read_rows(
                snapshot,
                "SELECT caller_id, site_index, site_rva, callee_id, callee_ext, kind
             FROM call ORDER BY caller_id, site_index",
                [],
                read_call,
            )?;
            Ok(CallGraph {
                function_ids,
                calls,
            })
        })
    }

    /// Reads one function and its structural rows from a single database snapshot.
    pub fn detail(&self, function_id: FuncId) -> Result<FunctionDetail, PlxError> {
        self.with_snapshot(|reader| {
            let snapshot = &reader.connection;
            let id = [function_id.0];
            let function = snapshot
            .prepare_cached(
                "SELECT id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags
                 FROM function WHERE id = ?1",
            )?
            .query_row(id, read_function)?;
            let chunks = read_rows(
                snapshot,
                "SELECT function_id, start_rva, end_rva FROM function_chunk
             WHERE function_id = ?1 ORDER BY start_rva",
                id,
                read_chunk,
            )?;
            let blocks = read_rows(
                snapshot,
                "SELECT id, function_id, start_rva, end_rva, n_insns, flags FROM block
             WHERE function_id = ?1 ORDER BY start_rva, id",
                id,
                read_block,
            )?;
            let instructions = read_rows(
                snapshot,
                "SELECT i.block_id, i.idx, i.rva, i.bytes, i.mnemonic, i.operands, i.norm
             FROM block AS b JOIN insn AS i ON i.block_id = b.id
             WHERE b.function_id = ?1 ORDER BY b.start_rva, b.id, i.idx",
                id,
                read_instruction,
            )?;
            let edges = read_rows(
                snapshot,
                "SELECT e.src_block, e.dst_block, e.kind, e.case_idx
             FROM block AS b JOIN edge AS e ON e.src_block = b.id
             WHERE b.function_id = ?1 ORDER BY e.src_block, e.dst_block, e.kind, e.case_idx",
                id,
                read_edge,
            )?;
            let calls = read_rows(
                snapshot,
                "SELECT caller_id, site_index, site_rva, callee_id, callee_ext, kind
             FROM call WHERE caller_id = ?1 ORDER BY site_index",
                id,
                read_call,
            )?;
            let references = read_rows(
                snapshot,
                "SELECT function_id, block_id, insn_rva, kind, value FROM ref
             WHERE function_id = ?1 ORDER BY insn_rva, block_id, kind, value",
                id,
                read_reference,
            )?;
            let ir_summary = snapshot
                .prepare_cached(
                    "SELECT function_id, ir_kind, op_hist FROM ir_summary WHERE function_id = ?1",
                )?
                .query_row(id, read_ir)
                .optional()?;
            let tags = read_rows(
                snapshot,
                "SELECT function_id, block_id, tag, detail FROM tag
             WHERE function_id = ?1 ORDER BY block_id, tag, detail",
                id,
                read_tag,
            )?;

            Ok(FunctionDetail {
                function,
                chunks,
                blocks,
                instructions,
                edges,
                calls,
                references,
                ir_summary,
                tags,
            })
        })
    }

    /// Reads all stored function-pointer references in stable address order.
    pub fn function_pointer_refs(&self) -> Result<Vec<Reference>, PlxError> {
        Ok(read_rows(
            &self.connection,
            "SELECT function_id, block_id, insn_rva, kind, value FROM ref
             WHERE kind = 'func_ptr' ORDER BY function_id, insn_rva, block_id, kind, value",
            [],
            read_reference,
        )?)
    }

    /// Reads structural details for all functions in entry address order.
    ///
    /// Each structural table is read in bulk within the same SQLite snapshot.
    pub fn all_details(&self) -> Result<Vec<FunctionDetail>, PlxError> {
        self.with_snapshot(|reader| {
            Ok(grouped_details(
                &reader.connection,
                &Selection::all(),
                reader.functions()?,
            )?)
        })
    }

    /// Reads the requested functions in entry address order from one snapshot.
    ///
    /// Missing IDs are omitted and repeated IDs only produce one result.
    pub fn details_for_ids(&self, ids: &[FuncId]) -> Result<Vec<FunctionDetail>, PlxError> {
        self.with_snapshot(|reader| {
            let connection = &reader.connection;
            let mut details = Vec::new();
            for ids in distinct_ids(ids).chunks(READ_BATCH) {
                let selection = Selection::ids(ids);
                let functions = read_rows(
                    connection,
                    &format!(
                        "SELECT id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags
                         FROM function WHERE {} ORDER BY entry_rva",
                        selection.predicate("id"),
                    ),
                    selection.parameters(),
                    read_function,
                )?;
                if !functions.is_empty() {
                    details.extend(grouped_details(connection, &selection, functions)?);
                }
            }
            details.sort_unstable_by_key(|detail| detail.function.entry_rva);
            Ok(details)
        })
    }
}

fn grouped_details(
    connection: &Connection,
    selection: &Selection<'_>,
    functions: Vec<FunctionInfo>,
) -> rusqlite::Result<Vec<FunctionDetail>> {
    let positions = functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.id, index))
        .collect();
    let mut details: Vec<_> = functions
        .into_iter()
        .map(|function| FunctionDetail {
            function,
            chunks: Vec::new(),
            blocks: Vec::new(),
            instructions: Vec::new(),
            edges: Vec::new(),
            calls: Vec::new(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        })
        .collect();

    append_grouped(
        connection,
        selection,
        "SELECT function_id, start_rva, end_rva FROM function_chunk
         WHERE {owner}
         ORDER BY function_id, start_rva",
        0,
        "function_id",
        &positions,
        |index, row| {
            details[index].chunks.push(read_chunk(row)?);
            Ok(())
        },
    )?;
    append_grouped(
        connection,
        selection,
        "SELECT id, function_id, start_rva, end_rva, n_insns, flags FROM block
         WHERE {owner}
         ORDER BY function_id, start_rva, id",
        1,
        "function_id",
        &positions,
        |index, row| {
            details[index].blocks.push(read_block(row)?);
            Ok(())
        },
    )?;
    let block_insn_join = if selection.placeholders.is_some() {
        "FROM block AS b CROSS JOIN insn AS i ON i.block_id = b.id"
    } else {
        "FROM block AS b JOIN insn AS i ON i.block_id = b.id"
    };
    append_grouped(
        connection,
        selection,
        &format!(
            "SELECT i.block_id, i.idx, i.rva, i.bytes, i.mnemonic, i.operands, i.norm,
                b.function_id
         {block_insn_join}
         WHERE {{owner}}
         ORDER BY b.function_id, b.start_rva, b.id, i.idx"
        ),
        7,
        "b.function_id",
        &positions,
        |index, row| {
            details[index].instructions.push(read_instruction(row)?);
            Ok(())
        },
    )?;
    let block_edge_join = if selection.placeholders.is_some() {
        "FROM block AS b CROSS JOIN edge AS e ON e.src_block = b.id"
    } else {
        "FROM edge AS e JOIN block AS b ON b.id = e.src_block"
    };
    append_grouped(
        connection,
        selection,
        &format!(
            "SELECT e.src_block, e.dst_block, e.kind, e.case_idx, b.function_id
         {block_edge_join}
         WHERE {{owner}}
         ORDER BY e.src_block, e.dst_block, e.kind, e.case_idx"
        ),
        4,
        "b.function_id",
        &positions,
        |index, row| {
            details[index].edges.push(read_edge(row)?);
            Ok(())
        },
    )?;
    append_grouped(
        connection,
        selection,
        "SELECT caller_id, site_index, site_rva, callee_id, callee_ext, kind
         FROM call WHERE {owner} ORDER BY caller_id, site_index",
        0,
        "caller_id",
        &positions,
        |index, row| {
            details[index].calls.push(read_call(row)?);
            Ok(())
        },
    )?;
    append_grouped(
        connection,
        selection,
        "SELECT function_id, block_id, insn_rva, kind, value FROM ref
         WHERE {owner}
         ORDER BY function_id, insn_rva, block_id, kind, value",
        0,
        "function_id",
        &positions,
        |index, row| {
            details[index].references.push(read_reference(row)?);
            Ok(())
        },
    )?;
    append_grouped(
        connection,
        selection,
        "SELECT function_id, ir_kind, op_hist FROM ir_summary WHERE {owner}",
        0,
        "function_id",
        &positions,
        |index, row| {
            details[index].ir_summary = Some(read_ir(row)?);
            Ok(())
        },
    )?;
    append_grouped(
        connection,
        selection,
        "SELECT function_id, block_id, tag, detail FROM tag
         WHERE {owner}
         ORDER BY function_id, block_id, tag, detail",
        0,
        "function_id",
        &positions,
        |index, row| {
            details[index].tags.push(read_tag(row)?);
            Ok(())
        },
    )?;
    Ok(details)
}

fn append_grouped(
    connection: &Connection,
    selection: &Selection<'_>,
    sql: &str,
    owner_column: usize,
    owner_name: &str,
    positions: &HashMap<FuncId, usize>,
    mut append: impl FnMut(usize, &Row<'_>) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let sql = sql.replace("{owner}", &selection.predicate(owner_name));
    let mut statement = connection.prepare_cached(&sql)?;
    let mut rows = statement.query(selection.parameters())?;
    while let Some(row) = rows.next()? {
        if let ValueRef::Integer(owner) = row.get_ref(owner_column)?
            && let Some(&index) = positions.get(&FuncId(owner))
        {
            append(index, row)?;
        }
    }
    Ok(())
}

fn read_pseudocode(
    connection: &Connection,
    selection: &Selection<'_>,
) -> rusqlite::Result<Vec<(FuncId, Pseudocode)>> {
    read_rows(
        connection,
        &format!(
            "SELECT function_id, status, text_zst FROM pseudocode WHERE {} ORDER BY function_id",
            selection.predicate("function_id"),
        ),
        selection.parameters(),
        |row| {
            Ok((
                FuncId(row.get(0)?),
                Pseudocode {
                    status: row.get(1)?,
                    text_zst: row.get(2)?,
                },
            ))
        },
    )
}

fn read_pseudocode_lines(
    connection: &Connection,
    selection: &Selection<'_>,
    lines: &mut BTreeMap<FuncId, Vec<PseudocodeLine>>,
) -> rusqlite::Result<()> {
    let sql = format!(
        "WITH parents AS (
            SELECT DISTINCT function_id, parent FROM ast_node
            WHERE parent IS NOT NULL AND {}
        )
        SELECT DISTINCT node.function_id, node.line, node.min_rva, node.max_rva
        FROM ast_node AS node
        JOIN pseudocode AS code ON code.function_id = node.function_id
        LEFT JOIN parents ON parents.function_id = node.function_id
            AND parents.parent = node.id
        WHERE {} AND code.status = 'ok' AND code.text_zst IS NOT NULL
            AND parents.parent IS NULL
            AND typeof(node.line) = 'integer' AND node.line > 0
            AND typeof(node.min_rva) = 'integer' AND node.min_rva >= 0
            AND typeof(node.max_rva) = 'integer' AND node.max_rva >= node.min_rva
        ORDER BY node.function_id, node.line, node.min_rva, node.max_rva",
        selection.predicate("function_id"),
        selection.predicate("node.function_id"),
    );
    let mut query = connection.prepare_cached(&sql)?;
    let mut rows = query.query(selection.parameters())?;
    while let Some(row) = rows.next()? {
        lines
            .entry(FuncId(row.get(0)?))
            .or_default()
            .push(PseudocodeLine {
                line: row.get(1)?,
                min_rva: row.get(2)?,
                max_rva: row.get(3)?,
            });
    }
    Ok(())
}

fn has_ast_table(connection: &Connection) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'ast_node')",
        [],
        |row| row.get(0),
    )
}

fn check_ast(function_id: FuncId, nodes: &[AstNode]) -> Result<(), PlxError> {
    let invalid = |reason| PlxError::InvalidAst {
        function_id: function_id.0,
        reason,
    };
    let mut ancestors = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if usize::try_from(node.id) != Ok(index) || node.kind.trim().is_empty() {
            return Err(invalid(
                "expected consecutive preorder IDs and nonempty kinds",
            ));
        }
        if let Some(parent) = node.parent {
            while ancestors.last().is_some_and(|ancestor| *ancestor != parent) {
                ancestors.pop();
            }
            if ancestors.is_empty() {
                return Err(invalid("parent is not an active preorder ancestor"));
            }
        } else if index != 0 {
            return Err(invalid("only node zero may have no parent"));
        }
        if node.line.is_some_and(|line| line <= 0)
            || node.min_rva.is_some_and(|start| start < 0)
            || node.max_rva.is_some_and(|end| end < 0)
            || node
                .min_rva
                .zip(node.max_rva)
                .is_some_and(|(start, end)| start > end)
        {
            return Err(invalid("invalid line or address bounds"));
        }
        ancestors.push(node.id);
    }
    Ok(())
}

fn read_rows<T>(
    connection: &Connection,
    sql: &str,
    params: impl Params,
    decode: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<Vec<T>> {
    connection
        .prepare_cached(sql)?
        .query_map(params, decode)?
        .collect()
}

fn read_function(row: &Row<'_>) -> rusqlite::Result<FunctionInfo> {
    Ok(FunctionInfo {
        id: FuncId(row.get(0)?),
        entry_rva: row.get(1)?,
        name: row.get(2)?,
        name_source: row.get(3)?,
        demangled: row.get(4)?,
        size: row.get(5)?,
        n_blocks: row.get(6)?,
        n_insns: row.get(7)?,
        flags: row.get(8)?,
    })
}

fn read_chunk(row: &Row<'_>) -> rusqlite::Result<FunctionChunk> {
    Ok(FunctionChunk {
        function_id: FuncId(row.get(0)?),
        start_rva: row.get(1)?,
        end_rva: row.get(2)?,
    })
}

fn read_block(row: &Row<'_>) -> rusqlite::Result<Block> {
    Ok(Block {
        id: row.get(0)?,
        function_id: FuncId(row.get(1)?),
        start_rva: row.get(2)?,
        end_rva: row.get(3)?,
        n_insns: row.get(4)?,
        flags: row.get(5)?,
    })
}

fn read_instruction(row: &Row<'_>) -> rusqlite::Result<Instruction> {
    Ok(Instruction {
        block_id: row.get(0)?,
        idx: row.get(1)?,
        rva: row.get(2)?,
        bytes: row.get(3)?,
        mnemonic: row.get(4)?,
        operands: row.get(5)?,
        norm: row.get(6)?,
    })
}

fn read_edge(row: &Row<'_>) -> rusqlite::Result<Edge> {
    Ok(Edge {
        src_block: row.get(0)?,
        dst_block: row.get(1)?,
        kind: row.get(2)?,
        case_idx: row.get(3)?,
    })
}

fn read_call(row: &Row<'_>) -> rusqlite::Result<Call> {
    Ok(Call {
        caller_id: FuncId(row.get(0)?),
        site_index: row.get(1)?,
        site_rva: row.get(2)?,
        callee_id: row.get::<_, Option<i64>>(3)?.map(FuncId),
        callee_ext: row.get(4)?,
        kind: row.get(5)?,
    })
}

fn read_reference(row: &Row<'_>) -> rusqlite::Result<Reference> {
    Ok(Reference {
        function_id: FuncId(row.get(0)?),
        block_id: row.get(1)?,
        insn_rva: row.get(2)?,
        kind: row.get(3)?,
        value: row.get(4)?,
    })
}

fn read_ir(row: &Row<'_>) -> rusqlite::Result<IrSummary> {
    Ok(IrSummary {
        function_id: FuncId(row.get(0)?),
        ir_kind: row.get(1)?,
        op_hist: row.get(2)?,
    })
}

fn read_tag(row: &Row<'_>) -> rusqlite::Result<Tag> {
    Ok(Tag {
        function_id: FuncId(row.get(0)?),
        block_id: row.get(1)?,
        tag: row.get(2)?,
        detail: row.get(3)?,
    })
}
