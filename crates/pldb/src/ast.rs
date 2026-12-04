use std::collections::BTreeSet;
use std::path::Path;

use differ::{AstEdit, AstEditEndpoint, diff_ast};
use plx::{FuncId, Plx};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde_json::{Value, json};

use crate::PldbError;
use crate::pipeline::check_destination;

const SCHEMA_VERSION: i64 = 1;

/// Recompute saved AST edits for the selected function relations.
///
/// Relations without two saved ASTs are left untouched. The processed count
/// includes complete pairs with an empty edit script.
pub fn diff_pseudocode(
    old_path: &Path,
    new_path: &Path,
    session_path: &Path,
    match_ids: &[i64],
) -> Result<usize, PldbError> {
    let selected: BTreeSet<_> = match_ids.iter().copied().collect();
    if selected.is_empty() {
        return Ok(0);
    }
    if selected.first().is_some_and(|id| *id <= 0) {
        return Err(PldbError::Input(
            "Function match IDs must be positive".to_owned(),
        ));
    }
    check_destination(old_path, new_path, session_path)?;
    let old = Plx::open(old_path)?;
    let new = Plx::open(new_path)?;
    let mut db = Connection::open_with_flags(session_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.authorizer(Some(authorize_ast_edits))?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    check_session_version(&tx)?;
    let edits = old.with_snapshot(|old| {
        new.with_snapshot(|new| Ok(prepare_edits(&tx, old, new, selected)))
    })??;
    write_edits(&tx, &edits)?;
    tx.commit()?;
    Ok(edits.len())
}

fn authorize_ast_edits(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Read { .. }
        | AuthAction::Select
        | AuthAction::Transaction { .. }
        | AuthAction::Pragma {
            pragma_name: "user_version",
            pragma_value: None,
        } if context.accessor.is_none() => Authorization::Allow,
        AuthAction::Insert {
            table_name: "ast_edit",
        }
        | AuthAction::Delete {
            table_name: "ast_edit",
        } if context.accessor.is_none() && context.database_name == Some("main") => {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

fn check_session_version(tx: &Transaction<'_>) -> Result<(), PldbError> {
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(PldbError::Input(format!(
            "Unsupported PLDB schema version {version} (expected {SCHEMA_VERSION})"
        )));
    }
    let metadata: Option<String> = tx
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if metadata.as_deref() != Some("1") {
        return Err(PldbError::Input(
            "Invalid PLDB schema version metadata".to_owned(),
        ));
    }
    Ok(())
}

fn prepare_edits(
    tx: &Transaction<'_>,
    old: &Plx,
    new: &Plx,
    selected: BTreeSet<i64>,
) -> Result<Vec<(i64, Vec<AstEdit>)>, PldbError> {
    let old_sha = old.program()?.sha256;
    let new_sha = new.program()?.sha256;
    let mut relation = tx.prepare_cached(
        "SELECT fm.old_fid, fm.old_rva, fm.new_fid, fm.new_rva, o.sha256, n.sha256
         FROM function_match AS fm
         LEFT JOIN side AS o ON o.pair_id = fm.pair_id AND o.side = 'old'
         LEFT JOIN side AS n ON n.pair_id = fm.pair_id AND n.side = 'new'
         WHERE fm.id = ?1",
    )?;
    let mut edits = Vec::new();
    for match_id in selected {
        let Some((old_fid, old_rva, new_fid, new_rva, old_side, new_side)) = relation
            .query_row([match_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })
            .optional()?
        else {
            return Err(PldbError::Input(format!(
                "Unknown function match ID {match_id}"
            )));
        };
        let old_end = endpoint(match_id, old_fid, old_rva)?;
        let new_end = endpoint(match_id, new_fid, new_rva)?;
        if old_end.is_none() && new_end.is_none() {
            return Err(PldbError::Input(format!(
                "No function endpoints for match ID {match_id}"
            )));
        }
        let (Some((old_id, old_rva)), Some((new_id, new_rva))) = (old_end, new_end) else {
            continue;
        };
        if old_side.as_deref() != Some(old_sha.as_str())
            || new_side.as_deref() != Some(new_sha.as_str())
            || old.function_entry_rva(old_id)? != Some(old_rva)
            || new.function_entry_rva(new_id)? != Some(new_rva)
        {
            return Err(PldbError::Input(format!(
                "PLX inputs do not match session function relation {match_id}"
            )));
        }
        let old_nodes = old.ast_nodes(old_id)?;
        let new_nodes = new.ast_nodes(new_id)?;
        if !old_nodes.is_empty() && !new_nodes.is_empty() {
            edits.push((match_id, diff_ast(&old_nodes, &new_nodes)));
        }
    }
    Ok(edits)
}

fn endpoint(
    match_id: i64,
    id: Option<i64>,
    rva: Option<i64>,
) -> Result<Option<(FuncId, i64)>, PldbError> {
    match (id, rva) {
        (None, None) => Ok(None),
        (Some(id), Some(rva)) if rva >= 0 => Ok(Some((FuncId(id), rva))),
        _ => Err(PldbError::Input(format!(
            "Invalid endpoint for function match ID {match_id}"
        ))),
    }
}

fn write_edits(tx: &Transaction<'_>, edits: &[(i64, Vec<AstEdit>)]) -> Result<(), PldbError> {
    let mut clear = tx.prepare_cached("DELETE FROM ast_edit WHERE match_id = ?1")?;
    let mut insert = tx.prepare_cached(
        "INSERT INTO ast_edit (match_id, op, old_node, new_node, old_line, new_line, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    let before = tx.total_changes();
    let mut direct_changes = 0;
    for (match_id, script) in edits {
        direct_changes += clear.execute([match_id])? as u64;
        for edit in script {
            let detail = json!({
                "old": edit.detail.old.as_ref().map(detail_endpoint),
                "new": edit.detail.new.as_ref().map(detail_endpoint),
            });
            direct_changes += insert.execute(params![
                match_id,
                edit.op.as_str(),
                edit.old_node,
                edit.new_node,
                edit.old_line,
                edit.new_line,
                detail.to_string(),
            ])? as u64;
        }
    }
    // SQLite includes cascades in total_changes, even when the destination
    // table is ast_edit itself and the authorizer allows ordinary direct writes.
    if tx.total_changes() - before != direct_changes {
        return Err(PldbError::Input(
            "Saving AST edits would also change unrelated rows".to_owned(),
        ));
    }
    Ok(())
}

fn detail_endpoint(endpoint: &AstEditEndpoint) -> Value {
    json!({
        "kind": endpoint.kind,
        "label": endpoint.label,
        "parent": endpoint.parent,
    })
}
