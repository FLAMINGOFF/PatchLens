//! Populate the structural tables of a v1 comparison session.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Component;

use differ::{BlockStatus, CallSite, DiffSummary, EdgeChangeKind, EditKind, FunctionDiff};
use matcher::{FunctionMatch, MatchKind, MatchResult, Stage};
use plx::{Edge, FuncId, FunctionDetail};
use rusqlite::{Statement, Transaction, params};

use crate::{PairInput, PldbError, SideInput, view};

type Functions<'a> = BTreeMap<FuncId, &'a FunctionDetail>;

#[derive(Clone, Copy)]
enum Version {
    Old,
    New,
}

impl Version {
    fn name(self) -> &'static str {
        match self {
            Self::Old => "old",
            Self::New => "new",
        }
    }

    fn ends<T>(self, value: T) -> (Option<T>, Option<T>) {
        match self {
            Self::Old => (Some(value), None),
            Self::New => (None, Some(value)),
        }
    }

    fn endpoint<T>(self, old: T, new: T) -> T {
        match self {
            Self::Old => old,
            Self::New => new,
        }
    }
}

pub(crate) fn populate(
    tx: &Transaction<'_>,
    pair: &PairInput<'_>,
    result: &MatchResult,
    diffs: &[FunctionDiff],
    config_json: &str,
    created_at: &str,
) -> Result<(), PldbError> {
    let mut meta = tx.prepare("INSERT INTO meta (key, value) VALUES (?1, ?2)")?;
    for (key, value) in [
        ("schema_version", "1"),
        ("patchlens_version", env!("CARGO_PKG_VERSION")),
        ("matcher_version", env!("CARGO_PKG_VERSION")),
        ("created_at", created_at),
        ("config_json", config_json),
    ] {
        meta.execute(params![key, value])?;
    }

    let status = if pair.old.program.sha256 == pair.new.program.sha256 {
        "same"
    } else {
        "changed"
    };
    tx.execute(
        "INSERT INTO pair (id, path, status) VALUES (1, ?1, ?2)",
        params![pair.path, status],
    )?;
    write_side(tx, Version::Old, &pair.old)?;
    write_side(tx, Version::New, &pair.new)?;

    let old_functions = index_functions(pair.old.functions, Version::Old)?;
    let new_functions = index_functions(pair.new.functions, Version::New)?;
    let mut diffs_by_pair = BTreeMap::new();
    for diff in diffs {
        if diffs_by_pair.insert((diff.old, diff.new), diff).is_some() {
            return Err(PldbError::Input(format!(
                "duplicate diff for function IDs {} and {}",
                diff.old.0, diff.new.0
            )));
        }
    }

    let mut rows: Vec<_> = result.matches.iter().collect();
    rows.sort_unstable_by_key(|row| match_order(row));
    let mut previous = None;
    let mut matched_old = BTreeSet::new();
    let mut matched_new = BTreeSet::new();
    let mut insert = tx.prepare(
        "INSERT INTO function_match (
            id, pair_id, old_fid, new_fid, old_rva, new_rva, old_name, new_name,
            kind, stage, similarity, confidence, changed, evidence
         ) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    let mut details = DetailRows::new(tx)?;
    for (index, row) in rows.into_iter().enumerate() {
        let id = sql_integer(index + 1)?;
        let key = match_order(row);
        if previous == Some(key) {
            return Err(PldbError::Input(format!(
                "duplicate {} relation {:?} -> {:?}",
                key.3, row.old, row.new
            )));
        }
        previous = Some(key);
        check_match(row)?;
        let old = endpoint(&old_functions, Version::Old, row.old)?;
        let new = endpoint(&new_functions, Version::New, row.new)?;
        let diff = if let (MatchKind::Matched, Some(old), Some(new)) = (row.kind, row.old, row.new)
        {
            if !matched_old.insert(old) || !matched_new.insert(new) {
                return Err(PldbError::Input(
                    "matched function IDs must be one-to-one".into(),
                ));
            }
            Some(diffs_by_pair.remove(&(old, new)).ok_or_else(|| {
                PldbError::Input(format!(
                    "missing diff for matched function IDs {} and {}",
                    old.0, new.0
                ))
            })?)
        } else {
            None
        };
        let changed = diff.is_none_or(|diff| diff.changed);
        insert.execute(params![
            id,
            row.old.map(|fid| fid.0),
            row.new.map(|fid| fid.0),
            old.map(|detail| detail.function.entry_rva),
            new.map(|detail| detail.function.entry_rva),
            old.and_then(|detail| detail.function.name.as_deref()),
            new.and_then(|detail| detail.function.name.as_deref()),
            kind_name(row.kind),
            row.stage.map(stage_name),
            row.similarity,
            row.confidence,
            changed,
            serde_json::to_string(&view::evidence(&row.evidence))?,
        ])?;

        if let (Some(diff), Some(old), Some(new)) = (diff, old, new) {
            details.matched(id, diff, old, new)?;
        } else if let (Some(old), None) = (old, new) {
            details.one_sided(id, Version::Old, old, &old_functions)?;
        } else if let (None, Some(new)) = (old, new) {
            details.one_sided(id, Version::New, new, &new_functions)?;
        } else {
            details.summary(id, &DiffSummary::default(), old, new)?;
        }

        if changed || diff.is_some_and(|diff| diff.layout_only) {
            let old_code = row.old.and_then(|fid| pair.old.pseudocode.get(&fid));
            let new_code = row.new.and_then(|fid| pair.new.pseudocode.get(&fid));
            details.view.execute(params![
                id,
                view::encode(old, new, diff, old_code, new_code)?
            ])?;
        }
    }
    if let Some((&(old, new), _)) = diffs_by_pair.first_key_value() {
        return Err(PldbError::Input(format!(
            "diff without a matched function pair: {} -> {}",
            old.0, new.0
        )));
    }
    Ok(())
}

fn write_side(
    tx: &Transaction<'_>,
    version: Version,
    side: &SideInput<'_>,
) -> Result<(), PldbError> {
    let plx_path = side
        .plx_path
        .map(|path| {
            if path.components().any(|component| {
                matches!(
                    component,
                    Component::Prefix(_) | Component::RootDir | Component::ParentDir
                )
            }) {
                return Err(PldbError::Input(format!(
                    "{} PLX path must be relative to the cache",
                    version.name()
                )));
            }
            path.to_str().ok_or_else(|| {
                PldbError::Input(format!("{} PLX path must be UTF-8", version.name()))
            })
        })
        .transpose()?;
    tx.execute(
        "INSERT INTO side (pair_id, side, sha256, file_name, plx_path, program_json)
         VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        params![
            version.name(),
            side.program.sha256,
            side.program.file_name,
            plx_path,
            serde_json::to_string(&view::program(side.program))?
        ],
    )?;
    Ok(())
}

fn index_functions(
    functions: &[FunctionDetail],
    version: Version,
) -> Result<Functions<'_>, PldbError> {
    let result: Functions<'_> = functions
        .iter()
        .map(|detail| (detail.function.id, detail))
        .collect();
    if result.len() != functions.len() {
        return Err(PldbError::Input(format!(
            "duplicate function IDs on the {} side",
            version.name()
        )));
    }
    Ok(result)
}

fn endpoint<'a>(
    functions: &Functions<'a>,
    version: Version,
    id: Option<FuncId>,
) -> Result<Option<&'a FunctionDetail>, PldbError> {
    id.map(|id| {
        functions.get(&id).copied().ok_or_else(|| {
            PldbError::Input(format!("unknown {} function ID {}", version.name(), id.0))
        })
    })
    .transpose()
}

fn match_order(row: &FunctionMatch) -> (bool, Option<FuncId>, Option<FuncId>, &'static str) {
    (row.old.is_none(), row.old, row.new, kind_name(row.kind))
}

fn check_match(row: &FunctionMatch) -> Result<(), PldbError> {
    let endpoints = match row.kind {
        MatchKind::Added => (false, true),
        MatchKind::Removed => (true, false),
        MatchKind::Matched | MatchKind::Inlined | MatchKind::Extracted | MatchKind::Merged => {
            (true, true)
        }
    };
    if (row.old.is_some(), row.new.is_some()) != endpoints {
        return Err(PldbError::Input(format!(
            "invalid endpoints for {} relation",
            kind_name(row.kind)
        )));
    }
    if !(0.0..=1.0).contains(&row.similarity) || !(0.0..=1.0).contains(&row.confidence) {
        return Err(PldbError::Input(
            "match similarity and confidence must be between 0 and 1".into(),
        ));
    }
    Ok(())
}

fn kind_name(kind: MatchKind) -> &'static str {
    match kind {
        MatchKind::Matched => "matched",
        MatchKind::Added => "added",
        MatchKind::Removed => "removed",
        MatchKind::Inlined => "inlined",
        MatchKind::Extracted => "extracted",
        MatchKind::Merged => "merged",
    }
}

fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::AnchorName => "anchor_name",
        Stage::AnchorHash => "anchor_hash",
        Stage::AnchorRef => "anchor_ref",
        Stage::Propagation => "propagation",
        Stage::Assignment => "assignment",
        Stage::Plugin => "plugin",
    }
}

fn block_status(status: BlockStatus) -> &'static str {
    match status {
        BlockStatus::Unchanged => "same",
        BlockStatus::Modified => "modified",
        BlockStatus::Added => "added",
        BlockStatus::Removed => "removed",
    }
}

fn edge_kind(change: EdgeChangeKind) -> &'static str {
    match change {
        EdgeChangeKind::Added => "added",
        EdgeChangeKind::Removed => "removed",
        EdgeChangeKind::Retargeted => "retargeted",
        EdgeChangeKind::Inverted => "inverted",
    }
}

fn insn_op(kind: EditKind) -> &'static str {
    match kind {
        EditKind::Added => "insert",
        EditKind::Removed => "delete",
        EditKind::Modified => "replace",
    }
}

struct DetailRows<'tx> {
    block: Statement<'tx>,
    edge: Statement<'tx>,
    insn: Statement<'tx>,
    summary: Statement<'tx>,
    view: Statement<'tx>,
}

impl<'tx> DetailRows<'tx> {
    fn new(tx: &'tx Transaction<'_>) -> Result<Self, PldbError> {
        Ok(Self {
            block: tx.prepare("INSERT INTO block_match (match_id, old_block, new_block, status, cost) VALUES (?1, ?2, ?3, ?4, ?5)")?,
            edge: tx.prepare("INSERT INTO edge_change (match_id, side, src_block, dst_block, change) VALUES (?1, ?2, ?3, ?4, ?5)")?,
            insn: tx.prepare(
                "INSERT INTO insn_edit (match_id, old_block, new_block, op, old_rva, new_rva, old_text, new_text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?,
            summary: tx.prepare(
                "INSERT INTO diff_summary (match_id, blocks_added, blocks_removed, blocks_modified,
                                           edges_changed, insns_changed, calls_added, calls_removed, noise_tags, noise_ratio)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0.0)",
            )?,
            view: tx.prepare("INSERT INTO function_view (match_id, view_zst) VALUES (?1, ?2)")?,
        })
    }

    fn matched(
        &mut self,
        id: i64,
        diff: &FunctionDiff,
        old: &FunctionDetail,
        new: &FunctionDetail,
    ) -> Result<(), PldbError> {
        validate_edits(diff, old, Version::Old)?;
        validate_edits(diff, new, Version::New)?;
        for block in &diff.blocks {
            if !block.cost.is_finite() {
                return Err(PldbError::Input("block match cost must be finite".into()));
            }
            self.block.execute(params![
                id,
                block.old,
                block.new,
                block_status(block.status),
                block.cost
            ])?;
        }
        for change in &diff.edges {
            if let Some(edge) = &change.old {
                self.edge(id, Version::Old, edge, change.kind)?;
            }
            if let Some(edge) = &change.new {
                self.edge(id, Version::New, edge, change.kind)?;
            }
        }
        for edit in &diff.insns {
            let old = edit.old.as_ref();
            let new = edit.new.as_ref();
            self.insn.execute(params![
                id,
                old.map(|insn| insn.block),
                new.map(|insn| insn.block),
                insn_op(edit.kind),
                old.map(|insn| insn.rva),
                new.map(|insn| insn.rva),
                old.map(|insn| insn.text.as_str()),
                new.map(|insn| insn.text.as_str())
            ])?;
        }
        if diff.changed || diff.layout_only {
            self.summary(id, &diff.summary, Some(old), Some(new))?;
        }
        Ok(())
    }

    fn edge(
        &mut self,
        id: i64,
        version: Version,
        edge: &Edge,
        kind: EdgeChangeKind,
    ) -> Result<(), PldbError> {
        self.edge.execute(params![
            id,
            version.name(),
            edge.src_block,
            edge.dst_block,
            edge_kind(kind)
        ])?;
        Ok(())
    }

    fn one_sided(
        &mut self,
        id: i64,
        version: Version,
        body: &FunctionDetail,
        functions: &Functions<'_>,
    ) -> Result<(), PldbError> {
        let (status, change, edit) = version.endpoint(
            (
                BlockStatus::Removed,
                EdgeChangeKind::Removed,
                EditKind::Removed,
            ),
            (BlockStatus::Added, EdgeChangeKind::Added, EditKind::Added),
        );
        let mut blocks: Vec<_> = body.blocks.iter().collect();
        blocks.sort_unstable_by_key(|block| block.id);
        for block in blocks {
            let (old, new) = version.ends(block.id);
            self.block.execute(params![
                id,
                old,
                new,
                block_status(status),
                Option::<f64>::None
            ])?;
        }
        let mut edges: Vec<_> = body.edges.iter().collect();
        edges.sort_unstable_by_key(|edge| {
            (edge.src_block, edge.dst_block, &edge.kind, edge.case_idx)
        });
        for edge in edges {
            self.edge(id, version, edge, change)?;
        }
        let mut insns: Vec<_> = body.instructions.iter().collect();
        insns.sort_unstable_by_key(|insn| (insn.block_id, insn.idx, insn.rva));
        for insn in insns {
            let (old_block, new_block) = version.ends(insn.block_id);
            let (old_rva, new_rva) = version.ends(insn.rva);
            let text = if insn.operands.is_empty() {
                insn.mnemonic.clone()
            } else {
                format!("{} {}", insn.mnemonic, insn.operands)
            };
            let (old_text, new_text) = version.ends(text);
            self.insn.execute(params![
                id,
                old_block,
                new_block,
                insn_op(edit),
                old_rva,
                new_rva,
                old_text,
                new_text
            ])?;
        }

        let calls = body
            .calls
            .iter()
            .map(|call| CallSite {
                rva: call.site_rva,
                target: call.callee_ext.clone().unwrap_or_else(|| {
                    call.callee_id.map_or_else(
                        || "unresolved".to_owned(),
                        |id| {
                            functions
                                .get(&id)
                                .and_then(|detail| detail.function.name.clone())
                                .unwrap_or_else(|| format!("fn:{}", id.0))
                        },
                    )
                }),
                kind: call.kind.clone(),
            })
            .collect();
        let (calls_removed, calls_added) = version.ends(calls);
        let (old, new) = version.ends(body);
        self.summary(
            id,
            &DiffSummary {
                blocks_added: new.map_or(0, |body| body.blocks.len()),
                blocks_removed: old.map_or(0, |body| body.blocks.len()),
                edges_changed: body.edges.len(),
                insns_changed: body.instructions.len(),
                calls_added: calls_added.unwrap_or_default(),
                calls_removed: calls_removed.unwrap_or_default(),
                ..DiffSummary::default()
            },
            old,
            new,
        )
    }

    fn summary(
        &mut self,
        id: i64,
        summary: &DiffSummary,
        old: Option<&FunctionDetail>,
        new: Option<&FunctionDetail>,
    ) -> Result<(), PldbError> {
        let tags: BTreeSet<_> = old
            .into_iter()
            .chain(new)
            .flat_map(|detail| &detail.tags)
            .map(|tag| &tag.tag)
            .collect();
        self.summary.execute(params![
            id,
            sql_integer(summary.blocks_added)?,
            sql_integer(summary.blocks_removed)?,
            sql_integer(summary.blocks_modified)?,
            sql_integer(summary.edges_changed)?,
            sql_integer(summary.insns_changed)?,
            call_names(&summary.calls_added)?,
            call_names(&summary.calls_removed)?,
            serde_json::to_string(&tags)?
        ])?;
        Ok(())
    }
}

fn sql_integer(value: usize) -> Result<i64, PldbError> {
    i64::try_from(value)
        .map_err(|_| PldbError::Input("session count exceeds the SQLite integer range".into()))
}

fn call_names(calls: &[CallSite]) -> Result<String, PldbError> {
    let mut names: Vec<_> = calls.iter().map(|call| call.target.as_str()).collect();
    names.sort_unstable();
    Ok(serde_json::to_string(&names)?)
}

fn validate_edits(
    diff: &FunctionDiff,
    body: &FunctionDetail,
    version: Version,
) -> Result<(), PldbError> {
    let blocks: BTreeSet<_> = body.blocks.iter().map(|block| block.id).collect();
    let mut edited_insns = diff
        .insns
        .iter()
        .filter_map(|edit| version.endpoint(edit.old.as_ref(), edit.new.as_ref()))
        .peekable();
    let invalid_insn = if edited_insns.peek().is_some() {
        let insns: BTreeSet<_> = body
            .instructions
            .iter()
            .map(|insn| (insn.block_id, insn.rva))
            .collect();
        edited_insns.any(|insn| !insns.contains(&(insn.block, insn.rva)))
    } else {
        false
    };
    if diff
        .blocks
        .iter()
        .filter_map(|block| version.endpoint(block.old, block.new))
        .any(|block| !blocks.contains(&block))
        || diff
            .edges
            .iter()
            .filter_map(|edit| version.endpoint(edit.old.as_ref(), edit.new.as_ref()))
            .any(|edge| !blocks.contains(&edge.src_block) || !blocks.contains(&edge.dst_block))
        || invalid_insn
    {
        return Err(PldbError::Input(format!(
            "diff references unknown {} structure for function ID {}",
            version.name(),
            body.function.id.0
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_call_names_are_sorted_without_losing_repeated_sites() {
        let calls: Vec<_> = ["worker", "helper", "worker"]
            .into_iter()
            .enumerate()
            .map(|(index, target)| CallSite {
                rva: (index * 4) as i64,
                target: target.to_owned(),
                kind: "direct".to_owned(),
            })
            .collect();
        assert_eq!(
            call_names(&calls).unwrap(),
            r#"["helper","worker","worker"]"#
        );
    }
}
