//! Populate the structural tables of a v1 comparison session.

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::path::Component;

use differ::{BlockStatus, CallSite, DiffSummary, EdgeChangeKind, EditKind, FunctionDiff};
use matcher::{FunctionMatch, MatchKind, MatchResult, Stage};
use plx::{Edge, FuncId, FunctionDetail, Pseudocode, PseudocodeLine};
use rusqlite::{Statement, Transaction, params};
use serde_json::Value;

use crate::{PairInput, PldbError, SideInput, WriteEvidence, entries, noise, view};

type Functions<'a> = BTreeMap<FuncId, &'a FunctionDetail>;
const EXPORTED_FUNCTION_FLAG: i64 = 64;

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
    evidence: WriteEvidence<'_>,
) -> Result<(), PldbError> {
    let mut writer = SessionWriter::new(tx, pair, config_json, created_at)?;
    let mut diffs_by_pair = BTreeMap::new();
    for diff in diffs {
        if diffs_by_pair.insert((diff.old, diff.new), diff).is_some() {
            return Err(PldbError::Input(format!(
                "duplicate diff for function IDs {} and {}",
                diff.old.0, diff.new.0
            )));
        }
    }
    for row in sorted_matches(result) {
        let old = writer.side(&pair.old, evidence.lines.old, Version::Old, row.old);
        let new = writer.side(&pair.new, evidence.lines.new, Version::New, row.new);
        let diff = if row.kind == MatchKind::Matched {
            row.old
                .zip(row.new)
                .and_then(|pair| diffs_by_pair.remove(&pair))
        } else {
            None
        };
        writer.push(row, old, new, diff, evidence.inline)?;
    }
    if let Some((&(old, new), _)) = diffs_by_pair.first_key_value() {
        return Err(PldbError::Input(format!(
            "diff without a matched function pair: {} -> {}",
            old.0, new.0
        )));
    }
    writer.finish()
}

pub(crate) fn sorted_matches(result: &MatchResult) -> Vec<&FunctionMatch> {
    let mut rows: Vec<_> = result.matches.iter().collect();
    rows.sort_unstable_by_key(|row| match_order(row));
    rows
}

#[derive(Clone, Copy)]
pub(crate) struct ViewSide<'a> {
    pub(crate) body: &'a FunctionDetail,
    pub(crate) code: Option<&'a Pseudocode>,
    pub(crate) lines: &'a [PseudocodeLine],
}

pub(crate) struct SessionWriter<'tx, 'data> {
    meta: Statement<'tx>,
    insert: Statement<'tx>,
    details: DetailRows<'tx>,
    old_functions: Functions<'data>,
    new_functions: Functions<'data>,
    aggregate: noise::Coverage,
    previous: Option<(bool, Option<FuncId>, Option<FuncId>, &'static str)>,
    matched_old: BTreeSet<FuncId>,
    matched_new: BTreeSet<FuncId>,
    next_id: usize,
}

impl<'tx, 'data> SessionWriter<'tx, 'data> {
    pub(crate) fn new(
        tx: &'tx Transaction<'_>,
        pair: &PairInput<'data>,
        config_json: &str,
        created_at: &str,
    ) -> Result<Self, PldbError> {
        let mut meta = tx.prepare("INSERT INTO meta (key, value) VALUES (?1, ?2)")?;
        for (key, value) in [
            ("schema_version", "1"),
            ("patchlens_version", env!("CARGO_PKG_VERSION")),
            ("matcher_version", env!("CARGO_PKG_VERSION")),
            ("created_at", created_at),
            ("config_json", config_json),
            ("noise_version", "1"),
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
        let old_functions = index_functions(pair.old.functions, Version::Old)?;
        let new_functions = index_functions(pair.new.functions, Version::New)?;
        write_side(tx, Version::Old, &pair.old, &old_functions)?;
        write_side(tx, Version::New, &pair.new, &new_functions)?;

        let insert = tx.prepare(
            "INSERT INTO function_match (
            id, pair_id, old_fid, new_fid, old_rva, new_rva, old_name, new_name,
            kind, stage, similarity, confidence, changed, evidence
         ) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )?;
        Ok(Self {
            meta,
            insert,
            details: DetailRows::new(tx)?,
            old_functions,
            new_functions,
            aggregate: noise::resources(pair.old.program, pair.new.program),
            previous: None,
            matched_old: BTreeSet::new(),
            matched_new: BTreeSet::new(),
            next_id: 1,
        })
    }

    fn side(
        &self,
        side: &SideInput<'data>,
        lines: &'data crate::PseudocodeLines,
        version: Version,
        id: Option<FuncId>,
    ) -> Option<ViewSide<'data>> {
        let id = id?;
        let functions = version.endpoint(&self.old_functions, &self.new_functions);
        Some(ViewSide {
            body: functions.get(&id).copied()?,
            code: side.pseudocode.get(&id),
            lines: lines.get(&id).map_or(&[], Vec::as_slice),
        })
    }

    pub(crate) fn push(
        &mut self,
        row: &FunctionMatch,
        old_view: Option<ViewSide<'_>>,
        new_view: Option<ViewSide<'_>>,
        diff: Option<&FunctionDiff>,
        inline: &noise::InlineCoverage,
    ) -> Result<(), PldbError> {
        let id = sql_integer(self.next_id)?;
        self.next_id += 1;
        let key = match_order(row);
        if self.previous == Some(key) {
            return Err(PldbError::Input(format!(
                "duplicate {} relation {:?} -> {:?}",
                key.3, row.old, row.new
            )));
        }
        self.previous = Some(key);
        check_match(row)?;
        let old = endpoint(&self.old_functions, Version::Old, row.old)?;
        let new = endpoint(&self.new_functions, Version::New, row.new)?;
        if let (MatchKind::Matched, Some(old), Some(new)) = (row.kind, row.old, row.new) {
            if !self.matched_old.insert(old) || !self.matched_new.insert(new) {
                return Err(PldbError::Input(
                    "matched function IDs must be one-to-one".into(),
                ));
            }
            if diff.is_none() {
                return Err(PldbError::Input(format!(
                    "missing diff for matched function IDs {} and {}",
                    old.0, new.0
                )));
            }
        }
        if old.is_some() != old_view.is_some() || new.is_some() != new_view.is_some() {
            return Err(PldbError::Input(
                "Missing detail for a function relation".into(),
            ));
        }
        let changed = diff.is_none_or(|diff| diff.changed);
        self.insert.execute(params![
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
            serde_json::to_string(&view::match_evidence(&row.evidence, row.inputs))?,
        ])?;

        let old = old_view.map(|side| side.body);
        let new = new_view.map(|side| side.body);
        let coverage = if let (Some(diff), Some(old), Some(new)) = (diff, old, new) {
            let coverage =
                noise::matched(diff, old, new, inline.hosts.contains(&(diff.old, diff.new)));
            self.details.matched(id, diff, old, new, &coverage)?;
            coverage
        } else if let (Some(old), None) = (old, new) {
            let coverage = noise::one_sided(old);
            self.details
                .one_sided(id, Version::Old, old, &self.old_functions, &coverage)?;
            coverage
        } else if let (None, Some(new)) = (old, new) {
            let coverage = noise::one_sided(new);
            self.details
                .one_sided(id, Version::New, new, &self.new_functions, &coverage)?;
            coverage
        } else {
            let expanded = matches!(row.kind, MatchKind::Inlined | MatchKind::Extracted)
                && row
                    .old
                    .zip(row.new)
                    .is_some_and(|ids| inline.relations.contains(&ids));
            let coverage = if expanded {
                noise::Coverage::classified("inlining", 1)
            } else {
                noise::Coverage::unclassified(1)
            };
            self.details
                .summary(id, &DiffSummary::default(), &coverage)?;
            coverage
        };
        self.aggregate.merge(&coverage);

        if changed || diff.is_some_and(|diff| diff.layout_only) {
            self.details.view.execute(params![
                id,
                view::encode(
                    old,
                    new,
                    diff,
                    old_view.and_then(|side| side.code),
                    new_view.and_then(|side| side.code),
                    old_view.map_or(&[], |side| side.lines),
                    new_view.map_or(&[], |side| side.lines),
                )?
            ])?;
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), PldbError> {
        self.meta.execute(params![
            "noise_summary",
            serde_json::to_string(&self.aggregate)?
        ])?;
        Ok(())
    }
}

fn write_side(
    tx: &Transaction<'_>,
    version: Version,
    side: &SideInput<'_>,
    functions: &Functions<'_>,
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
    let mut program = view::program(side.program);
    let distances = export_distances(functions);
    if !distances.is_empty() {
        program["export_distances"] = Value::Object(
            distances
                .into_iter()
                .map(|(id, distance)| (id.0.to_string(), Value::from(distance)))
                .collect(),
        );
    }
    let entries = entries::entry_points(functions);
    if !entries.distances.is_empty() {
        program["entry_distances"] = Value::Object(
            entries
                .distances
                .into_iter()
                .map(|(id, distance)| (id.0.to_string(), Value::from(distance)))
                .collect(),
        );
        program["entry_kinds"] = Value::Object(
            entries
                .kinds
                .into_iter()
                .map(|(id, kinds)| (id.0.to_string(), Value::from(kinds)))
                .collect(),
        );
    }
    tx.execute(
        "INSERT INTO side (pair_id, side, sha256, file_name, plx_path, program_json)
         VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        params![
            version.name(),
            side.program.sha256,
            side.program.file_name,
            plx_path,
            serde_json::to_string(&program)?
        ],
    )?;
    Ok(())
}

fn export_distances(functions: &Functions<'_>) -> BTreeMap<FuncId, usize> {
    let mut distances = BTreeMap::new();
    let mut frontier = VecDeque::new();
    for (&id, detail) in functions {
        if detail.function.flags & EXPORTED_FUNCTION_FLAG != 0
            || detail.function.name_source == "export"
        {
            distances.insert(id, 0);
            frontier.push_back(id);
        }
    }
    // Starting every export at zero makes the first visit the shortest path.
    while let Some(id) = frontier.pop_front() {
        let distance = distances[&id] + 1;
        for call in &functions[&id].calls {
            if call.callee_ext.is_some() || call.kind == "import" {
                continue;
            }
            if let Some(callee) = call.callee_id
                && functions.contains_key(&callee)
                && let Entry::Vacant(entry) = distances.entry(callee)
            {
                entry.insert(distance);
                frontier.push_back(callee);
            }
        }
    }
    distances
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
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
        coverage: &noise::Coverage,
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
            self.summary(id, &diff.summary, coverage)?;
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
        coverage: &noise::Coverage,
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
            coverage,
        )
    }

    fn summary(
        &mut self,
        id: i64,
        summary: &DiffSummary,
        coverage: &noise::Coverage,
    ) -> Result<(), PldbError> {
        self.summary.execute(params![
            id,
            sql_integer(summary.blocks_added)?,
            sql_integer(summary.blocks_removed)?,
            sql_integer(summary.blocks_modified)?,
            sql_integer(summary.edges_changed)?,
            sql_integer(summary.insns_changed)?,
            call_names(&summary.calls_added)?,
            call_names(&summary.calls_removed)?,
            serde_json::to_string(&coverage.tags)?,
            coverage.ratio(),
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
    use plx::{Call, FunctionInfo, Program};
    use rusqlite::Connection;
    use serde_json::json;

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

    fn function(
        id: i64,
        name_source: &str,
        flags: i64,
        calls: &[(Option<i64>, &str, Option<&str>)],
    ) -> FunctionDetail {
        let entry_rva = id * 16;
        FunctionDetail {
            function: FunctionInfo {
                id: FuncId(id),
                entry_rva,
                name: Some(format!("fixture_{id}")),
                name_source: name_source.to_owned(),
                demangled: None,
                size: 0,
                n_blocks: 0,
                n_insns: 0,
                flags,
            },
            chunks: Vec::new(),
            blocks: Vec::new(),
            instructions: Vec::new(),
            edges: Vec::new(),
            calls: calls
                .iter()
                .enumerate()
                .map(|(index, &(callee, kind, external))| Call {
                    caller_id: FuncId(id),
                    site_index: index as i64,
                    site_rva: entry_rva + index as i64,
                    callee_id: callee.map(FuncId),
                    callee_ext: external.map(str::to_owned),
                    kind: kind.to_owned(),
                })
                .collect(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn stores_side_local_shortest_export_distances_without_external_calls() {
        let old_functions = [
            function(8, "inferred", 0, &[]),
            function(
                1,
                "dwarf",
                EXPORTED_FUNCTION_FLAG,
                &[
                    (Some(2), "direct", None),
                    (Some(5), "direct", Some("fixture!external")),
                    (Some(77), "direct", None),
                    (None, "indirect", None),
                ],
            ),
            function(
                2,
                "inferred",
                0,
                &[(Some(3), "direct", None), (Some(8), "direct", None)],
            ),
            function(3, "pdb", 0, &[(Some(1), "tail", None)]),
            function(
                4,
                "export",
                0,
                &[
                    (Some(3), "indirect", None),
                    (Some(8), "tail", None),
                    (Some(6), "import", None),
                ],
            ),
            function(5, "inferred", 0, &[]),
            function(6, "inferred", 0, &[]),
            function(7, "inferred", 0, &[(Some(1), "direct", None)]),
        ];
        let new_functions = [
            function(1, "dwarf", 0, &[(Some(2), "direct", None)]),
            function(2, "inferred", 0, &[]),
        ];
        let program = Program {
            sha256: "a".repeat(64),
            file_name: "fixture.bin".to_owned(),
            file_size: 0,
            format: "raw".to_owned(),
            arch: "x86_64".to_owned(),
            bits: 64,
            endian: "le".to_owned(),
            image_base: 0,
            compiler: None,
            symbol_source: "none".to_owned(),
            debug_id: None,
            version_info: None,
        };
        let pseudocode = BTreeMap::new();
        let side = |functions| SideInput {
            plx_path: None,
            program: &program,
            functions,
            pseudocode: &pseudocode,
        };
        let pair = PairInput {
            path: None,
            old: side(&old_functions),
            new: side(&new_functions),
        };
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("fixture.pldb");
        crate::write_session(&output, &pair, &MatchResult::default(), &[], "{}").unwrap();
        let connection = Connection::open(output).unwrap();
        let metadata = |version: &str| -> Value {
            let row: String = connection
                .query_row(
                    "SELECT program_json FROM side WHERE side = ?",
                    [version],
                    |row| row.get(0),
                )
                .unwrap();
            serde_json::from_str(&row).unwrap()
        };
        assert_eq!(
            metadata("old")["export_distances"],
            json!({"1": 0, "2": 1, "3": 1, "4": 0, "8": 1})
        );
        // Entry distances use the same call graph, seeded with every entry kind.
        assert_eq!(
            metadata("old")["entry_distances"],
            json!({"1": 0, "2": 1, "3": 1, "4": 0, "8": 1})
        );
        assert_eq!(
            metadata("old")["entry_kinds"],
            json!({"1": ["export"], "4": ["export"]})
        );
        assert_eq!(metadata("new"), view::program(&program));
    }
}
