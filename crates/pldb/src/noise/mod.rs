//! Count edits directly supported by local compiler or metadata evidence.

mod metadata;

use std::collections::{BTreeMap, BTreeSet};

use differ::{CallSite, FunctionDiff, InstructionView};
use plx::{Edge, FuncId, FunctionDetail, Program, Reference};
use serde::{Deserialize, Serialize};

#[derive(Default)]
pub(crate) struct InlineCoverage {
    pub(crate) hosts: BTreeSet<(FuncId, FuncId)>,
    pub(crate) relations: BTreeSet<(FuncId, FuncId)>,
}

#[derive(Default, Serialize)]
pub(crate) struct Coverage {
    covered: usize,
    total: usize,
    pub(crate) tags: BTreeSet<&'static str>,
}

impl Coverage {
    pub(crate) fn classified(tag: &'static str, units: usize) -> Self {
        Self {
            covered: units,
            total: units,
            tags: BTreeSet::from([tag]),
        }
    }

    pub(crate) fn unclassified(units: usize) -> Self {
        Self {
            total: units,
            ..Self::default()
        }
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.covered += other.covered;
        self.total += other.total;
        self.tags.extend(&other.tags);
    }

    pub(crate) fn ratio(&self) -> f64 {
        self.covered as f64 / self.total.max(1) as f64
    }

    fn site(&mut self, tags: impl IntoIterator<Item = &'static str>) {
        self.total += 1;
        let mut tags = tags.into_iter().peekable();
        if tags.peek().is_some() {
            self.covered += 1;
            self.tags.extend(tags);
        }
    }
}

#[derive(Deserialize)]
struct SiteTag {
    tag: String,
    rva: i64,
}

type Site = (i64, i64);
type Sites = BTreeMap<Site, BTreeSet<&'static str>>;

fn exact_sites(function: &FunctionDetail) -> Sites {
    let mut sites = Sites::new();
    for tag in function.tags.iter().filter(|tag| tag.tag == "noise_site") {
        if let (Some(block), Some(detail)) = (tag.block_id, &tag.detail)
            && let Ok(site) = serde_json::from_str::<SiteTag>(detail)
        {
            let kind = noise_kind(&site.tag)
                .or_else(|| (site.tag == "feature_flag").then_some("feature_flag"));
            if let Some(kind) = kind {
                sites.entry((block, site.rva)).or_default().insert(kind);
            }
        }
    }
    sites
}

fn noise_kind(tag: &str) -> Option<&'static str> {
    match tag {
        "stack_cookie" => Some("stack_cookie"),
        "cfg_check" => Some("cfg_check"),
        "spectre_fence" => Some("spectre_fence"),
        "wil_telemetry" => Some("wil_telemetry"),
        _ => None,
    }
}

fn position(insn: &InstructionView) -> Site {
    (insn.block, insn.rva)
}

fn string_refs(detail: &FunctionDetail) -> Vec<&Reference> {
    detail
        .references
        .iter()
        .filter(|reference| reference.kind == "string")
        .collect()
}

fn has_feature_flag(labels: Option<&BTreeSet<&'static str>>) -> bool {
    labels.is_some_and(|tags| tags.contains("feature_flag"))
}

pub(crate) fn matched(
    diff: &FunctionDiff,
    old: &FunctionDetail,
    new: &FunctionDetail,
    expanded: bool,
) -> Coverage {
    // Identical bodies at different entry RVAs provide separate layout evidence.
    if !diff.changed && !diff.layout_only {
        let mut coverage = if old.function.entry_rva != new.function.entry_rva {
            Coverage::classified("layout", 1)
        } else {
            Coverage::default()
        };
        if diff.summary.ir_changed {
            coverage.site([]);
        }
        return coverage;
    }
    if expanded || diff.layout_only {
        let endpoints = diff
            .insns
            .iter()
            .map(|edit| usize::from(edit.old.is_some()) + usize::from(edit.new.is_some()))
            .sum::<usize>()
            .max(1);
        let mut coverage =
            Coverage::classified(if expanded { "inlining" } else { "layout" }, endpoints);
        if !expanded && diff.summary.ir_changed {
            coverage.site([]);
        }
        return coverage;
    }
    if diff.insns.is_empty() {
        return Coverage::unclassified(1);
    }

    let old_tags = exact_sites(old);
    let new_tags = exact_sites(new);
    let old_refs = string_refs(old);
    let new_refs = string_refs(new);
    let mut old_seen = BTreeSet::new();
    let mut new_seen = BTreeSet::new();
    let mut coverage = Coverage::default();
    for edit in &diff.insns {
        let metadata = edit
            .old
            .as_ref()
            .zip(edit.new.as_ref())
            .is_some_and(|(old, new)| metadata::changed_string(old, new, &old_refs, &new_refs));
        for (insn, tags, seen) in [
            (&edit.old, &old_tags, &mut old_seen),
            (&edit.new, &new_tags, &mut new_seen),
        ] {
            if let Some(insn) = insn
                && seen.insert(position(insn))
            {
                let labels = tags.get(&position(insn));
                let feature_flag = has_feature_flag(labels);
                let labels = labels
                    .filter(|_| !feature_flag)
                    .into_iter()
                    .flatten()
                    .copied();
                coverage
                    .site(labels.chain((metadata && !feature_flag).then_some("version_metadata")));
            }
        }
    }
    if diff.summary.ir_changed
        || unexplained_edge(
            diff.edges.iter().filter_map(|edge| edge.old.as_ref()),
            old,
            &old_seen,
        )
        || unexplained_edge(
            diff.edges.iter().filter_map(|edge| edge.new.as_ref()),
            new,
            &new_seen,
        )
        || unexplained_calls(&diff.summary.calls_removed, &old_seen)
        || unexplained_calls(&diff.summary.calls_added, &new_seen)
    {
        // Evidence without a changed instruction site must not be absorbed
        // into the coverage of another edit in the same function.
        coverage.site([]);
    }
    coverage
}

fn unexplained_calls(calls: &[CallSite], edited: &BTreeSet<Site>) -> bool {
    if calls.is_empty() {
        return false;
    }
    let rvas: BTreeSet<_> = edited.iter().map(|(_, rva)| *rva).collect();
    calls.iter().any(|call| !rvas.contains(&call.rva))
}

fn unexplained_edge<'a>(
    edges: impl Iterator<Item = &'a Edge>,
    function: &FunctionDetail,
    edited: &BTreeSet<Site>,
) -> bool {
    let mut edges = edges.peekable();
    if edges.peek().is_none() {
        return false;
    }
    let mut terminator: BTreeMap<i64, i64> = BTreeMap::new();
    for insn in &function.instructions {
        terminator
            .entry(insn.block_id)
            .and_modify(|rva| *rva = (*rva).max(insn.rva))
            .or_insert(insn.rva);
    }
    edges.any(|edge| {
        !terminator
            .get(&edge.src_block)
            .is_some_and(|rva| edited.contains(&(edge.src_block, *rva)))
    })
}

pub(crate) fn one_sided(function: &FunctionDetail) -> Coverage {
    let helper = function
        .tags
        .iter()
        .filter_map(|tag| {
            (tag.block_id.is_none()
                && tag
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.starts_with("symbol: ")))
            .then(|| noise_kind(&tag.tag))
            .flatten()
        })
        .collect::<BTreeSet<_>>();
    let tags = exact_sites(function);
    let mut coverage = Coverage::default();
    for insn in &function.instructions {
        let labels = tags.get(&(insn.block_id, insn.rva));
        if has_feature_flag(labels) {
            coverage.site([]);
        } else {
            coverage.site(labels.into_iter().flatten().chain(&helper).copied());
        }
    }
    if coverage.total == 0 {
        coverage.site(helper);
    }
    coverage
}

pub(crate) fn resources(old: &Program, new: &Program) -> Coverage {
    if metadata::changed_resources(old, new) {
        Coverage::classified("version_metadata", 1)
    } else {
        Coverage::default()
    }
}
