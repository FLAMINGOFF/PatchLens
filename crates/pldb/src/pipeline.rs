use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use differ::{CalleeMap, equivalent_after_inlining};
use matcher::{Evidence, MatchKind, MatchResult, MatchStats, Side, match_functions};
use plx::{FuncId, FunctionDetail, Plx, PlxError, Program, Pseudocode};
use rayon::prelude::*;
use tempfile::NamedTempFile;

use crate::config::Config;
use crate::noise::InlineCoverage;
use crate::writer::{SessionWriter, ViewSide, sorted_matches};
use crate::{PairInput, PldbError, PseudocodeLines, SideInput, publish_session, stage_session};

const RELATIONS_PER_BATCH: usize = 256;

#[derive(Debug)]
pub struct RunSummary {
    pub stats: MatchStats,
    pub features_seconds: f64,
    pub matching_seconds: f64,
    pub diff_seconds: f64,
    pub write_seconds: f64,
}

/// Validates two local PLX snapshots, then generates and publishes a session.
pub fn match_and_diff(
    old_path: &Path,
    new_path: &Path,
    output: &Path,
    config_json: &str,
) -> Result<RunSummary, PldbError> {
    match_in_batches(old_path, new_path, output, config_json, RELATIONS_PER_BATCH)
}

fn match_in_batches(
    old_path: &Path,
    new_path: &Path,
    output: &Path,
    config_json: &str,
    batch_size: usize,
) -> Result<RunSummary, PldbError> {
    let config = Config::parse(config_json)?;
    check_destination(old_path, new_path, output)?;
    let old = Plx::open(old_path)?;
    let new = Plx::open(new_path)?;
    // Keep features, matching, and persisted structures on the same input snapshots.
    let (staged, mut summary) = old.with_snapshot(|old| {
        new.with_snapshot(|new| Ok(compare(old, new, output, &config, batch_size)))
    })??;
    let started = Instant::now();
    publish_session(staged, output)?;
    summary.write_seconds += started.elapsed().as_secs_f64();
    Ok(summary)
}

pub(crate) fn check_destination(old: &Path, new: &Path, output: &Path) -> Result<(), PldbError> {
    let existing = match output.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if [old, new]
        .into_iter()
        .filter_map(|path| path.canonicalize().ok())
        .any(|input| input == existing)
    {
        return Err(PldbError::Input(
            "The session destination must differ from both input PLXs".to_owned(),
        ));
    }
    Ok(())
}

struct ArtifactHeader {
    program: Program,
    functions: Vec<FunctionDetail>,
}

impl ArtifactHeader {
    fn load(plx: &Plx) -> Result<Self, PlxError> {
        // Side provenance needs flags, names, calls, and local function pointers
        // for distances. Leave every other structural row in the input database.
        let mut functions: Vec<_> = plx
            .functions()?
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
        let positions: BTreeMap<_, _> = functions
            .iter()
            .enumerate()
            .map(|(index, detail)| (detail.function.id, index))
            .collect();
        for call in plx.call_graph()?.calls {
            if let Some(&index) = positions.get(&call.caller_id) {
                functions[index].calls.push(call);
            }
        }
        for reference in plx.function_pointer_refs()? {
            if let Some(&index) = positions.get(&reference.function_id) {
                functions[index].references.push(reference);
            }
        }
        Ok(Self {
            program: plx.program()?,
            functions,
        })
    }

    fn side<'a>(&'a self, pseudocode: &'a BTreeMap<FuncId, Pseudocode>) -> SideInput<'a> {
        SideInput {
            plx_path: None,
            program: &self.program,
            functions: &self.functions,
            pseudocode,
        }
    }
}

struct BodyBatch {
    bodies: BTreeMap<FuncId, FunctionDetail>,
    pseudocode: BTreeMap<FuncId, Pseudocode>,
    lines: PseudocodeLines,
}

impl BodyBatch {
    fn load(plx: &Plx, ids: &[FuncId]) -> Result<Self, PlxError> {
        let bodies = plx
            .details_for_ids(ids)?
            .into_iter()
            .map(|body| (body.function.id, body))
            .collect();
        let pseudocode = plx.pseudocode_for_ids(ids)?;
        let lines = if pseudocode
            .values()
            .any(|code| code.status == "ok" && code.text_zst.is_some())
        {
            plx.pseudocode_lines_for_ids(ids)?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            bodies,
            pseudocode,
            lines,
        })
    }

    fn side(&self, id: Option<FuncId>) -> Option<ViewSide<'_>> {
        let id = id?;
        Some(ViewSide {
            body: self.bodies.get(&id)?,
            code: self.pseudocode.get(&id),
            lines: self.lines.get(&id).map_or(&[], Vec::as_slice),
        })
    }
}

fn compare(
    old: &Plx,
    new: &Plx,
    output: &Path,
    config: &Config,
    batch_size: usize,
) -> Result<(NamedTempFile, RunSummary), PldbError> {
    let started = Instant::now();
    validate(old, "old")?;
    validate(new, "new")?;
    let old_features = features::compute_for_matching(old, &config.features)?;
    let new_features = features::compute_for_matching(new, &config.features)?;
    let features_seconds = started.elapsed().as_secs_f64();

    let started = Instant::now();
    let result = match_functions(
        Side {
            plx: old,
            features: &old_features,
        },
        Side {
            plx: new,
            features: &new_features,
        },
        &config.matcher,
    )?;
    let matching_seconds = started.elapsed().as_secs_f64();
    drop(old_features);
    drop(new_features);

    let started = Instant::now();
    let old_header = ArtifactHeader::load(old)?;
    let new_header = ArtifactHeader::load(new)?;
    let callees = callee_map(&old_header.functions, &new_header.functions, &result);
    let lookup = callees.lookup();
    let inline = inline_coverage(
        &old_header.program,
        &new_header.program,
        |id| old.detail(id).map(Some),
        |id| new.detail(id).map(Some),
        &callees.old_to_new,
        &result,
    )?;
    let ordered = sorted_matches(&result);
    let preparation = started.elapsed();
    let empty = BTreeMap::new();
    let pair = PairInput {
        path: None,
        old: old_header.side(&empty),
        new: new_header.side(&empty),
    };
    let staging = Instant::now();
    let (staged, diff_batches) = stage_session(output, |tx, created_at| {
        let mut writer = SessionWriter::new(tx, &pair, &config.json, created_at)?;
        let mut diff_batches = Duration::ZERO;
        for rows in ordered.chunks(batch_size) {
            let started = Instant::now();
            let old_ids: Vec<_> = rows.iter().filter_map(|row| row.old).collect();
            let new_ids: Vec<_> = rows.iter().filter_map(|row| row.new).collect();
            let old = BodyBatch::load(old, &old_ids)?;
            let new = BodyBatch::load(new, &new_ids)?;
            let inputs: Vec<_> = rows
                .iter()
                .map(|row| (row, old.side(row.old), new.side(row.new)))
                .collect();
            let diffs: Vec<_> = inputs
                .par_iter()
                .map(|(row, old, new)| {
                    if row.kind != MatchKind::Matched {
                        return Ok(None);
                    }
                    let (old, new) = old.zip(*new).ok_or_else(missing_matched_endpoint)?;
                    Ok(Some(lookup.diff_function(
                        old.body,
                        new.body,
                        &config.differ,
                    )))
                })
                .collect::<Result<_, PldbError>>()?;
            diff_batches += started.elapsed();

            for ((row, old, new), diff) in inputs.into_iter().zip(&diffs) {
                writer.push(row, old, new, diff.as_ref(), &inline)?;
            }
        }
        writer.finish()?;
        Ok(diff_batches)
    })?;
    let write_seconds = staging.elapsed().saturating_sub(diff_batches).as_secs_f64();
    Ok((
        staged,
        RunSummary {
            stats: result.stats,
            features_seconds,
            matching_seconds,
            diff_seconds: (preparation + diff_batches).as_secs_f64(),
            write_seconds,
        },
    ))
}

fn callee_map(old: &[FunctionDetail], new: &[FunctionDetail], result: &MatchResult) -> CalleeMap {
    CalleeMap {
        old_names: known_names(old),
        new_names: known_names(new),
        old_to_new: result
            .matches
            .iter()
            .filter(|row| row.kind == MatchKind::Matched)
            .filter_map(|row| row.old.zip(row.new))
            .collect(),
    }
}

fn missing_matched_endpoint() -> PldbError {
    PldbError::Input("Missing endpoint for a matched function".to_owned())
}

fn inline_coverage(
    old: &Program,
    new: &Program,
    old_detail: impl Fn(FuncId) -> Result<Option<FunctionDetail>, PlxError>,
    new_detail: impl Fn(FuncId) -> Result<Option<FunctionDetail>, PlxError>,
    pairs: &BTreeMap<FuncId, FuncId>,
    result: &MatchResult,
) -> Result<InlineCoverage, PlxError> {
    let mut coverage = InlineCoverage::default();
    if old.arch != new.arch
        || old.format != new.format
        || old.bits != 64
        || new.bits != 64
        || old.endian != new.endian
    {
        return Ok(coverage);
    }
    for relation in &result.matches {
        if !matches!(relation.kind, MatchKind::Inlined | MatchKind::Extracted) {
            continue;
        }
        let Some((left, right)) = relation.old.zip(relation.new) else {
            continue;
        };
        let Some((old_caller, new_caller, old_callee, new_callee)) =
            relation.evidence.iter().find_map(|evidence| {
                if let Evidence::ChangedCall {
                    old_caller,
                    new_caller,
                    old_callee,
                    new_callee,
                } = *evidence
                {
                    Some((old_caller, new_caller, old_callee, new_callee))
                } else {
                    None
                }
            })
        else {
            continue;
        };
        if pairs.get(&old_caller) != Some(&new_caller) {
            continue;
        }
        let (before, body, after) = match (relation.kind, old_callee, new_callee) {
            (MatchKind::Inlined, Some(callee), None) if callee == left && new_caller == right => (
                old_detail(old_caller)?,
                old_detail(callee)?,
                new_detail(right)?,
            ),
            (MatchKind::Extracted, None, Some(callee)) if callee == right && old_caller == left => {
                (
                    new_detail(new_caller)?,
                    new_detail(callee)?,
                    old_detail(left)?,
                )
            }
            _ => continue,
        };
        if let (Some(before), Some(body), Some(after)) = (before, body, after)
            && equivalent_after_inlining(&old.arch, &before, &body, &after)
        {
            coverage.hosts.insert((old_caller, new_caller));
            coverage.relations.insert((left, right));
        }
    }
    Ok(coverage)
}

fn validate(plx: &Plx, side: &str) -> Result<(), PldbError> {
    if let Some(issue) = plx.validate().first() {
        return Err(PldbError::Input(format!("Invalid {side} PLX: {issue}")));
    }
    Ok(())
}

fn known_names(functions: &[FunctionDetail]) -> BTreeMap<FuncId, String> {
    functions
        .iter()
        .filter_map(|detail| {
            let function = &detail.function;
            let name = function.name.as_ref().filter(|name| !name.is_empty())?;
            matches!(
                function.name_source.as_str(),
                "pdb" | "dwarf" | "export" | "import" | "fid"
            )
            .then(|| (function.id, name.clone()))
        })
        .collect()
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod parity_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};
    use serde_json::{Value, json};

    const PLX_SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");
    const OLD: &str = include_str!("../../../testdata/fixtures/rules/added-length-check-old.sql");
    const NEW: &str = include_str!("../../../testdata/fixtures/rules/added-length-check-new.sql");

    fn write_fixture(path: &Path, rows: &str, text: &str, ast_rows: &str) {
        let connection = Connection::open(path).unwrap();
        connection.execute_batch(PLX_SCHEMA).unwrap();
        connection.execute_batch(rows).unwrap();
        connection
            .execute(
                "INSERT INTO pseudocode (function_id, status, text_zst)
                 SELECT id, 'ok', ?1 FROM function WHERE name = 'patchlens_case'",
                params![zstd::bulk::compress(text.as_bytes(), 1).unwrap()],
            )
            .unwrap();
        connection.execute_batch(ast_rows).unwrap();
    }

    #[test]
    fn persists_saved_pseudocode_and_exact_line_spans_from_both_plxs() {
        let scratch = tempfile::tempdir().unwrap();
        let old = scratch.path().join("old.plx");
        let new = scratch.path().join("new.plx");
        let old_text = "unsigned patchlens_case(unsigned input) {\n    return input;\n}\n";
        let new_text =
            "unsigned patchlens_case(unsigned input) {\n    return input < 33 ? input : 0;\n}\n";
        write_fixture(
            &old,
            OLD,
            old_text,
            "INSERT INTO ast_node VALUES
                (2, 13, NULL, 'token', NULL, 2, 4480, 4481),
                (2, 14, NULL, 'token', NULL, 4, 4481, 4481);",
        );
        write_fixture(
            &new,
            NEW,
            new_text,
            "INSERT INTO ast_node VALUES
                (2, 1, NULL, 'group', NULL, 2, 4480, 4501),
                (2, 2, 1, 'token', NULL, 2, 4496, 4498),
                (2, 3, 1, 'token', NULL, 2, 4480, 4483),
                (2, 4, 1, 'token', NULL, 2, 4496, 4498);",
        );

        let create_view = |name| {
            let output = scratch.path().join(name);
            match_and_diff(&old, &new, &output, "{}").unwrap();
            let connection = Connection::open(output).unwrap();
            connection
                .query_row(
                    "SELECT view_zst FROM function_view JOIN function_match
                         ON function_view.match_id = function_match.id
                     WHERE old_name = 'patchlens_case' AND new_name = 'patchlens_case'",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .unwrap()
        };
        let payload = create_view("first.pldb");
        assert_eq!(payload, create_view("second.pldb"));
        let view: Value =
            serde_json::from_slice(&zstd::stream::decode_all(payload.as_slice()).unwrap()).unwrap();
        assert_eq!(
            view["old"]["pseudocode"],
            json!({
                "status": "ok", "text": old_text,
                "lines": [{"line": 2, "min_rva": 4480, "max_rva": 4481}]
            })
        );
        assert_eq!(
            view["new"]["pseudocode"],
            json!({
                "status": "ok", "text": new_text,
                "lines": [
                    {"line": 2, "min_rva": 4480, "max_rva": 4483},
                    {"line": 2, "min_rva": 4496, "max_rva": 4498}
                ]
            })
        );
    }
}
