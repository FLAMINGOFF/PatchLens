use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::Instant;

use differ::{CalleeMap, FunctionDiff, equivalent_after_inlining};
use matcher::{Evidence, MatchKind, MatchResult, MatchStats, Side, match_functions};
use plx::{FuncId, FunctionDetail, Plx, PlxError, Program, Pseudocode};
use rayon::prelude::*;

use crate::config::Config;
use crate::noise::InlineCoverage;
use crate::{
    PairInput, PairPseudocodeLines, PldbError, PseudocodeLines, SideInput, WriteEvidence,
    write_configured,
};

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
    let config = Config::parse(config_json)?;
    check_destination(old_path, new_path, output)?;
    let old = Plx::open(old_path)?;
    let new = Plx::open(new_path)?;
    // Keep features, matching, and persisted structures on the same input snapshots.
    let run =
        old.with_snapshot(|old| new.with_snapshot(|new| Ok(compare(old, new, &config))))??;
    let started = Instant::now();
    write_configured(
        output,
        &PairInput {
            path: None,
            old: run.old.side(),
            new: run.new.side(),
        },
        &run.result,
        &run.diffs,
        &config.json,
        WriteEvidence {
            lines: PairPseudocodeLines {
                old: &run.old.pseudocode_lines,
                new: &run.new.pseudocode_lines,
            },
            inline: &run.inline_coverage,
        },
    )?;
    Ok(RunSummary {
        stats: run.result.stats,
        features_seconds: run.features_seconds,
        matching_seconds: run.matching_seconds,
        diff_seconds: run.diff_seconds,
        write_seconds: started.elapsed().as_secs_f64(),
    })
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

struct Artifact {
    program: Program,
    functions: Vec<FunctionDetail>,
    pseudocode: BTreeMap<FuncId, Pseudocode>,
    pseudocode_lines: PseudocodeLines,
}

impl Artifact {
    fn load(plx: &Plx) -> Result<Self, PlxError> {
        let pseudocode = plx.pseudocode()?;
        let pseudocode_lines = if pseudocode
            .values()
            .any(|code| code.status == "ok" && code.text_zst.is_some())
        {
            plx.pseudocode_lines()?
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            program: plx.program()?,
            functions: plx.all_details()?,
            pseudocode,
            pseudocode_lines,
        })
    }

    fn side(&self) -> SideInput<'_> {
        SideInput {
            plx_path: None,
            program: &self.program,
            functions: &self.functions,
            pseudocode: &self.pseudocode,
        }
    }
}

struct Comparison {
    old: Artifact,
    new: Artifact,
    result: MatchResult,
    diffs: Vec<FunctionDiff>,
    inline_coverage: InlineCoverage,
    features_seconds: f64,
    matching_seconds: f64,
    diff_seconds: f64,
}

fn compare(old: &Plx, new: &Plx, config: &Config) -> Result<Comparison, PldbError> {
    let started = Instant::now();
    validate(old, "old")?;
    validate(new, "new")?;
    let old_features = features::compute(old, &config.features)?;
    let new_features = features::compute(new, &config.features)?;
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
    let old = Artifact::load(old)?;
    let new = Artifact::load(new)?;
    let old_details = functions_by_id(&old.functions);
    let new_details = functions_by_id(&new.functions);
    let pairs = paired_details(&result, &old_details, &new_details)?;
    let callees = CalleeMap {
        old_names: known_names(&old.functions),
        new_names: known_names(&new.functions),
        old_to_new: pairs
            .iter()
            .map(|(old, new)| (old.function.id, new.function.id))
            .collect(),
    };
    let lookup = callees.lookup();
    let diffs = pairs
        .par_iter()
        .map(|(old, new)| lookup.diff_function(old, new, &config.differ))
        .collect();
    let inline_coverage = inline_coverage(
        &old.program,
        &new.program,
        &old_details,
        &new_details,
        &callees.old_to_new,
        &result,
    );
    let diff_seconds = started.elapsed().as_secs_f64();
    Ok(Comparison {
        old,
        new,
        result,
        diffs,
        inline_coverage,
        features_seconds,
        matching_seconds,
        diff_seconds,
    })
}

fn inline_coverage(
    old: &Program,
    new: &Program,
    old_details: &BTreeMap<FuncId, &FunctionDetail>,
    new_details: &BTreeMap<FuncId, &FunctionDetail>,
    pairs: &BTreeMap<FuncId, FuncId>,
    result: &MatchResult,
) -> InlineCoverage {
    let mut coverage = InlineCoverage::default();
    if old.arch != new.arch
        || old.format != new.format
        || old.bits != 64
        || new.bits != 64
        || old.endian != new.endian
    {
        return coverage;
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
                old_details.get(&old_caller),
                old_details.get(&callee),
                new_details.get(&right),
            ),
            (MatchKind::Extracted, None, Some(callee)) if callee == right && old_caller == left => {
                (
                    new_details.get(&new_caller),
                    new_details.get(&callee),
                    old_details.get(&left),
                )
            }
            _ => continue,
        };
        if let (Some(before), Some(body), Some(after)) = (before, body, after)
            && equivalent_after_inlining(&old.arch, before, body, after)
        {
            coverage.hosts.insert((old_caller, new_caller));
            coverage.relations.insert((left, right));
        }
    }
    coverage
}

fn validate(plx: &Plx, side: &str) -> Result<(), PldbError> {
    if let Some(issue) = plx.validate().first() {
        return Err(PldbError::Input(format!("Invalid {side} PLX: {issue}")));
    }
    Ok(())
}

fn functions_by_id(functions: &[FunctionDetail]) -> BTreeMap<FuncId, &FunctionDetail> {
    functions
        .iter()
        .map(|detail| (detail.function.id, detail))
        .collect()
}

fn paired_details<'a>(
    result: &MatchResult,
    old: &BTreeMap<FuncId, &'a FunctionDetail>,
    new: &BTreeMap<FuncId, &'a FunctionDetail>,
) -> Result<Vec<(&'a FunctionDetail, &'a FunctionDetail)>, PldbError> {
    result
        .matches
        .iter()
        .filter(|entry| entry.kind == MatchKind::Matched)
        .map(|entry| {
            let old = entry.old.and_then(|id| old.get(&id)).copied();
            let new = entry.new.and_then(|id| new.get(&id)).copied();
            old.zip(new).ok_or_else(|| {
                PldbError::Input("Missing endpoint for a matched function".to_owned())
            })
        })
        .collect()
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
