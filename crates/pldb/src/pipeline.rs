use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::Instant;

use differ::{CalleeMap, FunctionDiff};
use matcher::{MatchKind, MatchResult, MatchStats, Side, match_functions};
use plx::{FuncId, FunctionDetail, Plx, PlxError, Program, Pseudocode};
use rayon::prelude::*;

use crate::config::Config;
use crate::{PairInput, PldbError, SideInput, write_configured};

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
    )?;
    Ok(RunSummary {
        stats: run.result.stats,
        features_seconds: run.features_seconds,
        matching_seconds: run.matching_seconds,
        diff_seconds: run.diff_seconds,
        write_seconds: started.elapsed().as_secs_f64(),
    })
}

fn check_destination(old: &Path, new: &Path, output: &Path) -> Result<(), PldbError> {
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
}

impl Artifact {
    fn load(plx: &Plx) -> Result<Self, PlxError> {
        Ok(Self {
            program: plx.program()?,
            functions: plx.all_details()?,
            pseudocode: plx.pseudocode()?,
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
    let diff_seconds = started.elapsed().as_secs_f64();
    Ok(Comparison {
        old,
        new,
        result,
        diffs,
        features_seconds,
        matching_seconds,
        diff_seconds,
    })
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
