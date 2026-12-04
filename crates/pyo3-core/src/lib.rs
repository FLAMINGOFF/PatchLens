//! Native Python bindings for PatchLens.

use std::{collections::BTreeMap, path::Path};

use features::Operand;
use pldb::PldbError;
use plx::{Plx, PlxError};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use score::ScoreError;

#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Return structural validation issues for an existing PLX database.
///
/// Raise ValueError for an unsupported schema version or OSError if the
/// database could not be opened or read.
#[pyfunction]
fn validate_plx(py: Python<'_>, path: &str) -> PyResult<Vec<String>> {
    py.detach(|| {
        let plx = Plx::open(Path::new(path))?;
        Ok(plx.validate().iter().map(ToString::to_string).collect())
    })
    .map_err(|error| match error {
        PlxError::UnsupportedSchemaVersion { .. } | PlxError::InvalidAst { .. } => {
            PyValueError::new_err(error.to_string())
        }
        PlxError::Database(_) => PyOSError::new_err(format!("{path}: {error}")),
    })
}

/// Match two analyzed artifacts and write their differences to a session database.
#[pyfunction]
fn match_and_diff<'py>(
    py: Python<'py>,
    old_plx: &str,
    new_plx: &str,
    out_pldb: &str,
    config_json: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let summary = py
        .detach(|| {
            pldb::match_and_diff(
                Path::new(old_plx),
                Path::new(new_plx),
                Path::new(out_pldb),
                config_json,
            )
        })
        .map_err(session_error)?;

    let stats = summary.stats;
    let result = PyDict::new(py);
    for (key, count) in [
        ("old_functions", stats.old_functions),
        ("new_functions", stats.new_functions),
        ("anchors", stats.anchors),
        ("propagated", stats.propagated),
        ("assigned", stats.assigned),
        ("plugin_seeds", stats.plugin_seeds),
        ("inlined", stats.inlined),
        ("extracted", stats.extracted),
        ("merged", stats.merged),
        ("added", stats.added),
        ("removed", stats.removed),
    ] {
        result.set_item(key, count)?;
    }
    let elapsed = PyDict::new(py);
    for (key, seconds) in [
        ("features", summary.features_seconds),
        ("matching", summary.matching_seconds),
        ("diff", summary.diff_seconds),
        ("write", summary.write_seconds),
    ] {
        elapsed.set_item(key, seconds)?;
    }
    result.set_item("elapsed_seconds", elapsed)?;
    Ok(result)
}

/// Recompute the selected function relations' saved pseudocode AST edits.
#[pyfunction]
fn diff_pseudocode(
    py: Python<'_>,
    old_plx: &str,
    new_plx: &str,
    pldb: &str,
    match_ids: Vec<i64>,
) -> PyResult<usize> {
    py.detach(|| {
        pldb::diff_pseudocode(
            Path::new(old_plx),
            Path::new(new_plx),
            Path::new(pldb),
            &match_ids,
        )
    })
    .map_err(session_error)
}

fn session_error(error: PldbError) -> PyErr {
    match error {
        PldbError::Input(_)
        | PldbError::Json(_)
        | PldbError::Plx(PlxError::UnsupportedSchemaVersion { .. } | PlxError::InvalidAst { .. }) => {
            PyValueError::new_err(error.to_string())
        }
        _ => PyOSError::new_err(error.to_string()),
    }
}

/// Score a local session and atomically refresh its findings and rule hits.
#[pyfunction]
fn score_session(
    py: Python<'_>,
    pldb: &str,
    rule_hits_json: &str,
    weights_json: &str,
) -> PyResult<()> {
    py.detach(|| score::score_session(Path::new(pldb), rule_hits_json, weights_json))
        .map_err(|error| match error {
            ScoreError::Input(_) | ScoreError::Json(_) | ScoreError::UnsupportedSchema { .. } => {
                PyValueError::new_err(error.to_string())
            }
            ScoreError::Database(_) => PyOSError::new_err(format!("{pldb}: {error}")),
        })
}

#[pyfunction]
fn normalize_insn(
    mnemonic: &str,
    operands: Vec<(String, i64, String)>,
    stack_slots: Vec<i64>,
) -> PyResult<String> {
    let decoded = operands
        .iter()
        .map(|(kind, number, text)| match kind.as_str() {
            "register" => Ok(Operand::Register(text)),
            "immediate" => Ok(Operand::Immediate(*number)),
            "stack" => Ok(Operand::Stack(*number)),
            "function" => Ok(Operand::Function(*number)),
            "import" => Ok(Operand::Import(text)),
            "string" => Ok(Operand::String(text)),
            "global" => Ok(Operand::Global(text)),
            "block" => Ok(Operand::Block(*number)),
            "target" => Ok(Operand::Target),
            "text" => Ok(Operand::Text(text)),
            _ => Err(PyValueError::new_err(format!(
                "unknown operand kind {kind:?}"
            ))),
        })
        .collect::<PyResult<Vec<_>>>()?;
    features::normalize_insn(mnemonic, &decoded, &stack_slots)
        .map_err(|error| PyValueError::new_err(error.to_string()))
}

#[pyfunction]
fn normalized_hash(
    py: Python<'_>,
    instructions: Vec<String>,
    symbols: BTreeMap<i64, String>,
) -> String {
    py.detach(|| features::normalized_hash(&instructions, &symbols))
}

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(version, module)?)?;
    module.add_function(wrap_pyfunction!(validate_plx, module)?)?;
    module.add_function(wrap_pyfunction!(match_and_diff, module)?)?;
    module.add_function(wrap_pyfunction!(diff_pseudocode, module)?)?;
    module.add_function(wrap_pyfunction!(score_session, module)?)?;
    module.add_function(wrap_pyfunction!(normalize_insn, module)?)?;
    module.add_function(wrap_pyfunction!(normalized_hash, module)?)?;
    module.add("_PLX_V1_SQL", include_str!("../../../schemas/plx-v1.sql"))?;
    module.add("_PLDB_V1_SQL", pldb::PLDB_V1_SQL)
}
