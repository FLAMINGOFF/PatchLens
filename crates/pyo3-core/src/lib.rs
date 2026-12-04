//! Native Python bindings for PatchLens.

use std::{collections::BTreeMap, path::Path};

use features::Operand;
use plx::{Plx, PlxError};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;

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
        PlxError::UnsupportedSchemaVersion { .. } => PyValueError::new_err(error.to_string()),
        PlxError::Database(_) => PyOSError::new_err(format!("{path}: {error}")),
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
    module.add_function(wrap_pyfunction!(normalize_insn, module)?)?;
    module.add_function(wrap_pyfunction!(normalized_hash, module)?)?;
    module.add("_PLX_V1_SQL", include_str!("../../../schemas/plx-v1.sql"))
}
