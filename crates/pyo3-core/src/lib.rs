//! Native Python bindings for PatchLens.

use std::path::Path;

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

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(version, module)?)?;
    module.add_function(wrap_pyfunction!(validate_plx, module)?)?;
    module.add("_PLX_V1_SQL", include_str!("../../../schemas/plx-v1.sql"))
}
