//! PLX analysis export storage.

mod validation;

use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

pub use validation::Issue;

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Error)]
pub enum PlxError {
    #[error("could not open PLX database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("unsupported PLX schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: i64, expected: i64 },
}

/// An open, read-only PLX database.
#[derive(Debug)]
pub struct Plx {
    connection: Connection,
}

impl Plx {
    /// Opens an existing PLX database and checks its schema version.
    pub fn open(path: &Path) -> Result<Self, PlxError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(PlxError::UnsupportedSchemaVersion {
                found: version,
                expected: SCHEMA_VERSION,
            });
        }
        Ok(Self { connection })
    }

    /// Checks the structural integrity of the stored analysis.
    pub fn validate(&self) -> Vec<Issue> {
        validation::validate(&self.connection)
    }
}
