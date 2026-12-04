//! PLX analysis export storage.

mod model;
mod reader;
mod validation;

use std::path::Path;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

pub use model::{
    AstNode, Block, Call, CallGraph, Edge, FuncId, FunctionChunk, FunctionDetail, FunctionInfo,
    Instruction, IrSummary, Program, Pseudocode, PseudocodeLine, Reference, Tag,
};
pub use validation::Issue;

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Error)]
pub enum PlxError {
    #[error("could not open PLX database: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("unsupported PLX schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: i64, expected: i64 },
    #[error("invalid PLX AST for function {function_id}: {reason}")]
    InvalidAst {
        function_id: i64,
        reason: &'static str,
    },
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

    /// Runs several reads in one SQLite snapshot.
    ///
    /// Nested calls reuse the active read transaction.
    pub fn with_snapshot<T>(
        &self,
        operation: impl FnOnce(&Self) -> Result<T, PlxError>,
    ) -> Result<T, PlxError> {
        if !self.connection.is_autocommit() {
            return operation(self);
        }

        let snapshot = self.connection.unchecked_transaction()?;
        let result = operation(self)?;
        snapshot.commit()?;
        Ok(result)
    }

    /// Checks the structural integrity of the stored analysis.
    pub fn validate(&self) -> Vec<Issue> {
        validation::validate(&self.connection)
    }
}
