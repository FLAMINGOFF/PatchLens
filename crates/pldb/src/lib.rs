//! PatchLens session storage.

mod ast;
mod config;
mod entries;
mod noise;
mod pipeline;
mod view;
mod writer;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use differ::FunctionDiff;
use matcher::MatchResult;
use plx::{FuncId, FunctionDetail, PlxError, Program, Pseudocode, PseudocodeLine};
use rusqlite::{Connection, Transaction};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::config::Config;

pub use ast::diff_pseudocode;
pub use pipeline::{RunSummary, match_and_diff};

pub const PLDB_V1_SQL: &str = include_str!("../../../schemas/pldb-v1.sql");

pub struct SideInput<'a> {
    /// Optional path relative to the caller's cache directory.
    pub plx_path: Option<&'a Path>,
    pub program: &'a Program,
    pub functions: &'a [FunctionDetail],
    pub pseudocode: &'a BTreeMap<FuncId, Pseudocode>,
}

pub struct PairInput<'a> {
    pub path: Option<&'a str>,
    pub old: SideInput<'a>,
    pub new: SideInput<'a>,
}

type PseudocodeLines = BTreeMap<FuncId, Vec<PseudocodeLine>>;

struct PairPseudocodeLines<'a> {
    old: &'a PseudocodeLines,
    new: &'a PseudocodeLines,
}

pub(crate) struct WriteEvidence<'a> {
    pub(crate) lines: PairPseudocodeLines<'a>,
    pub(crate) inline: &'a noise::InlineCoverage,
}

#[derive(Debug, Error)]
pub enum PldbError {
    #[error("{0}")]
    Input(String),
    #[error(transparent)]
    Plx(#[from] PlxError),
    #[error(transparent)]
    Features(#[from] features::FeatureError),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Writes a session beside the destination, then publishes it atomically.
/// The destination's parent directory must exist.
pub fn write_session(
    path: &Path,
    pair: &PairInput<'_>,
    result: &MatchResult,
    diffs: &[FunctionDiff],
    config_json: &str,
) -> Result<(), PldbError> {
    let config = Config::parse(config_json)?;
    let empty = BTreeMap::new();
    write_configured(
        path,
        pair,
        result,
        diffs,
        &config.json,
        WriteEvidence {
            lines: PairPseudocodeLines {
                old: &empty,
                new: &empty,
            },
            inline: &noise::InlineCoverage::default(),
        },
    )
}

fn write_configured(
    path: &Path,
    pair: &PairInput<'_>,
    result: &MatchResult,
    diffs: &[FunctionDiff],
    config_json: &str,
    evidence: WriteEvidence<'_>,
) -> Result<(), PldbError> {
    let (staged, ()) = stage_session(path, |tx, created_at| {
        writer::populate(tx, pair, result, diffs, config_json, created_at, evidence)
    })?;
    publish_session(staged, path)
}

fn stage_session<T>(
    path: &Path,
    write: impl FnOnce(&Transaction<'_>, &str) -> Result<T, PldbError>,
) -> Result<(NamedTempFile, T), PldbError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged = tempfile::Builder::new()
        .prefix(".patchlens-pldb-")
        .tempfile_in(parent)?;
    let result = {
        let mut connection = Connection::open(staged.path())?;
        connection.pragma_update(None, "foreign_keys", true)?;
        let transaction = connection.transaction()?;
        transaction.execute_batch(PLDB_V1_SQL)?;
        let created_at: String =
            transaction.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |row| {
                row.get(0)
            })?;
        let result = write(&transaction, &created_at)?;
        transaction.commit()?;
        connection.close().map_err(|(_, error)| error)?;
        result
    };
    Ok((staged, result))
}

fn publish_session(staged: NamedTempFile, path: &Path) -> Result<(), PldbError> {
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}
