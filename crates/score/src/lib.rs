//! Score changed functions in a local PatchLens session.

mod formula;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::path::Path;

use formula::{Breakdown, Edits, Size, Weights, contributions};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use thiserror::Error;

const PLDB_SCHEMA_VERSION: i64 = 1;
const SCORING_VERSION: &str = "1";

#[derive(Debug, Error)]
pub enum ScoreError {
    #[error("{0}")]
    Input(String),
    #[error("unsupported PLDB schema version {found} (expected {PLDB_SCHEMA_VERSION})")]
    UnsupportedSchema { found: i64 },
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
}

type Side = (i64, String, String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    created_at: String,
    sides: Vec<Side>,
    #[serde(default)]
    advisory: Option<AdvisoryRecord>,
    #[serde(deserialize_with = "object_list")]
    candidates: Vec<CandidateInput>,
}

/// The advisory used for this ranking, stored beside the findings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvisoryRecord {
    id: String,
    source: String,
    title: Option<String>,
    impact: Option<String>,
    cwe: Vec<String>,
    component: Option<String>,
    raw_json: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateInput {
    match_id: i64,
    old_blocks: u64,
    new_blocks: u64,
    old_insns: u64,
    new_insns: u64,
    entry_distance: Option<u64>,
    #[serde(default)]
    advisory: f64,
    noise: f64,
    #[serde(deserialize_with = "object_list")]
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hit {
    rule_id: String,
    weight: f64,
    strength: f64,
    cwe: Vec<String>,
    evidence: Vec<BTreeMap<String, Value>>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct MatchKey {
    pair_id: i64,
    old_rva: Option<i64>,
    new_rva: Option<i64>,
    id: i64,
}

struct Change {
    key: MatchKey,
    has_old: bool,
    has_new: bool,
    has_view: bool,
    edits: Edits,
    noise: f64,
}

struct Finding {
    key: MatchKey,
    score: f64,
    breakdown: Breakdown,
    hits: Vec<Hit>,
}

// Struct derives also accept positional arrays. Restrict records to named
// JSON fields while preserving Serde's checks for duplicate keys.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn object_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Vec::<Object<T>>::deserialize(deserializer)
        .map(|items| items.into_iter().map(|Object(item)| item).collect())
}

/// Atomically replace the scores and rule hits for a compatible session snapshot.
pub fn score_session(
    path: &Path,
    rule_hits_json: &str,
    weights_json: &str,
) -> Result<(), ScoreError> {
    let Object(snapshot): Object<Snapshot> = serde_json::from_str(rule_hits_json)?;
    let Object(weights): Object<Weights> = serde_json::from_str(weights_json)?;
    validate_weights(&weights)?;
    let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    validate_snapshot(&tx, &snapshot)?;
    if let Some(advisory) = &snapshot.advisory {
        write_advisory(&tx, advisory)?;
    }
    let findings = score_changes(&tx, snapshot.candidates, &weights)?;
    write_findings(&tx, &findings)?;
    tx.commit()?;
    Ok(())
}

fn validate_weights(weights: &Weights) -> Result<(), ScoreError> {
    for (name, value) in [
        ("magnitude", weights.magnitude),
        ("reach", weights.reach),
        ("advisory", weights.advisory),
        ("noise", weights.noise),
    ] {
        unit_interval(value, &format!("{name} weight"))?;
    }
    Ok(())
}

fn validate_snapshot(tx: &Transaction<'_>, snapshot: &Snapshot) -> Result<(), ScoreError> {
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != PLDB_SCHEMA_VERSION {
        return Err(ScoreError::UnsupportedSchema { found: version });
    }
    let stored_version = meta_value(tx, "schema_version")?;
    if stored_version.as_deref() != Some("1") {
        return Err(invalid("invalid PLDB schema version metadata"));
    }
    let stored_created_at = meta_value(tx, "created_at")?;
    if snapshot.created_at.trim().is_empty()
        || stored_created_at.as_deref() != Some(&snapshot.created_at)
    {
        return Err(invalid("session snapshot does not match PLDB created_at"));
    }
    let mut select = tx.prepare("SELECT pair_id, side, sha256 FROM side ORDER BY pair_id, side")?;
    let sides = select
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<Side>, _>>()?;
    if snapshot.sides != sides {
        return Err(invalid("session snapshot does not match PLDB side hashes"));
    }
    Ok(())
}

fn meta_value(tx: &Transaction<'_>, key: &str) -> Result<Option<String>, ScoreError> {
    Ok(tx
        .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()?)
}

fn unit_interval(value: f64, label: &str) -> Result<(), ScoreError> {
    if (0.0..=1.0).contains(&value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{label} must be finite and between 0 and 1"
        )))
    }
}

fn score_changes(
    tx: &Transaction<'_>,
    candidates: Vec<CandidateInput>,
    weights: &Weights,
) -> Result<Vec<Finding>, ScoreError> {
    let mut by_id = BTreeMap::new();
    for candidate in candidates {
        let id = candidate.match_id;
        if by_id.insert(id, candidate).is_some() {
            return Err(invalid(format!("duplicate candidate match ID {id}")));
        }
    }
    let mut select = tx.prepare(
        "SELECT fm.id, fm.pair_id, fm.old_rva, fm.new_rva, fm.old_fid IS NOT NULL,
                fm.new_fid IS NOT NULL, EXISTS (SELECT 1 FROM function_view WHERE match_id = fm.id),
                ds.blocks_added, ds.blocks_removed, ds.blocks_modified, ds.edges_changed,
                ds.insns_changed, ds.noise_ratio
         FROM function_match AS fm JOIN diff_summary AS ds ON ds.match_id = fm.id
         WHERE fm.changed = 1 ORDER BY fm.id",
    )?;
    let mut approximate = tx.prepare(
        "SELECT count(old_block), count(new_block) FROM block_match WHERE match_id = ?1",
    )?;
    let mut findings = Vec::with_capacity(by_id.len());
    for change in select.query_map([], read_change)? {
        let change = change?;
        let id = change.key.id;
        let mut candidate = by_id
            .remove(&id)
            .ok_or_else(|| invalid(format!("session snapshot is missing changed match ID {id}")))?;
        unit_interval(change.noise, "stored noise ratio")?;
        unit_interval(candidate.noise, "candidate noise ratio")?;
        unit_interval(candidate.advisory, "candidate advisory match")?;
        let rules = rule_contribution(&mut candidate.hits)?;
        let size = measure_size(&change, &candidate, &mut approximate)?;
        let breakdown = contributions(
            weights,
            &change.edits,
            &size,
            rules,
            candidate.entry_distance,
            candidate.advisory,
            change.noise.max(candidate.noise),
        );
        findings.push(Finding {
            key: change.key,
            score: breakdown.total(),
            breakdown,
            hits: candidate.hits,
        });
    }
    if let Some((id, _)) = by_id.first_key_value() {
        return Err(invalid(format!(
            "match ID {id} is not a changed PLDB candidate"
        )));
    }
    findings.sort_unstable_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.key.cmp(&right.key))
    });
    Ok(findings)
}

fn read_change(row: &rusqlite::Row<'_>) -> rusqlite::Result<Change> {
    Ok(Change {
        key: MatchKey {
            id: row.get(0)?,
            pair_id: row.get(1)?,
            old_rva: row.get(2)?,
            new_rva: row.get(3)?,
        },
        has_old: row.get(4)?,
        has_new: row.get(5)?,
        has_view: row.get(6)?,
        edits: Edits {
            added: count_at(row, 7)?,
            removed: count_at(row, 8)?,
            modified: count_at(row, 9)?,
            edges: count_at(row, 10)?,
            instructions: count_at(row, 11)?,
        },
        noise: row.get(12)?,
    })
}

fn count_at(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn measure_size(
    change: &Change,
    candidate: &CandidateInput,
    approximate: &mut rusqlite::Statement<'_>,
) -> Result<Size, ScoreError> {
    let one_sided = !(change.has_old && change.has_new);
    if !(change.has_old || change.has_new) {
        return Err(invalid(format!(
            "match ID {} has no endpoints",
            change.key.id
        )));
    }
    if change.has_view {
        if (!change.has_old && (candidate.old_blocks > 0 || candidate.old_insns > 0))
            || (!change.has_new && (candidate.new_blocks > 0 || candidate.new_insns > 0))
        {
            return Err(invalid(format!(
                "match ID {} reports a size for an absent endpoint",
                change.key.id
            )));
        }
        return Ok(Size {
            blocks: candidate.old_blocks.max(candidate.new_blocks),
            instructions: candidate.old_insns.max(candidate.new_insns),
            one_sided,
        });
    }

    // Block-match rows describe complete block coverage when present. Older
    // sessions without a view only expose edits as a lower bound on full size.
    let (old, new) = approximate.query_row([change.key.id], |row| {
        Ok((count_at(row, 0)?, count_at(row, 1)?))
    })?;
    let blocks = old
        .max(new)
        .max(
            change
                .edits
                .added
                .max(change.edits.removed)
                .saturating_add(change.edits.modified),
        )
        .max(1);
    Ok(Size {
        blocks,
        instructions: blocks.saturating_mul(4).max(change.edits.instructions),
        one_sided,
    })
}

fn write_advisory(tx: &Transaction<'_>, advisory: &AdvisoryRecord) -> Result<(), ScoreError> {
    if advisory.id.trim().is_empty() || advisory.source.trim().is_empty() {
        return Err(invalid("advisory ID and source must not be empty"));
    }
    validate_cwes(&advisory.cwe)?;
    serde_json::from_str::<Value>(&advisory.raw_json)?;
    // A session keeps the one advisory its current ranking used.
    tx.execute("DELETE FROM advisory", [])?;
    tx.execute(
        "INSERT INTO advisory (id, source, title, impact, cwe, component, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            advisory.id,
            advisory.source,
            advisory.title,
            advisory.impact,
            serde_json::to_string(&advisory.cwe)?,
            advisory.component,
            advisory.raw_json,
        ],
    )?;
    Ok(())
}

fn validate_cwes(cwes: &[String]) -> Result<(), ScoreError> {
    for cwe in cwes {
        if !cwe.strip_prefix("CWE-").is_some_and(|number| {
            !number.is_empty()
                && !number.starts_with('0')
                && number.bytes().all(|digit| digit.is_ascii_digit())
        }) {
            return Err(invalid(format!("invalid CWE identifier {cwe:?}")));
        }
    }
    Ok(())
}

fn rule_contribution(hits: &mut [Hit]) -> Result<f64, ScoreError> {
    hits.sort_unstable_by(|left, right| left.rule_id.cmp(&right.rule_id));
    if let Some(pair) = hits
        .windows(2)
        .find(|pair| pair[0].rule_id == pair[1].rule_id)
    {
        return Err(invalid(format!("duplicate rule ID {:?}", pair[0].rule_id)));
    }
    let mut total = 0.0;
    for hit in hits {
        if hit.rule_id.trim().is_empty() {
            return Err(invalid("rule ID must not be empty"));
        }
        unit_interval(hit.weight, "rule weight")?;
        unit_interval(hit.strength, "rule strength")?;
        validate_cwes(&hit.cwe)?;
        total += hit.weight * hit.strength;
    }
    Ok(total)
}

fn write_findings(tx: &Transaction<'_>, findings: &[Finding]) -> Result<(), ScoreError> {
    if let Some(id) = tx
        .query_row(
            "SELECT id FROM finding WHERE id <> match_id LIMIT 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    {
        return Err(invalid(format!(
            "existing finding {id} has an incompatible match ID"
        )));
    }
    tx.execute("DELETE FROM rule_hit", [])?;
    tx.execute(
        "DELETE FROM finding WHERE NOT EXISTS (
             SELECT 1 FROM function_match AS fm JOIN diff_summary AS ds ON ds.match_id = fm.id
             WHERE fm.id = finding.match_id AND fm.changed = 1
         )",
        [],
    )?;
    let mut finding_row = tx.prepare(
        "INSERT INTO finding (id, match_id, score, rank, breakdown, cwe)
         VALUES (?1, ?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET
             score = excluded.score, rank = excluded.rank, breakdown = excluded.breakdown,
             cwe = excluded.cwe",
    )?;
    let mut hit_row = tx.prepare(
        "INSERT INTO rule_hit (finding_id, rule_id, strength, evidence) VALUES (?1, ?2, ?3, ?4)",
    )?;
    for (index, finding) in findings.iter().enumerate() {
        let rank = i64::try_from(index + 1).map_err(|_| invalid("too many findings to rank"))?;
        let id = finding.key.id;
        let cwes: BTreeSet<_> = finding.hits.iter().flat_map(|hit| &hit.cwe).collect();
        finding_row.execute(params![
            id,
            finding.score,
            rank,
            serde_json::to_string(&finding.breakdown)?,
            serde_json::to_string(&cwes)?,
        ])?;
        for hit in &finding.hits {
            hit_row.execute(params![
                id,
                hit.rule_id,
                hit.strength,
                serde_json::to_string(&hit.evidence)?
            ])?;
        }
    }
    tx.execute(
        "INSERT INTO meta (key, value) VALUES ('scoring_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [SCORING_VERSION],
    )?;
    Ok(())
}

fn invalid(detail: impl Into<String>) -> ScoreError {
    ScoreError::Input(detail.into())
}
