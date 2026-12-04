use std::path::PathBuf;

use rusqlite::Connection;
use score::{ScoreError, score_session};
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

const SCHEMA: &str = include_str!("../../../schemas/pldb-v1.sql");
const DATE: &str = "2000-01-01T00:00:00Z";

struct Session {
    _directory: TempDir,
    path: PathBuf,
}

impl Session {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let path = directory.path().join("test.pldb");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             INSERT INTO meta VALUES ('schema_version', '1'), ('created_at', '2000-01-01T00:00:00Z');
             INSERT INTO pair (id, status) VALUES (1, 'changed');
             INSERT INTO side (pair_id, side, sha256, file_name, program_json) VALUES
                 (1, 'old', 'old-hash', 'synthetic-old', '{}'),
                 (1, 'new', 'new-hash', 'synthetic-new', '{}');
             INSERT INTO function_match
                 (id, pair_id, old_fid, new_fid, old_rva, new_rva, kind, changed, evidence)
             VALUES
                 (2, 1, 11, 21, 0x200, 0x220, 'matched', 1, '[]'),
                 (4, 1, 12, 22, 0x300, 0x330, 'matched', 1, '[]'),
                 (9, 1, 13, 23, 0x100, 0x120, 'matched', 1, '[]'),
                 (10, 1, 14, 24, 0x400, 0x420, 'matched', 0, '[]');
             INSERT INTO diff_summary VALUES
                 (2, 1, 0, 0, 1, 4, '[]', '[]', '[]', 0.3),
                 (4, 1, 0, 0, 1, 4, '[]', '[]', '[]', 0.0),
                 (9, 1, 0, 0, 1, 4, '[]', '[]', '[]', 0.0),
                 (10, 0, 0, 0, 0, 0, '[]', '[]', '[]', 0.0);
             INSERT INTO block_match (match_id, old_block, new_block, status) VALUES
                 (2, 1, 1, 'unchanged'), (2, 2, 2, 'unchanged'), (2, NULL, 3, 'added'),
                 (4, 1, 1, 'unchanged'), (4, 2, 2, 'unchanged'), (4, NULL, 3, 'added'),
                 (9, 1, 1, 'unchanged'), (9, 2, 2, 'unchanged'), (9, NULL, 3, 'added');",
        )
        .unwrap();
        Self {
            _directory: directory,
            path,
        }
    }

    fn db(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }

    fn score(&self, snapshot: &Value, weights: &str) -> Result<(), ScoreError> {
        score_session(&self.path, &snapshot.to_string(), weights)
    }

    fn rows(&self) -> Vec<Finding> {
        self.db().prepare("SELECT id, match_id, rank, score, breakdown, cwe, llm_rank FROM finding ORDER BY rank")
            .unwrap()
            .query_map([], |row| Ok(Finding {
                id: row.get(0)?,
                match_id: row.get(1)?,
                rank: row.get(2)?,
                score: row.get(3)?,
                breakdown: row.get(4)?,
                cwe: row.get(5)?,
                llm_rank: row.get(6)?,
            }))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn hits(&self) -> Vec<(i64, String, f64, String)> {
        self.db()
            .prepare("SELECT finding_id, rule_id, strength, evidence FROM rule_hit ORDER BY rowid")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
}

#[derive(Debug, PartialEq)]
struct Finding {
    id: i64,
    match_id: i64,
    rank: i64,
    score: f64,
    breakdown: String,
    cwe: String,
    llm_rank: Option<i64>,
}

fn hit(id: &str, weight: f64, strength: f64, cwe: &str) -> Value {
    json!({
        "rule_id": id, "weight": weight, "strength": strength, "cwe": [cwe],
        "evidence": [{"kind": "example", "operand": 2}]
    })
}

fn candidate(id: i64, noise: f64, hits: Vec<Value>) -> Value {
    json!({
        "match_id": id, "old_blocks": 2, "new_blocks": 3, "old_insns": 8,
        "new_insns": 12, "entry_distance": 2, "noise": noise, "hits": hits
    })
}

fn snapshot() -> Value {
    json!({
        "created_at": DATE,
        "sides": [[1, "new", "new-hash"], [1, "old", "old-hash"]],
        "candidates": [
            candidate(4, 0.0, vec![]),
            candidate(2, 0.15, vec![hit("test.z", 0.7, 0.8, "CWE-401"), hit("test.a", 0.2, 1.0, "CWE-125")]),
            candidate(9, 0.0, vec![]),
        ]
    })
}

#[test]
fn ranking_is_stable_and_refresh_preserves_hypotheses_and_annotations() {
    let session = Session::new();
    let mut snapshot = snapshot();
    session.score(&snapshot, "{}").unwrap();
    let rows = session.rows();
    assert_eq!(
        rows.iter()
            .map(|row| (row.id, row.match_id, row.rank))
            .collect::<Vec<_>>(),
        [(2, 2, 1), (9, 9, 2), (4, 4, 3)]
    );
    assert_eq!(rows[1].score, rows[2].score);
    assert_eq!(rows[0].cwe, "[\"CWE-125\",\"CWE-401\"]");
    let parts: BTreeBreakdown = serde_json::from_str(&rows[0].breakdown).unwrap();
    assert!((parts["rules"] - 0.76).abs() < 1e-12);
    assert!((parts["reach"] - 0.04).abs() < 1e-12);
    assert!((parts["noise"] + 0.09).abs() < 1e-12);
    assert_eq!(parts["advisory"], 0.0);
    assert!((parts.values().sum::<f64>() - rows[0].score).abs() < 1e-12);
    let hits = session.hits();
    assert_eq!(
        hits.iter()
            .map(|(_, id, _, _)| id.as_str())
            .collect::<Vec<_>>(),
        ["test.a", "test.z"]
    );
    assert_eq!(
        hits[1],
        (
            2,
            "test.z".into(),
            0.8,
            r#"[{"kind":"example","operand":2}]"#.into()
        )
    );

    snapshot["candidates"][1]["hits"]
        .as_array_mut()
        .unwrap()
        .reverse();
    snapshot["candidates"].as_array_mut().unwrap().reverse();
    session.db().execute_batch(
        "UPDATE finding SET llm_rank = 8 WHERE id = 2;
         INSERT INTO hypothesis VALUES (1, 2, 'example', '{}', 0, '2000-01-01');
         INSERT INTO annotation VALUES (1, 'finding:2', 'note', 'Keep the note', NULL, '2000-01-01');",
    ).unwrap();
    let preserved_rows = session.rows();
    session.score(&snapshot, "{}").unwrap();
    assert_eq!(session.rows(), preserved_rows);
    assert_eq!(session.hits(), hits);
    let db = session.db();
    assert_eq!(
        db.query_row(
            "SELECT finding_id FROM hypothesis WHERE id = 1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        db.query_row("SELECT value FROM annotation WHERE id = 1", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap(),
        "Keep the note"
    );
    assert_eq!(
        db.query_row(
            "SELECT value FROM meta WHERE key = 'scoring_version'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "1"
    );
}

type BTreeBreakdown = std::collections::BTreeMap<String, f64>;

fn advisory() -> Value {
    json!({
        "id": "CVE-2000-0001", "source": "local", "title": "Example Driver Elevation of Privilege Vulnerability",
        "impact": "eop", "cwe": ["CWE-416"], "component": "Example Driver",
        "raw_json": "{\"id\":\"CVE-2000-0001\"}"
    })
}

#[test]
fn advisory_matches_contribute_and_the_advisory_is_stored() {
    let session = Session::new();
    let mut snapshot = snapshot();
    snapshot["advisory"] = advisory();
    snapshot["candidates"][0]["advisory"] = json!(1.0);
    session.score(&snapshot, "{\"advisory\": 0.5}").unwrap();
    let rows = session.rows();
    // The advisory match lifts candidate 4 above candidate 9, which had the same score.
    assert_eq!(
        rows.iter().map(|row| row.match_id).collect::<Vec<_>>(),
        [2, 4, 9]
    );
    let parts: BTreeBreakdown = serde_json::from_str(&rows[1].breakdown).unwrap();
    assert!((parts["advisory"] - 0.5).abs() < 1e-12);
    assert!((parts.values().sum::<f64>() - rows[1].score).abs() < 1e-12);
    let stored = |db: &Connection| {
        db.query_row(
            "SELECT id, source, impact, cwe, component FROM advisory",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            },
        )
        .unwrap()
    };
    assert_eq!(
        stored(&session.db()),
        (
            "CVE-2000-0001".into(),
            "local".into(),
            "eop".into(),
            "[\"CWE-416\"]".into(),
            "Example Driver".into()
        )
    );

    // A later advisory replaces the earlier one.
    snapshot["advisory"]["id"] = json!("CVE-2000-0002");
    session.score(&snapshot, "{}").unwrap();
    let count: i64 = session
        .db()
        .query_row("SELECT count(*) FROM advisory", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(stored(&session.db()).0, "CVE-2000-0002");
}

#[test]
fn rejects_nonmatching_snapshots_incomplete_candidates_and_invalid_values() {
    let session = Session::new();
    let snapshot = snapshot();
    session.score(&snapshot, "{}").unwrap();
    let baseline = session.rows();
    let baseline_hits = session.hits();
    let mut stamp = snapshot.clone();
    stamp["created_at"] = json!("another-session");
    let mut sides = snapshot.clone();
    sides["sides"].as_array_mut().unwrap().reverse();
    let mut missing = snapshot.clone();
    missing["candidates"].as_array_mut().unwrap().pop();
    let mut duplicate = snapshot.clone();
    duplicate["candidates"]
        .as_array_mut()
        .unwrap()
        .push(snapshot["candidates"][0].clone());
    let mut unknown = snapshot.clone();
    unknown["candidates"]
        .as_array_mut()
        .unwrap()
        .push(candidate(10, 0.0, vec![]));
    let mut noise = snapshot.clone();
    noise["candidates"][0]["noise"] = json!(1.1);
    let mut hit_strength = snapshot.clone();
    hit_strength["candidates"][1]["hits"][0]["strength"] = json!(-0.1);
    let mut hit_id = snapshot.clone();
    hit_id["candidates"][1]["hits"][0]["rule_id"] = json!("test.a");
    let mut advisory_match = snapshot.clone();
    advisory_match["candidates"][0]["advisory"] = json!(1.5);
    let mut advisory_cwe = snapshot.clone();
    advisory_cwe["advisory"] = advisory();
    advisory_cwe["advisory"]["cwe"] = json!(["CWE-0416"]);
    let mut advisory_raw = snapshot.clone();
    advisory_raw["advisory"] = advisory();
    advisory_raw["advisory"]["id"] = json!(" ");
    for invalid in [
        stamp,
        sides,
        missing,
        duplicate,
        unknown,
        noise,
        hit_strength,
        hit_id,
        advisory_match,
        advisory_cwe,
        advisory_raw,
    ] {
        assert!(matches!(
            session.score(&invalid, "{}"),
            Err(ScoreError::Input(_))
        ));
    }
    assert!(matches!(
        session.score(&snapshot, "{\"extra\": 1}"),
        Err(ScoreError::Json(_))
    ));
    assert!(matches!(
        session.score(&snapshot, "[]"),
        Err(ScoreError::Json(_))
    ));
    let mut positional = snapshot.clone();
    positional["candidates"][0] = json!([4, 2, 3, 8, 12, 2, 0.0, []]);
    assert!(matches!(
        session.score(&positional, "{}"),
        Err(ScoreError::Json(_))
    ));
    assert!(matches!(
        session.score(&snapshot, "{\"noise\": 2}"),
        Err(ScoreError::Input(_))
    ));
    assert_eq!(session.rows(), baseline);
    assert_eq!(session.hits(), baseline_hits);
}

#[test]
fn an_insert_failure_rolls_back_scores_and_rule_hits() {
    let session = Session::new();
    let mut snapshot = snapshot();
    session.score(&snapshot, "{}").unwrap();
    let baseline = session.rows();
    let baseline_hits = session.hits();
    session
        .db()
        .execute_batch(
            "CREATE TRIGGER reject_hit BEFORE INSERT ON rule_hit WHEN NEW.rule_id = 'test.reject'
         BEGIN SELECT RAISE(ABORT, 'rejected by test'); END;",
        )
        .unwrap();
    snapshot["candidates"][1]["hits"][0]["rule_id"] = json!("test.reject");
    assert!(matches!(
        session.score(&snapshot, "{\"reach\": 1}"),
        Err(ScoreError::Database(_))
    ));
    assert_eq!(session.rows(), baseline);
    assert_eq!(session.hits(), baseline_hits);
}

#[test]
fn marks_empty_sessions_without_creating_missing_files() {
    let session = Session::new();
    let db = session.db();
    db.execute("UPDATE function_match SET changed = 0", [])
        .unwrap();
    let mut empty = snapshot();
    empty["candidates"] = json!([]);
    session.score(&empty, "{}").unwrap();
    assert!(session.rows().is_empty());
    assert_eq!(
        db.query_row(
            "SELECT value FROM meta WHERE key = 'scoring_version'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "1"
    );

    let absent = session.path.with_extension("absent");
    assert!(matches!(
        score_session(&absent, &empty.to_string(), "{}"),
        Err(ScoreError::Database(_))
    ));
    assert!(!absent.exists());
    db.pragma_update(None, "user_version", 2).unwrap();
    assert!(matches!(
        session.score(&empty, "{}"),
        Err(ScoreError::UnsupportedSchema { found: 2 })
    ));
}
