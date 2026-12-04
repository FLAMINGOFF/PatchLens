PRAGMA user_version = 1;

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE pair (
  id     INTEGER PRIMARY KEY,
  path   TEXT,
  status TEXT NOT NULL
);

CREATE TABLE side (
  pair_id      INTEGER NOT NULL REFERENCES pair(id),
  side         TEXT NOT NULL CHECK (side IN ('old', 'new')),
  sha256       TEXT NOT NULL,
  file_name    TEXT NOT NULL,
  plx_path     TEXT,
  program_json TEXT NOT NULL,
  PRIMARY KEY (pair_id, side)
);

CREATE TABLE function_match (
  id         INTEGER PRIMARY KEY,
  pair_id    INTEGER NOT NULL REFERENCES pair(id),
  old_fid    INTEGER,
  new_fid    INTEGER,
  old_rva    INTEGER,
  new_rva    INTEGER,
  old_name   TEXT,
  new_name   TEXT,
  kind       TEXT NOT NULL,
  stage      TEXT,
  similarity REAL,
  confidence REAL,
  changed    INTEGER NOT NULL,
  evidence   TEXT NOT NULL
);

CREATE TABLE block_match (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  old_block INTEGER,
  new_block INTEGER,
  status    TEXT NOT NULL,
  cost      REAL
);

CREATE TABLE edge_change (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  side      TEXT NOT NULL,
  src_block INTEGER NOT NULL,
  dst_block INTEGER NOT NULL,
  change    TEXT NOT NULL
);

CREATE TABLE insn_edit (
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  old_block INTEGER,
  new_block INTEGER,
  op        TEXT NOT NULL,
  old_rva   INTEGER,
  new_rva   INTEGER,
  old_text  TEXT,
  new_text  TEXT
);

CREATE TABLE ast_edit (
  match_id INTEGER NOT NULL REFERENCES function_match(id),
  op       TEXT NOT NULL,
  old_node INTEGER,
  new_node INTEGER,
  old_line INTEGER,
  new_line INTEGER,
  detail   TEXT
);

CREATE TABLE diff_summary (
  match_id        INTEGER PRIMARY KEY REFERENCES function_match(id),
  blocks_added    INTEGER NOT NULL,
  blocks_removed  INTEGER NOT NULL,
  blocks_modified INTEGER NOT NULL,
  edges_changed   INTEGER NOT NULL,
  insns_changed   INTEGER NOT NULL,
  calls_added     TEXT NOT NULL,
  calls_removed   TEXT NOT NULL,
  noise_tags      TEXT NOT NULL,
  noise_ratio     REAL NOT NULL
);

CREATE TABLE function_view (
  match_id INTEGER PRIMARY KEY REFERENCES function_match(id),
  view_zst BLOB NOT NULL
);

CREATE TABLE advisory (
  id        TEXT PRIMARY KEY,
  source    TEXT NOT NULL,
  title     TEXT,
  impact    TEXT,
  cwe       TEXT,
  component TEXT,
  raw_json  TEXT NOT NULL
);

CREATE TABLE finding (
  id        INTEGER PRIMARY KEY,
  match_id  INTEGER NOT NULL REFERENCES function_match(id),
  score     REAL NOT NULL,
  rank      INTEGER NOT NULL,
  llm_rank  INTEGER,
  breakdown TEXT NOT NULL,
  cwe       TEXT
);

CREATE TABLE rule_hit (
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  rule_id    TEXT NOT NULL,
  strength   REAL NOT NULL,
  evidence   TEXT NOT NULL
);

CREATE TABLE hypothesis (
  id         INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(id),
  model      TEXT NOT NULL,
  card_json  TEXT NOT NULL,
  validated  INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE annotation (
  id         INTEGER PRIMARY KEY,
  target     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  value      TEXT NOT NULL,
  author     TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX fm_by_pair   ON function_match(pair_id, kind);
CREATE INDEX fm_by_old    ON function_match(old_fid);
CREATE INDEX fm_by_new    ON function_match(new_fid);
CREATE INDEX bm_by_match  ON block_match(match_id);
CREATE INDEX ie_by_match  ON insn_edit(match_id);
CREATE INDEX finding_rank ON finding(rank);
