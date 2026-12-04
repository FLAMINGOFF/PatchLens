PRAGMA user_version = 1;

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- Exactly one program row is expected.
CREATE TABLE program (
  sha256        TEXT NOT NULL,
  file_name     TEXT NOT NULL,
  file_size     INTEGER NOT NULL,
  format        TEXT NOT NULL,
  arch          TEXT NOT NULL,
  bits          INTEGER NOT NULL,
  endian        TEXT NOT NULL,
  image_base    INTEGER NOT NULL,
  compiler      TEXT,
  symbol_source TEXT NOT NULL,
  debug_id      TEXT,
  version_info  TEXT
);

CREATE TABLE function (
  id          INTEGER PRIMARY KEY,
  entry_rva   INTEGER NOT NULL UNIQUE,
  name        TEXT,
  name_source TEXT NOT NULL,
  demangled   TEXT,
  size        INTEGER NOT NULL,
  n_blocks    INTEGER NOT NULL,
  n_insns     INTEGER NOT NULL,
  flags       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE function_chunk (
  function_id INTEGER NOT NULL REFERENCES function(id),
  start_rva   INTEGER NOT NULL,
  end_rva     INTEGER NOT NULL, -- Exclusive.
  PRIMARY KEY (function_id, start_rva)
);

CREATE TABLE block (
  id          INTEGER PRIMARY KEY,
  function_id INTEGER NOT NULL REFERENCES function(id),
  start_rva   INTEGER NOT NULL,
  end_rva     INTEGER NOT NULL, -- Exclusive.
  n_insns     INTEGER NOT NULL,
  flags       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE insn (
  block_id INTEGER NOT NULL REFERENCES block(id),
  idx      INTEGER NOT NULL,
  rva      INTEGER NOT NULL,
  bytes    BLOB NOT NULL,
  mnemonic TEXT NOT NULL,
  operands TEXT NOT NULL,
  norm     TEXT NOT NULL,                -- Space-separated normalized mnemonic and operands.
  PRIMARY KEY (block_id, idx)
) WITHOUT ROWID;

CREATE TABLE edge (
  src_block INTEGER NOT NULL REFERENCES block(id),
  dst_block INTEGER NOT NULL REFERENCES block(id),
  kind      TEXT NOT NULL,
  case_idx  INTEGER NOT NULL DEFAULT -1,
  PRIMARY KEY (src_block, dst_block, kind, case_idx)
) WITHOUT ROWID;

CREATE TABLE call (
  caller_id  INTEGER NOT NULL REFERENCES function(id),
  site_index INTEGER NOT NULL,
  site_rva   INTEGER NOT NULL,
  callee_id  INTEGER REFERENCES function(id),
  callee_ext TEXT,
  kind       TEXT NOT NULL,
  PRIMARY KEY (caller_id, site_index)
);

CREATE TABLE ref (
  function_id INTEGER NOT NULL REFERENCES function(id),
  block_id    INTEGER NOT NULL REFERENCES block(id),
  insn_rva    INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  value       TEXT NOT NULL
);

CREATE TABLE pseudocode (
  function_id INTEGER PRIMARY KEY REFERENCES function(id),
  status      TEXT NOT NULL,
  text_zst    BLOB
);

CREATE TABLE ast_node (
  function_id INTEGER NOT NULL REFERENCES function(id),
  id          INTEGER NOT NULL,
  parent      INTEGER,
  kind        TEXT NOT NULL,
  label       TEXT,
  line        INTEGER,
  min_rva     INTEGER,
  max_rva     INTEGER,
  PRIMARY KEY (function_id, id)
) WITHOUT ROWID;

CREATE TABLE ir_summary (
  function_id INTEGER PRIMARY KEY REFERENCES function(id),
  ir_kind     TEXT NOT NULL,
  op_hist     TEXT NOT NULL
);

CREATE TABLE tag (                      -- Function or block annotation from the tagger.
  function_id INTEGER NOT NULL REFERENCES function(id),
  block_id    INTEGER,
  tag         TEXT NOT NULL,
  detail      TEXT
);

CREATE INDEX block_by_function ON block(function_id, start_rva);
CREATE INDEX call_by_callee    ON call(callee_id);
CREATE INDEX ref_by_function   ON ref(function_id);
CREATE INDEX ref_by_value      ON ref(kind, value);
CREATE INDEX tag_by_function   ON tag(function_id);
