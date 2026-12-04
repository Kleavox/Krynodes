CREATE TABLE moves (
  id TEXT PRIMARY KEY,
  project TEXT NOT NULL,
  source_id TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
  target_id TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
  receive_id TEXT,
  move_id TEXT,
  prepared TEXT NOT NULL CHECK (json_valid(prepared)),
  document TEXT CHECK (document IS NULL OR json_valid(document)),
  state TEXT NOT NULL CHECK (state IN ('prepared', 'running', 'done', 'failed')),
  target_ok INTEGER CHECK (target_ok IS NULL OR target_ok IN (0, 1)),
  source_ok INTEGER CHECK (source_ok IS NULL OR source_ok IN (0, 1)),
  message TEXT,
  note TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);

CREATE INDEX moves_state_started ON moves (state, started_at);
