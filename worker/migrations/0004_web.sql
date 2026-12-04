CREATE TABLE tunnels (
  node_id TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
  tunnel_id TEXT NOT NULL UNIQUE,
  account TEXT NOT NULL,
  extra INTEGER NOT NULL DEFAULT 0,
  alerted INTEGER NOT NULL DEFAULT 0,
  remote_alerted INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE web_addresses (
  hostname TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
  project TEXT NOT NULL,
  service TEXT,
  port INTEGER,
  mode TEXT CHECK (mode IS NULL OR mode IN ('allow', 'everyone')),
  state TEXT NOT NULL CHECK (state IN ('opening', 'open', 'failed')),
  pending TEXT CHECK (pending IS NULL OR json_valid(pending)),
  message TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX web_addresses_node_project ON web_addresses (node_id, project);
