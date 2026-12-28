-- L_AUTH Multi-Project License & Anti-Tamper Authentication Schema (Cloudflare D1)

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  feature_config_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS project_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  kid TEXT UNIQUE NOT NULL,
  ed25519_public_key TEXT NOT NULL,
  ed25519_private_key_enc TEXT NOT NULL,
  asset_key_enc TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_project_keys_project_active
  ON project_keys(project_id, is_active);

CREATE TABLE IF NOT EXISTS licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_key TEXT UNIQUE NOT NULL,
  project_id TEXT NOT NULL,
  customer_label TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'suspended', 'expired')),
  max_machines INTEGER NOT NULL DEFAULT 1,
  entitlements_json TEXT NOT NULL DEFAULT '["standard"]',
  notes TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_licenses_project_status
  ON licenses(project_id, status);

CREATE TABLE IF NOT EXISTS activations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id INTEGER NOT NULL,
  project_id TEXT NOT NULL,
  machine_id TEXT NOT NULL,
  components_json TEXT NOT NULL,
  client_version TEXT NOT NULL DEFAULT 'unknown',
  first_ip TEXT NOT NULL DEFAULT '',
  last_ip TEXT NOT NULL DEFAULT '',
  activated_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  UNIQUE(license_id, machine_id),
  FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_activations_license
  ON activations(license_id);

CREATE INDEX IF NOT EXISTS idx_activations_project_machine
  ON activations(project_id, machine_id);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT,
  license_key TEXT,
  actor TEXT NOT NULL,
  event_type TEXT NOT NULL,
  ip_address TEXT NOT NULL DEFAULT '',
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
  ON audit_logs(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_project
  ON audit_logs(project_id, created_at DESC);
