-- Grant v2.9.0: Gate sessions (soft-pause) + Grant Radar audit index.
-- Idempotent / additive. SQLite and Postgres compatible.

CREATE TABLE IF NOT EXISTS grant_gate_sessions (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'PENDING_AUTH',
    action_type TEXT NOT NULL DEFAULT '',
    action_summary TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL DEFAULT 'high',
    target_tool TEXT NOT NULL DEFAULT '',
    verification_url TEXT NOT NULL DEFAULT '',
    receipt_url TEXT NOT NULL DEFAULT '',
    org_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    approved_by_label TEXT NOT NULL DEFAULT '',
    audit_hash TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    approved_at TEXT,
    consumed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_gate_sessions_status_expires ON grant_gate_sessions(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_gate_sessions_user ON grant_gate_sessions(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS grant_tool_audits (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL DEFAULT '',
    namespace TEXT NOT NULL DEFAULT '',
    tool_slug TEXT NOT NULL DEFAULT '',
    canonical_name TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    repo_url TEXT NOT NULL DEFAULT '',
    homepage_url TEXT NOT NULL DEFAULT '',
    registry_url TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    has_destructive_capabilities INTEGER NOT NULL DEFAULT 0,
    has_hitl_protection INTEGER NOT NULL DEFAULT 0,
    protection_evidence_json TEXT NOT NULL DEFAULT '[]',
    security_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'UNPROTECTED',
    status_reason TEXT NOT NULL DEFAULT '',
    audit_hash TEXT NOT NULL DEFAULT '',
    claim_status TEXT NOT NULL DEFAULT 'unclaimed',
    claimed_by_user_id TEXT NOT NULL DEFAULT '',
    claimed_by_label TEXT NOT NULL DEFAULT '',
    claimed_at TEXT,
    last_scanned_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_audits_slug ON grant_tool_audits(namespace, tool_slug);
CREATE INDEX IF NOT EXISTS idx_tool_audits_status ON grant_tool_audits(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_audits_source ON grant_tool_audits(source, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_audits_name ON grant_tool_audits(canonical_name);

CREATE TABLE IF NOT EXISTS grant_radar_scan_runs (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    items_found INTEGER NOT NULL DEFAULT 0,
    items_upserted INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_radar_scan_runs_started ON grant_radar_scan_runs(started_at DESC);
