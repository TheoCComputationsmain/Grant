-- Grant v2 pillars: atomic escrow, affect state, and robotics physical-OS bus.
-- Every statement is idempotent and safe on both Neon Postgres and SQLite.
-- Stores only capability identifiers, hashes, and redacted summaries: never PII,
-- passwords, payment secrets, or raw scope values.

CREATE TABLE IF NOT EXISTS escrow_bundles (
    id TEXT PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    workspace TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'staged',
    step_count INTEGER NOT NULL DEFAULT 0,
    scope_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decision TEXT
);

CREATE TABLE IF NOT EXISTS escrow_steps (
    id TEXT PRIMARY KEY,
    bundle_id TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    agent TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'staged',
    receipt TEXT,
    receipt_payload TEXT,
    created_at TEXT NOT NULL,
    committed_at TEXT
);

CREATE TABLE IF NOT EXISTS affect_states (
    id TEXT PRIMARY KEY,
    workspace TEXT NOT NULL,
    agent TEXT NOT NULL,
    tone TEXT NOT NULL,
    intensity REAL NOT NULL,
    context_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    decision TEXT,
    affect_token TEXT,
    directives_json TEXT NOT NULL,
    approval_url TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS robotics_envelopes (
    id TEXT PRIMARY KEY,
    record_type TEXT NOT NULL,
    workspace TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    robot_id TEXT NOT NULL,
    geofence_id TEXT NOT NULL,
    max_velocity_mps REAL NOT NULL,
    max_force_newtons REAL NOT NULL,
    allowed_actuators_json TEXT NOT NULL,
    token TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    decision TEXT,
    reason TEXT NOT NULL,
    approval_url TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_escrow_bundles_workspace ON escrow_bundles(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_escrow_steps_bundle ON escrow_steps(bundle_id, step_index);
CREATE INDEX IF NOT EXISTS idx_affect_states_workspace ON affect_states(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_robotics_envelopes_workspace ON robotics_envelopes(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_robotics_envelopes_parent ON robotics_envelopes(envelope_id, record_type);
