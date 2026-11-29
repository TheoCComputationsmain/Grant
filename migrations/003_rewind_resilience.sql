-- Grant v2.5: Ctrl+Z rewind, deterministic policy study, and resilience counters.
-- Stores only identifiers, hashes, counts, and compact machine directives.
-- Never stores tool arguments, prompt text, emails, payment details, or PII.

CREATE TABLE IF NOT EXISTS rewind_receipts (
    id TEXT PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    workspace TEXT NOT NULL,
    service_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    before_hash TEXT NOT NULL,
    after_hash TEXT NOT NULL,
    blast_radius INTEGER NOT NULL DEFAULT 0,
    reversible INTEGER NOT NULL DEFAULT 1,
    reversibility_minutes INTEGER NOT NULL DEFAULT 60,
    status TEXT NOT NULL DEFAULT 'previewed',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    rewound_at TEXT,
    repair_plan_json TEXT,
    undo_receipt TEXT
);

CREATE TABLE IF NOT EXISTS resilience_rate_limits (
    identity_hash TEXT NOT NULL,
    bucket TEXT NOT NULL,
    window_started_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (identity_hash, bucket)
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    id TEXT PRIMARY KEY,
    workspace_hash TEXT NOT NULL,
    schema_fingerprint TEXT NOT NULL,
    caps_json TEXT NOT NULL,
    decision TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rewind_workspace ON rewind_receipts(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rewind_expiry ON rewind_receipts(expires_at);
CREATE INDEX IF NOT EXISTS idx_policy_fingerprint ON policy_decisions(schema_fingerprint, created_at DESC);
