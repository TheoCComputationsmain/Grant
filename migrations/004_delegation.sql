-- Grant v2.5.1: scoped sub-agent delegation chains.
-- Every statement is idempotent and safe on both Neon Postgres and SQLite.
-- Stores only identifiers, hashes, counts, and redacted summaries: never raw
-- arguments, prompts, credentials, or PII.

CREATE TABLE IF NOT EXISTS delegation_tokens (
    id TEXT PRIMARY KEY,
    record_type TEXT NOT NULL,
    workspace TEXT NOT NULL,
    token TEXT NOT NULL,
    parent_id TEXT NOT NULL,
    parent_agent TEXT NOT NULL,
    child_agent TEXT NOT NULL,
    allowed_actions_json TEXT NOT NULL,
    max_spend_usd REAL NOT NULL,
    max_depth INTEGER NOT NULL,
    current_depth INTEGER NOT NULL DEFAULT 0,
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

CREATE INDEX IF NOT EXISTS idx_delegation_workspace ON delegation_tokens(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_delegation_parent ON delegation_tokens(parent_id, record_type);
