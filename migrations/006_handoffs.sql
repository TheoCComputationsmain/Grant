-- Grant v2.5.3: signed agent identity and tamper-proof handoff receipts.
-- Every statement is idempotent and safe on both Neon Postgres and SQLite.
-- Stores only identifiers, digests, HMAC signatures, and counts: never raw
-- scope values, prompts, credentials, or PII.

CREATE TABLE IF NOT EXISTS agent_handoffs (
    id TEXT PRIMARY KEY,
    workspace TEXT NOT NULL,
    agent_identity_id TEXT NOT NULL,
    from_agent TEXT NOT NULL,
    to_agent TEXT NOT NULL,
    scope_digest TEXT NOT NULL,
    hmac_signature TEXT NOT NULL,
    receipt_token TEXT NOT NULL,
    parent_handoff_id TEXT NOT NULL,
    allowed_actions_json TEXT NOT NULL,
    max_spend_usd REAL NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_handoffs_workspace ON agent_handoffs(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_handoffs_parent ON agent_handoffs(parent_handoff_id);
CREATE INDEX IF NOT EXISTS idx_agent_handoffs_identity ON agent_handoffs(agent_identity_id, created_at DESC);
