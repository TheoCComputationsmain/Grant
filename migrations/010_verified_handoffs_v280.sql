-- v2.8.0 Grant Gate: public verified external agent handoffs (/v/{id})
CREATE TABLE IF NOT EXISTS grant_verified_handoffs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'public',
    sender_label TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL DEFAULT '',
    recipient_label TEXT NOT NULL DEFAULT '',
    action_summary TEXT NOT NULL DEFAULT '',
    payload_preview TEXT NOT NULL DEFAULT '',
    payload_sha256 TEXT NOT NULL DEFAULT '',
    audit_signature TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'verified_pending_recipient',
    recipient_note TEXT NOT NULL DEFAULT '',
    views_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    counter_signed_at TEXT,
    expires_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_gvh_org_created ON grant_verified_handoffs(org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_gvh_status ON grant_verified_handoffs(status, created_at);
