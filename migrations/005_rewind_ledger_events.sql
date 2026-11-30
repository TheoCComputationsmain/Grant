-- Grant v2.5.1: rewind ledger + event counts for all-time usage telemetry.
-- The receipt stays the source of truth; these tables make each ledger and
-- observable rewind action directly countable without scanning JSON payloads.
-- Only identifiers, sanitized workspace slugs, and timestamps are stored.

CREATE TABLE IF NOT EXISTS rewind_ledgers (
    id TEXT PRIMARY KEY,
    receipt_id TEXT NOT NULL UNIQUE,
    workspace TEXT NOT NULL,
    service_type TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rewind_events (
    id TEXT PRIMARY KEY,
    receipt_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    workspace TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rewind_ledger_receipt ON rewind_ledgers(receipt_id);
CREATE INDEX IF NOT EXISTS idx_rewind_ledger_workspace ON rewind_ledgers(workspace, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rewind_events_receipt ON rewind_events(receipt_id);
CREATE INDEX IF NOT EXISTS idx_rewind_events_type ON rewind_events(event_type, created_at DESC);

-- Backfill existing receipts so historical installs keep their all-time count.
INSERT INTO rewind_ledgers
    (id, receipt_id, workspace, service_type, action, status, created_at, updated_at)
SELECT id, id, workspace, service_type, action, status, created_at, created_at
FROM rewind_receipts
ON CONFLICT (id) DO NOTHING;

INSERT INTO rewind_events (id, receipt_id, event_type, workspace, created_at)
SELECT 'rwd_ledger_' || id, id, 'preview', workspace, created_at
FROM rewind_receipts
ON CONFLICT (id) DO NOTHING;
