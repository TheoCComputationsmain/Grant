-- Grant v2.7.0 growth: deduped trial reminder delivery log.
CREATE TABLE IF NOT EXISTS trial_reminder_logs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    email TEXT NOT NULL,
    reminder_key TEXT NOT NULL UNIQUE,
    trial_ends_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    sent_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trial_reminder_logs_org
    ON trial_reminder_logs(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_trial_reminder_logs_status
    ON trial_reminder_logs(status, created_at DESC);
