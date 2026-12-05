-- Grant v2.6.0 native Mira execution and referral program.
-- Idempotent: applied automatically by grant/db.py on Neon.
--
-- Tables are namespaced ``grant_mira_*`` on purpose. The Grant production
-- database is shared with the retired standalone Mira project, which already
-- owns ``mira_tasks`` / ``mira_task_runs`` / ``mira_referrals`` /
-- ``mira_referral_milestones`` with a different, user-based shape. Namespacing
-- keeps that legacy data untouched while native Mira uses Grant's org model.

CREATE TABLE IF NOT EXISTS grant_mira_tasks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    template TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    summary TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    result_summary TEXT NOT NULL DEFAULT '',
    error_code TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    rewind_receipt_id TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    due_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grant_mira_tasks_org ON grant_mira_tasks(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_grant_mira_tasks_due ON grant_mira_tasks(status, due_at);
CREATE INDEX IF NOT EXISTS idx_grant_mira_tasks_template ON grant_mira_tasks(template, status);

CREATE TABLE IF NOT EXISTS grant_mira_task_runs (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grant_mira_task_runs_task ON grant_mira_task_runs(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_grant_mira_task_runs_org ON grant_mira_task_runs(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS grant_mira_referral_codes (
    org_id TEXT PRIMARY KEY,
    code TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grant_mira_referrals (
    id TEXT PRIMARY KEY,
    referrer_org_id TEXT NOT NULL,
    invitee_org_id TEXT NOT NULL UNIQUE,
    code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    device_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    verified_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_grant_mira_referrals_referrer ON grant_mira_referrals(referrer_org_id, status);
CREATE INDEX IF NOT EXISTS idx_grant_mira_referrals_device ON grant_mira_referrals(device_hash, status);

CREATE TABLE IF NOT EXISTS grant_mira_referral_milestones (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    milestone INTEGER NOT NULL,
    tier TEXT NOT NULL,
    days INTEGER NOT NULL,
    granted_at TEXT NOT NULL,
    expires_at TEXT,
    UNIQUE (org_id, milestone)
);

CREATE INDEX IF NOT EXISTS idx_grant_mira_referral_milestones_org ON grant_mira_referral_milestones(org_id, milestone);
