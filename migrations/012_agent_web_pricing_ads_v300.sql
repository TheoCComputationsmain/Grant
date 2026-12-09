-- Grant v3.0.0: Agent Web + usage metering + sponsored ads (additive, idempotent)
-- Safe for SQLite and Neon Postgres.

CREATE TABLE IF NOT EXISTS grant_web_pages (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL DEFAULT '',
    slug TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    tagline TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'agent',
    endpoint_url TEXT NOT NULL DEFAULT '',
    repo_url TEXT NOT NULL DEFAULT '',
    readme_markdown TEXT NOT NULL DEFAULT '',
    agent_card_json TEXT NOT NULL DEFAULT '{}',
    content_sha256 TEXT NOT NULL DEFAULT '',
    kya_id TEXT NOT NULL DEFAULT '',
    security_status TEXT NOT NULL DEFAULT 'PENDING',
    grant_rank_score INTEGER NOT NULL DEFAULT 0,
    is_private INTEGER NOT NULL DEFAULT 0,
    custom_domain TEXT NOT NULL DEFAULT '',
    owner_user_id TEXT NOT NULL DEFAULT '',
    owner_org_id TEXT NOT NULL DEFAULT '',
    gate_session_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING',
    view_count INTEGER NOT NULL DEFAULT 0,
    agent_call_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_web_pages_slug ON grant_web_pages(namespace, slug);
CREATE INDEX IF NOT EXISTS idx_web_pages_status_rank ON grant_web_pages(status, security_status, grant_rank_score DESC);
CREATE INDEX IF NOT EXISTS idx_web_pages_category ON grant_web_pages(category, status);
CREATE INDEX IF NOT EXISTS idx_web_pages_owner ON grant_web_pages(owner_org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_web_pages_hash ON grant_web_pages(content_sha256);

CREATE TABLE IF NOT EXISTS grant_usage_ledger (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    billing_period TEXT NOT NULL DEFAULT '',
    metric_type TEXT NOT NULL DEFAULT '',
    quantity INTEGER NOT NULL DEFAULT 0,
    unit_price_cents INTEGER NOT NULL DEFAULT 0,
    idempotency_key TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_ledger_idem ON grant_usage_ledger(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_org_period ON grant_usage_ledger(org_id, billing_period, metric_type);

CREATE TABLE IF NOT EXISTS grant_ad_campaigns (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    web_page_id TEXT NOT NULL DEFAULT '',
    keywords_csv TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    cpc_cents INTEGER NOT NULL DEFAULT 0,
    daily_budget_cents INTEGER NOT NULL DEFAULT 0,
    spent_today_cents INTEGER NOT NULL DEFAULT 0,
    spent_date TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ad_campaigns_status_cat ON grant_ad_campaigns(status, category);
CREATE INDEX IF NOT EXISTS idx_ad_campaigns_org ON grant_ad_campaigns(org_id, created_at DESC);
