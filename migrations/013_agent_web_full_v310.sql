-- Grant v3.1.0: full Agent Web (multi-page, releases, citation graph) (additive, idempotent)
-- Safe for SQLite and Neon Postgres.

CREATE TABLE IF NOT EXISTS grant_web_subpages (
    id TEXT PRIMARY KEY,
    web_page_id TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    content_markdown TEXT NOT NULL DEFAULT '',
    content_sha256 TEXT NOT NULL DEFAULT '',
    security_status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_web_subpages_page_path ON grant_web_subpages(web_page_id, path);
CREATE INDEX IF NOT EXISTS idx_web_subpages_page ON grant_web_subpages(web_page_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS grant_web_releases (
    id TEXT PRIMARY KEY,
    web_page_id TEXT NOT NULL DEFAULT '',
    version_tag TEXT NOT NULL DEFAULT '',
    release_notes TEXT NOT NULL DEFAULT '',
    manifest_snapshot_json TEXT NOT NULL DEFAULT '{}',
    release_sha256 TEXT NOT NULL DEFAULT '',
    published_by_user_id TEXT NOT NULL DEFAULT '',
    gate_session_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_web_releases_page_ver ON grant_web_releases(web_page_id, version_tag);
CREATE INDEX IF NOT EXISTS idx_web_releases_page_created ON grant_web_releases(web_page_id, created_at DESC);

CREATE TABLE IF NOT EXISTS grant_web_links (
    id TEXT PRIMARY KEY,
    source_web_page_id TEXT NOT NULL DEFAULT '',
    target_namespace TEXT NOT NULL DEFAULT '',
    target_slug TEXT NOT NULL DEFAULT '',
    anchor_context TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_web_links_unique ON grant_web_links(source_web_page_id, target_namespace, target_slug);
CREATE INDEX IF NOT EXISTS idx_web_links_target ON grant_web_links(target_namespace, target_slug);

CREATE TABLE IF NOT EXISTS grant_rate_limits (
    identity_hash TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (identity_hash, bucket_key)
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_updated ON grant_rate_limits(updated_at);

CREATE TABLE IF NOT EXISTS grant_rate_limits (
    identity_hash TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (identity_hash, bucket_key)
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_updated ON grant_rate_limits(updated_at);
