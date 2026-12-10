-- v3.2.0: optional curated lists metadata (deterministic lists work without it)
CREATE TABLE IF NOT EXISTS grant_web_lists (
  slug TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  query TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grant_web_lists_updated ON grant_web_lists(updated_at DESC);
