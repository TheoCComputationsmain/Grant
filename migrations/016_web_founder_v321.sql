-- v3.2.1 founder analytics (Neon-friendly, small tables)
CREATE TABLE IF NOT EXISTS grant_web_daily_stats (
    stat_date TEXT PRIMARY KEY,
    agent_visits INTEGER NOT NULL DEFAULT 0,
    unique_agent_clients INTEGER NOT NULL DEFAULT 0,
    human_page_views INTEGER NOT NULL DEFAULT 0,
    agent_searches INTEGER NOT NULL DEFAULT 0,
    new_publishes INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS grant_web_daily_visitors (
    stat_date TEXT NOT NULL,
    visitor_hash TEXT NOT NULL,
    first_seen_at TEXT,
    PRIMARY KEY (stat_date, visitor_hash)
);

CREATE TABLE IF NOT EXISTS grant_web_visit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT,
    stat_date TEXT,
    kind TEXT,
    path TEXT,
    user_agent TEXT,
    ip_hash TEXT,
    is_agent INTEGER NOT NULL DEFAULT 0
);
