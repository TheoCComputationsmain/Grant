-- 017_execution_mesh_v400.sql
-- Grant v4.0 Autonomous Execution Mesh (grant://fn/<hash>)
-- Idempotent, Postgres + SQLite safe.

CREATE TABLE IF NOT EXISTS grant_mesh_functions (
    fn_hash TEXT PRIMARY KEY,
    task_slug TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    target_url_template TEXT NOT NULL,
    recipe_json TEXT NOT NULL,
    recipe_sha256 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    kya_id TEXT,
    owner_user_id TEXT,
    security_status TEXT NOT NULL DEFAULT 'VERIFIED_SAFE',
    health_status TEXT NOT NULL DEFAULT 'HEALTHY',
    execution_count INTEGER NOT NULL DEFAULT 0,
    tokens_saved_total INTEGER NOT NULL DEFAULT 0,
    heal_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT,
    updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_grant_mesh_functions_task_slug ON grant_mesh_functions(task_slug);
CREATE INDEX IF NOT EXISTS idx_grant_mesh_functions_health_exec ON grant_mesh_functions(health_status, execution_count DESC);

CREATE TABLE IF NOT EXISTS grant_mesh_heal_candidates (
    id TEXT PRIMARY KEY,
    fn_hash TEXT NOT NULL,
    patch_sha256 TEXT NOT NULL,
    candidate_recipe_json TEXT NOT NULL,
    reporter_kya_id TEXT NOT NULL,
    proof_receipt_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT,
    UNIQUE(fn_hash, patch_sha256, reporter_kya_id)
);

CREATE INDEX IF NOT EXISTS idx_grant_mesh_heal_candidates_fn_patch ON grant_mesh_heal_candidates(fn_hash, patch_sha256, status);
