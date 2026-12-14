-- v4.2.0 Cashfree open-core monetization (idempotent, financial-grade)

CREATE TABLE IF NOT EXISTS grant_credit_wallets (
    kya_id TEXT PRIMARY KEY,
    balance_paise BIGINT NOT NULL DEFAULT 0 CHECK (balance_paise >= 0),
    tier TEXT NOT NULL DEFAULT 'free',
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS grant_payment_ledger (
    event_id TEXT PRIMARY KEY,
    cf_order_id TEXT UNIQUE,
    kya_id TEXT NOT NULL DEFAULT '',
    target_ref TEXT NOT NULL DEFAULT '',
    amount_paise BIGINT NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'INR',
    purpose TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    receipt_hash TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_grant_payment_ledger_kya ON grant_payment_ledger(kya_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_grant_payment_ledger_target ON grant_payment_ledger(target_ref, purpose, status);

CREATE TABLE IF NOT EXISTS grant_kya_quotas (
    kya_id TEXT NOT NULL,
    window_date TEXT NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (kya_id, window_date)
);

-- Additive columns are applied at runtime (safe re-run) via grant.monetization.ensure_tables().
