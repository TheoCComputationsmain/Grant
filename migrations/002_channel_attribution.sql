-- Privacy-preserving channel attribution.
-- Every value is a sanitized [a-z0-9_-]{1,32} slug; raw URLs and PII are never stored.
-- Safe to run repeatedly against older databases.

ALTER TABLE requests ADD COLUMN IF NOT EXISTS channel TEXT DEFAULT 'direct';
ALTER TABLE approval_requests ADD COLUMN IF NOT EXISTS channel TEXT DEFAULT 'direct';
ALTER TABLE popup_impressions ADD COLUMN IF NOT EXISTS channel TEXT DEFAULT 'direct';
ALTER TABLE login_history ADD COLUMN IF NOT EXISTS channel TEXT DEFAULT 'direct';

UPDATE requests SET channel = 'direct' WHERE channel IS NULL OR channel = '';
UPDATE approval_requests SET channel = 'direct' WHERE channel IS NULL OR channel = '';
UPDATE popup_impressions SET channel = 'direct' WHERE channel IS NULL OR channel = '';
UPDATE login_history SET channel = 'direct' WHERE channel IS NULL OR channel = '';

CREATE INDEX IF NOT EXISTS idx_requests_channel ON requests(channel, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_channel ON approval_requests(channel, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_popup_channel_new ON popup_impressions(channel, opened_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_channel_new ON login_history(channel, created_at DESC);
