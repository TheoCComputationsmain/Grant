-- Grant v2.7.0 anti-abuse: store only salted hashes, never raw emails/devices.
CREATE TABLE IF NOT EXISTS grant_trial_claims (
    claim_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    email_hash TEXT NOT NULL DEFAULT '',
    device_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_grant_trial_claims_email
    ON grant_trial_claims(email_hash) WHERE email_hash <> '';
CREATE INDEX IF NOT EXISTS idx_grant_trial_claims_device
    ON grant_trial_claims(device_hash) WHERE device_hash <> '';
CREATE INDEX IF NOT EXISTS idx_grant_trial_claims_org
    ON grant_trial_claims(org_id);
