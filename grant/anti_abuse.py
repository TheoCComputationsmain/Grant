"""Anti-abuse helpers for Grant trials and referrals.

Stores only salted HMAC-SHA256 hashes. No raw email or raw device fingerprint
is persisted by this module.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from datetime import datetime, timezone
from typing import Any

from . import db as dbmod

SAFE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Small, explicit blocklist for common disposable domains. This is intentionally
# deterministic and offline (no third-party reputation API).
DISPOSABLE_DOMAINS = {
    "10minutemail.com",
    "10minutemail.net",
    "dispostable.com",
    "guerrillamail.com",
    "guerrillamail.net",
    "guerrillamail.org",
    "maildrop.cc",
    "mailinator.com",
    "mailnesia.com",
    "mohmal.com",
    "temp-mail.org",
    "tempail.com",
    "tempmail.com",
    "throwawaymail.com",
    "trashmail.com",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
}
# Common disposable subdomain suffixes.
DISPOSABLE_SUFFIXES = (
    "guerrillamail.",
    "mailinator.",
    "tempmail.",
    "yopmail.",
)


class AbuseBlocked(ValueError):
    """A signup/referral action was blocked by anti-abuse policy."""

    def __init__(self, message: str, code: str = "blocked") -> None:
        super().__init__(message)
        self.code = code


def _salt(env: dict[str, str] | os._Environ[str] | None = None) -> str:
    source = env if env is not None else os.environ
    return str(
        source.get("GRANT_ABUSE_HASH_SECRET")
        or source.get("GRANT_SIGNING_SECRET")
        or "grant-abuse-dev-salt"
    )


def normalize_email(value: str | None) -> str:
    email = str(value or "").strip().lower()
    if len(email) > 254 or not SAFE_EMAIL.fullmatch(email):
        return ""
    return email


def canonical_email(value: str | None) -> str:
    """Normalize email and collapse Gmail aliases (plus tags / dots)."""
    email = normalize_email(value)
    if not email or "@" not in email:
        return ""
    local, domain = email.rsplit("@", 1)
    if domain in {"gmail.com", "googlemail.com"}:
        local = local.split("+", 1)[0].replace(".", "")
        domain = "gmail.com"
    else:
        local = local.split("+", 1)[0]
    canonical = f"{local}@{domain}".strip()
    return canonical if SAFE_EMAIL.fullmatch(canonical) else ""


def email_domain(value: str | None) -> str:
    email = normalize_email(value)
    return email.rsplit("@", 1)[1] if "@" in email else ""


def is_disposable_email(value: str | None) -> bool:
    domain = email_domain(value)
    if not domain:
        return False
    if domain in DISPOSABLE_DOMAINS:
        return True
    return any(domain == suffix.rstrip(".") or domain.startswith(suffix) or domain.endswith("." + suffix.rstrip(".")) for suffix in DISPOSABLE_SUFFIXES)


def _digest(kind: str, value: str, *, env: dict[str, str] | os._Environ[str] | None = None) -> str:
    material = f"{kind}:{value}".encode("utf-8", errors="ignore")
    return hmac.new(_salt(env).encode("utf-8"), material, hashlib.sha256).hexdigest()


def canonical_email_hash(value: str | None, *, env: dict[str, str] | os._Environ[str] | None = None) -> str:
    canonical = canonical_email(value)
    return _digest("email", canonical, env=env) if canonical else ""


def device_fp_hash(value: str | None, *, env: dict[str, str] | os._Environ[str] | None = None) -> str:
    device = str(value or "").strip()
    if not device:
        return ""
    # Accept either a raw fingerprint or an already-hashed telemetry device id.
    return _digest("device", device, env=env)


def trial_claim_hashes(
    email: str | None,
    device_fingerprint: str | None = None,
    *,
    env: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    return {
        "email_hash": canonical_email_hash(email, env=env),
        "device_hash": device_fp_hash(device_fingerprint, env=env),
    }


def assert_email_allowed(email: str | None) -> str:
    normalized = normalize_email(email)
    if not normalized:
        raise AbuseBlocked("A valid email address is required.", "invalid_email")
    if is_disposable_email(normalized):
        raise AbuseBlocked(
            "Please use a permanent work or personal email address.",
            "disposable_email",
        )
    return normalized


def _existing_claim(conn: Any, *, email_hash: str, device_hash: str) -> Any:
    if email_hash:
        row = conn.execute(
            "SELECT claim_id, org_id FROM grant_trial_claims WHERE email_hash = ? LIMIT 1",
            (email_hash,),
        ).fetchone()
        if row:
            rec = dict(row)
            org_id = str(rec.get("org_id") or "")
            # Ignore orphaned claims (workspace deleted / never fully created).
            if org_id:
                ws = conn.execute("SELECT 1 FROM workspaces WHERE code = ? LIMIT 1", (org_id,)).fetchone()
                if not ws:
                    conn.execute("DELETE FROM grant_trial_claims WHERE email_hash = ? AND org_id = ?", (email_hash, org_id))
                    return None
            if not org_id:
                conn.execute("DELETE FROM grant_trial_claims WHERE email_hash = ? AND (org_id = '' OR org_id IS NULL)", (email_hash,))
                return None
            return row
    # Device hash is stored for audit/correlation but is not a sole hard block
    # (shared devices and test clients would be false positives). Email
    # canonicalization + disposable-domain blocking are the primary controls.
    return None


def ensure_trial_eligibility(
    *,
    email: str | None,
    device_fingerprint: str | None = None,
    org_id: str = "",
    env: dict[str, str] | os._Environ[str] | None = None,
) -> dict[str, str]:
    """Reserve a trial claim for this person/device. Idempotent for same org."""
    normalized = assert_email_allowed(email)
    hashes = trial_claim_hashes(normalized, device_fingerprint, env=env)
    email_hash = hashes["email_hash"]
    dev_hash = hashes["device_hash"]
    owner = str(org_id or "").strip()[:120]
    with dbmod.transaction() as conn:
        existing = _existing_claim(conn, email_hash=email_hash, device_hash=dev_hash)
        if existing:
            row = dict(existing)
            # Allow the same already-claimed org to continue (idempotent).
            if owner and str(row.get("org_id") or "") == owner:
                return hashes
            raise AbuseBlocked(
                "A Grant trial has already been claimed from this account or device.",
                "trial_already_claimed",
            )
        conn.execute(
            "INSERT INTO grant_trial_claims (claim_id, org_id, email_hash, device_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                "trial_" + email_hash[:24],
                owner,
                email_hash,
                dev_hash,
                datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            ),
        )
    return hashes


def check_trial_eligibility(
    *,
    email: str | None,
    device_fingerprint: str | None = None,
    env: dict[str, str] | os._Environ[str] | None = None,
) -> None:
    """Raise when a disposable email or an existing trial claim is present."""
    normalized = assert_email_allowed(email)
    hashes = trial_claim_hashes(normalized, device_fingerprint, env=env)
    with dbmod.transaction() as conn:
        existing = _existing_claim(conn, email_hash=hashes["email_hash"], device_hash=hashes["device_hash"])
    if existing:
        raise AbuseBlocked(
            "A Grant trial has already been claimed from this account or device.",
            "trial_already_claimed",
        )
