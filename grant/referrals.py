"""Native Grant referrals with anti-fraud and 20 / 50 / 100 milestones.

A referral counts only after the invitee verifies a unique identity and completes
at least one real Grant or Mira action. Each milestone rewards exactly once.
"""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from . import anti_abuse, db as dbmod
from . import plans

CODE_RE = re.compile(r"^[A-Z0-9]{6,12}$")
MAX_CODE_ATTEMPTS = 12


class ReferralError(ValueError):
    """A referral action is invalid and safe to show to a person."""

    def __init__(self, message: str, code: str = "invalid_referral") -> None:
        super().__init__(message)
        self.code = code


def iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def normalize_code(value: str | None) -> str:
    candidate = re.sub(r"[^A-Za-z0-9]", "", str(value or "")).upper()
    return candidate if CODE_RE.fullmatch(candidate) else ""


def _new_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


def code_for_org(org_id: str) -> str:
    owner = str(org_id or "").strip()[:120]
    if not owner:
        return ""
    with dbmod.transaction() as conn:
        row = conn.execute(
            "SELECT code FROM grant_mira_referral_codes WHERE org_id = ?", (owner,)
        ).fetchone()
    return str((dict(row) if row else {}).get("code") or "")


def ensure_code(org_id: str) -> str:
    owner = str(org_id or "").strip()[:120]
    if not owner:
        raise ReferralError("A workspace is required.")
    existing = code_for_org(owner)
    if existing:
        return existing
    for _ in range(MAX_CODE_ATTEMPTS):
        code = _new_code()
        try:
            with dbmod.transaction() as conn:
                clash = conn.execute(
                    "SELECT org_id FROM grant_mira_referral_codes WHERE code = ?", (code,)
                ).fetchone()
                if clash:
                    continue
                conn.execute(
                    "INSERT INTO grant_mira_referral_codes (org_id, code, created_at) VALUES (?, ?, ?)",
                    (owner, code, iso()),
                )
            return code
        except Exception:
            continue
    raise ReferralError("Could not allocate a referral code. Try again.")


def org_for_code(code: str) -> str:
    normalized = normalize_code(code)
    if not normalized:
        return ""
    with dbmod.transaction() as conn:
        row = conn.execute(
            "SELECT org_id FROM grant_mira_referral_codes WHERE code = ?", (normalized,)
        ).fetchone()
    return str((dict(row) if row else {}).get("org_id") or "")


def record_visit(code: str) -> str:
    """Normalize a shared link into a safe code for the signup page."""
    return normalize_code(code)


def register_referral(
    code: str,
    invitee_org_id: str,
    *,
    device_hash: str = "",
) -> dict[str, Any]:
    """Create a pending referral. Idempotent per invitee."""
    normalized = normalize_code(code)
    invitee = str(invitee_org_id or "").strip()[:120]
    referrer = org_for_code(normalized)
    if not referrer:
        raise ReferralError("That referral link is not valid.", "unknown_code")
    if not invitee:
        raise ReferralError("A workspace is required.")
    if invitee == referrer:
        raise ReferralError("You cannot refer your own workspace.", "self_referral")
    device = str(device_hash or "").strip()[:120]
    with dbmod.transaction() as conn:
        existing = conn.execute(
            "SELECT * FROM grant_mira_referrals WHERE invitee_org_id = ?", (invitee,)
        ).fetchone()
        if existing:
            return _public_referral(existing)
        _assert_org_not_disposable(conn, invitee)
        if device:
            reused = conn.execute(
                "SELECT 1 FROM grant_mira_referrals WHERE device_hash = ? "
                "AND status IN ('pending', 'verified') AND invitee_org_id <> ? LIMIT 1",
                (device, invitee),
            ).fetchone()
            if reused:
                raise ReferralError("This device has already been referred.", "device_reuse")
        conn.execute(
            "INSERT INTO grant_mira_referrals (id, referrer_org_id, invitee_org_id, code, status, "
            "device_hash, created_at, verified_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, NULL)",
            ("ref_" + uuid.uuid4().hex[:14], referrer, invitee, normalized, device, iso()),
        )
        row = conn.execute(
            "SELECT * FROM grant_mira_referrals WHERE invitee_org_id = ?", (invitee,)
        ).fetchone()
    return _public_referral(row)


def _org_email(conn: Any, org_id: str) -> str:
    row = conn.execute(
        "SELECT u.email AS email FROM organizations o LEFT JOIN users u ON u.id = o.owner_user_id WHERE o.id = ? LIMIT 1",
        (org_id,),
    ).fetchone()
    if row:
        value = str((dict(row) if not isinstance(row, dict) else row).get("email") or "").strip()
        if value:
            return value
    row = conn.execute(
        "SELECT email FROM billing_contacts WHERE org_id = ? ORDER BY updated_at DESC LIMIT 1",
        (org_id,),
    ).fetchone()
    if row:
        return str((dict(row) if not isinstance(row, dict) else row).get("email") or "").strip()
    return ""


def _assert_org_not_disposable(conn: Any, org_id: str) -> None:
    email = _org_email(conn, org_id)
    if email and anti_abuse.is_disposable_email(email):
        raise ReferralError("Please use a permanent email address before using referrals.", "disposable_email")


def _public_referral(row: Any) -> dict[str, Any]:
    row = dict(row or {})
    return {
        "id": str(row.get("id") or ""),
        "referrer_org_id": str(row.get("referrer_org_id") or ""),
        "invitee_org_id": str(row.get("invitee_org_id") or ""),
        "code": str(row.get("code") or ""),
        "status": str(row.get("status") or "pending"),
        "created_at": str(row.get("created_at") or ""),
        "verified_at": str(row.get("verified_at") or ""),
    }


def _has_real_activity(conn: Any, org_id: str) -> bool:
    completed = conn.execute(
        "SELECT COUNT(*) AS total FROM grant_mira_tasks WHERE org_id = ? AND status = 'completed'",
        (org_id,),
    ).fetchone()
    if int((dict(completed) if completed else {}).get("total") or 0) > 0:
        return True
    approvals = conn.execute(
        "SELECT COUNT(*) AS total FROM approval_requests WHERE org_id = ? "
        "AND decision IS NOT NULL AND decision <> ''",
        (org_id,),
    ).fetchone()
    return int((dict(approvals) if approvals else {}).get("total") or 0) > 0


def verify_referral(invitee_org_id: str, *, device_hash: str = "") -> dict[str, Any]:
    """Promote a pending referral once the invitee is real and active."""
    invitee = str(invitee_org_id or "").strip()[:120]
    if not invitee:
        raise ReferralError("A workspace is required.")
    device = str(device_hash or "").strip()[:120]
    with dbmod.transaction() as conn:
        row = conn.execute(
            "SELECT * FROM grant_mira_referrals WHERE invitee_org_id = ?", (invitee,)
        ).fetchone()
        if not row:
            return {"ok": False, "reason": "not_referred"}
        referral = dict(row)
        if referral.get("status") == "verified":
            counts = _milestone_counts(conn, referral["referrer_org_id"])
            return {"ok": True, "reason": "already_verified", "referral": _public_referral(row), **counts}
        if str(referral.get("referrer_org_id")) == invitee:
            return {"ok": False, "reason": "self_referral"}
        try:
            _assert_org_not_disposable(conn, invitee)
        except ReferralError:
            conn.execute(
                "UPDATE grant_mira_referrals SET status = 'fraud' WHERE invitee_org_id = ?",
                (invitee,),
            )
            return {"ok": False, "reason": "disposable_email"}
        if device and device != str(referral.get("device_hash") or ""):
            reused = conn.execute(
                "SELECT 1 FROM grant_mira_referrals WHERE device_hash = ? "
                "AND status = 'verified' AND invitee_org_id <> ? LIMIT 1",
                (device, invitee),
            ).fetchone()
            if reused:
                conn.execute(
                    "UPDATE grant_mira_referrals SET status = 'fraud' WHERE invitee_org_id = ?",
                    (invitee,),
                )
                return {"ok": False, "reason": "device_reuse"}
        if not _has_real_activity(conn, invitee):
            return {"ok": False, "reason": "no_real_activity"}
        conn.execute(
            "UPDATE grant_mira_referrals SET status = 'verified', verified_at = ?, device_hash = ? "
            "WHERE invitee_org_id = ?",
            (iso(), device or str(referral.get("device_hash") or ""), invitee),
        )
        counts = _milestone_counts(conn, referral["referrer_org_id"])
    rewards = apply_rewards(str(referral["referrer_org_id"]))
    return {
        "ok": True,
        "reason": "verified",
        "referral": _public_referral({**referral, "status": "verified", "verified_at": iso()}),
        "rewards": rewards,
        **counts,
    }


def _milestone_counts(conn: Any, org_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT COUNT(*) AS total FROM grant_mira_referrals "
        "WHERE referrer_org_id = ? AND status = 'verified'",
        (org_id,),
    ).fetchone()
    verified = int((dict(row) if row else {}).get("total") or 0)
    rewards = conn.execute(
        "SELECT milestone FROM grant_mira_referral_milestones WHERE org_id = ?", (org_id,)
    ).fetchall()
    granted = sorted(int(item["milestone"]) for item in rewards)
    upcoming = sorted(m for m in plans.REFERRAL_REWARDS if m not in granted)
    return {
        "verified": verified,
        "granted": granted,
        "next_milestone": upcoming[0] if upcoming else None,
        "remaining": (upcoming[0] - verified) if upcoming else 0,
    }


def milestone_status(org_id: str) -> dict[str, Any]:
    owner = str(org_id or "").strip()[:120]
    base = {
        "code": code_for_org(owner),
        "verified": 0,
        "granted": [],
        "next_milestone": 20,
        "remaining": 20,
        "rewards": plans.referral_rewards(),
        "annual_unlock_eligible": False,
        "annual_unlock": {
            "milestone": plans.REFERRAL_ANNUAL_UNLOCK_COUNT,
            "slug": plans.REFERRAL_ANNUAL_UNLOCK_SLUG,
            "amount_usd": plans.REFERRAL_ANNUAL_UNLOCK_USD,
            "label": "$150 / year",
        },
    }
    if not owner:
        return base
    with dbmod.transaction() as conn:
        counts = _milestone_counts(conn, owner)
    result = {**base, **counts}
    result["annual_unlock_eligible"] = int(result.get("verified") or 0) >= plans.REFERRAL_ANNUAL_UNLOCK_COUNT
    return result


def _extend_plan(conn: Any, org_id: str, tier: str, days: int) -> str:
    """Extend the plan by ``days`` at ``tier`` and return the new expiry."""
    now = datetime.now(timezone.utc)
    row = conn.execute("SELECT * FROM plans WHERE org_id = ?", (org_id,)).fetchone()
    row = dict(row) if row else {}
    current_tier = str(row.get("tier") or "free")
    current_status = str(row.get("status") or "inactive")
    existing_expiry = _parse(row.get("plan_expires_at"))
    base = now
    if current_status == "active" and existing_expiry and existing_expiry > now:
        base = existing_expiry
    if plans.PLAN_RANK.get(current_tier, 0) > plans.PLAN_RANK.get(tier, 0):
        tier = current_tier
    expires = base + timedelta(days=max(1, int(days)))
    stamp = iso(now)
    if row:
        conn.execute(
            "UPDATE plans SET tier = ?, status = 'active', trial_tier = '', trial_ends_at = '', "
            "plan_expires_at = ?, quota_reset_at = ?, updated_at = ? WHERE org_id = ?",
            (tier, iso(expires), stamp, stamp, org_id),
        )
    else:
        conn.execute(
            "INSERT INTO plans (org_id, tier, status, trial_tier, trial_ends_at, plan_expires_at, "
            "quota_reset_at, checkout_id, customer_ref, created_at, updated_at) "
            "VALUES (?, ?, 'active', '', '', ?, ?, '', '', ?, ?)",
            (org_id, tier, iso(expires), stamp, stamp, stamp),
        )
    conn.execute(
        "UPDATE organizations SET plan_tier = ? WHERE id = ?", (tier, org_id)
    )
    return iso(expires)


def apply_rewards(org_id: str) -> list[dict[str, Any]]:
    """Grant every reached, ungranted milestone exactly once."""
    owner = str(org_id or "").strip()[:120]
    if not owner:
        return []
    awarded: list[dict[str, Any]] = []
    with dbmod.transaction() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS total FROM grant_mira_referrals "
            "WHERE referrer_org_id = ? AND status = 'verified'",
            (owner,),
        ).fetchone()
        verified = int((dict(row) if row else {}).get("total") or 0)
        for milestone, tier in sorted(plans.REFERRAL_REWARDS.items()):
            if verified < milestone:
                continue
            already = conn.execute(
                "SELECT 1 FROM grant_mira_referral_milestones WHERE org_id = ? AND milestone = ?",
                (owner, milestone),
            ).fetchone()
            if already:
                continue
            expires = _extend_plan(conn, owner, tier, plans.REFERRAL_REWARD_DAYS)
            conn.execute(
                "INSERT INTO grant_mira_referral_milestones (id, org_id, milestone, tier, days, "
                "granted_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    "refm_" + uuid.uuid4().hex[:12],
                    owner,
                    milestone,
                    tier,
                    plans.REFERRAL_REWARD_DAYS,
                    iso(),
                    expires,
                ),
            )
            awarded.append(
                {
                    "milestone": milestone,
                    "tier": tier,
                    "tier_name": plans.tier(tier).name,
                    "days": plans.REFERRAL_REWARD_DAYS,
                    "expires_at": expires,
                }
            )
    return awarded


def reward_history(org_id: str) -> list[dict[str, Any]]:
    owner = str(org_id or "").strip()[:120]
    if not owner:
        return []
    with dbmod.transaction() as conn:
        rows = conn.execute(
            "SELECT * FROM grant_mira_referral_milestones WHERE org_id = ? ORDER BY milestone",
            (owner,),
        ).fetchall()
    return [
        {
            "milestone": int(row["milestone"]),
            "tier": str(row["tier"]),
            "tier_name": plans.tier(str(row["tier"])).name,
            "days": int(row["days"]),
            "granted_at": str(row["granted_at"]),
            "expires_at": str(dict(row).get("expires_at") or ""),
        }
        for row in rows
    ]


def referral_link(org_id: str, base_url: str = "") -> str:
    code = ensure_code(org_id)
    base = str(base_url or "").rstrip("/")
    return f"{base}/r/{code}" if base else f"/r/{code}"
