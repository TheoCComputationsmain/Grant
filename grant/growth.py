"""Growth automation for Grant (v2.7.0)."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from . import db as dbmod
from . import emailer

TRIAL_REMINDER_KEY = "trial_ends_2026-12-14"
TRIAL_REMINDER_START = "2026-12-08"
TRIAL_END_DATE = "2026-12-14"


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _today(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).date().isoformat()


def _org_email(conn: Any, org_id: str) -> str:
    row = conn.execute(
        "SELECT email FROM billing_contacts WHERE org_id = ? ORDER BY updated_at DESC LIMIT 1",
        (org_id,),
    ).fetchone()
    if row:
        email = str((dict(row) if not isinstance(row, dict) else row).get("email") or "").strip()
        if email:
            return email
    row = conn.execute(
        "SELECT u.email AS email FROM organizations o LEFT JOIN users u ON u.id = o.owner_user_id WHERE o.id = ? LIMIT 1",
        (org_id,),
    ).fetchone()
    if row:
        return str((dict(row) if not isinstance(row, dict) else row).get("email") or "").strip()
    return ""


def eligible_trial_reminder_plans(conn: Any) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT org_id, status, trial_ends_at FROM plans "
        "WHERE status = 'trial' AND substr(trial_ends_at, 1, 10) = ? ORDER BY org_id",
        (TRIAL_END_DATE,),
    ).fetchall()
    return [dict(row) for row in rows]


def run_trial_reminders(
    *,
    now: datetime | None = None,
    env: Mapping[str, str] | None = None,
    send: bool = True,
) -> dict[str, Any]:
    """Send the Dec 8 trial reminder once per eligible org."""
    environ = env if env is not None else os.environ
    today = _today(now)
    summary = {
        "ok": True,
        "today": today,
        "reminder_key": TRIAL_REMINDER_KEY,
        "eligible": 0,
        "sent": 0,
        "skipped": 0,
        "duplicate": 0,
        "missing_email": 0,
        "errors": 0,
    }
    if today < TRIAL_REMINDER_START or today > TRIAL_END_DATE:
        summary["skipped_reason"] = "outside_window"
        return summary

    with dbmod.transaction() as conn:
        plans = eligible_trial_reminder_plans(conn)
        summary["eligible"] = len(plans)
        for plan in plans:
            org_id = str(plan.get("org_id") or "").strip()
            if not org_id:
                summary["skipped"] += 1
                continue
            email = _org_email(conn, org_id)
            if not email:
                summary["missing_email"] += 1
                continue
            reminder_key = f"{TRIAL_REMINDER_KEY}:{org_id}"
            # Claim-before-send for idempotency.
            conn.execute(
                "INSERT INTO trial_reminder_logs "
                "(id, org_id, email, reminder_key, trial_ends_at, status, sent_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'pending', NULL, ?) "
                "ON CONFLICT(reminder_key) DO NOTHING",
                ("trm_" + uuid.uuid4().hex[:16], org_id, email, reminder_key, TRIAL_END_DATE, _iso_now()),
            )
            row = conn.execute(
                "SELECT id, status FROM trial_reminder_logs WHERE reminder_key = ?",
                (reminder_key,),
            ).fetchone()
            record = dict(row) if row else {}
            if str(record.get("status") or "") == "sent":
                summary["duplicate"] += 1
                continue
            if not send:
                summary["skipped"] += 1
                continue
            try:
                emailer.send_trial_reminder(email, env=environ)
            except Exception:
                summary["errors"] += 1
                continue
            conn.execute(
                "UPDATE trial_reminder_logs SET status = 'sent', sent_at = ?, email = ? WHERE reminder_key = ?",
                (_iso_now(), email, reminder_key),
            )
            summary["sent"] += 1
    return summary
