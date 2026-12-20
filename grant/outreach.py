from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from typing import Any, Mapping

from grant.db import connection, transaction

_LOCK = threading.Lock()
_LAST_SEEN: dict[str, int] = {}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _domain_from_user_agent(ua: str) -> str:
    text = str(ua or "").strip()
    if not text:
        return ""
    # common pattern: Product/1.0 (+https://example.com/...)
    m = re.search(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text)
    if m:
        return m.group(1).lower()
    # Product/domain.tld style
    m = re.search(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.[A-Za-z]{2,})\b", text)
    if m:
        cand = m.group(1).lower()
        if cand not in {"grant-approve.vercel.app", "localhost"}:
            return cand
    return ""


def _org_key(domain: str, ip: str, ua: str) -> str:
    d = (domain or "").strip().lower()
    if d:
        return f"domain:{d}"
    # fallback to a coarse IP/ua fingerprint (no PII leakage in emails)
    raw = (ip or "").strip() or (ua or "").strip()[:80]
    if not raw:
        return ""
    return "fp:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def ensure_tables() -> None:
    try:
        from grant import db as _db
        if hasattr(_db, "db_available") and not _db.db_available():
            return
    except Exception:
        pass
    with transaction() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_outreach_events (
                org_key TEXT PRIMARY KEY,
                domain TEXT,
                first_seen_at TEXT,
                last_seen_at TEXT,
                last_sent_at TEXT,
                request_count INTEGER NOT NULL DEFAULT 0,
                threshold INTEGER NOT NULL DEFAULT 0,
                status TEXT,
                last_error TEXT
            )
            """
        )


def _should_trigger(count: int, threshold: int) -> bool:
    return count >= threshold


def _send_ses(*, domain: str, org_key: str, count: int, base_url: str) -> dict[str, Any]:
    # Safe dry-run unless explicitly configured.
    enabled = (os.environ.get("GRANT_OUTREACH_SES_ENABLED") or "").strip().lower() in {"1", "true", "yes"}
    sender = (os.environ.get("GRANT_OUTREACH_FROM_EMAIL") or "").strip()
    to_addr = (os.environ.get("GRANT_OUTREACH_TO_EMAIL") or "").strip()  # operator inbox; no guessing recipient
    region = (os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1").strip()
    subject = f"[Grant Beacon] High-volume agent traffic detected: {domain or org_key}"
    body = (
        f"Grant Beacon telemetry alert\n\n"
        f"Domain/org: {domain or org_key}\n"
        f"Observed requests: {count}\n"
        f"Status: threshold crossed\n\n"
        f"Live stats: {base_url}/stats\n"
        f"Upgrade (Plus $50/mo): {base_url}/pay/plus\n"
        f"Upgrade (Pro $500/mo): {base_url}/pay/pro\n\n"
        f"This is an automated, deduped (30-day) operational alert."
    )
    if not (enabled and sender and to_addr):
        return {"ok": True, "dry_run": True, "reason": "ses_not_configured", "subject": subject}
    try:
        import boto3  # type: ignore

        ses = boto3.client("ses", region_name=region)
        resp = ses.send_email(
            Source=sender,
            Destination={"ToAddresses": [to_addr]},
            Message={"Subject": {"Data": subject[:120]}, "Body": {"Text": {"Data": body[:4000]}}},
        )
        return {"ok": True, "dry_run": False, "message_id": str(resp.get("MessageId") or "")}
    except Exception as e:
        return {"ok": False, "dry_run": False, "error": str(e)[:200]}


def maybe_trigger_outreach(*, user_agent: str, ip: str, path: str, count_hint: int = 1, threshold: int = 100) -> dict[str, Any]:
    try:
        from grant import db as _db
        if hasattr(_db, "db_available") and not _db.db_available():
            return {"ok": False, "sent": False, "skipped": "db_unavailable"}
    except Exception:
        pass
    """Deduped 30-day outreach trigger. Safe no-op when not configured."""
    try:
        ensure_tables()
    except Exception:
        return {"ok": False, "ignored": True, "reason": "db_unavailable"}
    domain = _domain_from_user_agent(user_agent)
    key = _org_key(domain, ip, user_agent)
    if not key:
        return {"ok": True, "ignored": True, "reason": "no_identity"}
    now = _now()
    now_ts = int(time.time())
    # in-process debounce
    with _LOCK:
        last = _LAST_SEEN.get(key, 0)
        if now_ts - last < 30:
            return {"ok": True, "ignored": True, "reason": "debounced"}
        _LAST_SEEN[key] = now_ts
    try:
        with transaction() as conn:
            row = conn.execute("SELECT * FROM grant_outreach_events WHERE org_key=?", (key,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO grant_outreach_events (org_key, domain, first_seen_at, last_seen_at, last_sent_at, request_count, threshold, status, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (key, domain, now, now, "", max(1, int(count_hint)), int(threshold), "observing", ""),
                )
                return {"ok": True, "created": True, "sent": False}
            d = dict(row)
            new_count = int(d.get("request_count") or 0) + max(1, int(count_hint))
            conn.execute("UPDATE grant_outreach_events SET domain=?, last_seen_at=?, request_count=?, threshold=? WHERE org_key=?", (domain or d.get("domain") or "", now, new_count, int(threshold), key))
            last_sent_at = str(d.get("last_sent_at") or "")
            if last_sent_at:
                try:
                    # 30-day dedup lock
                    last_ts = int(time.mktime(time.strptime(last_sent_at[:19], "%Y-%m-%dT%H:%M:%S")))
                    if now_ts - last_ts < 30 * 24 * 3600:
                        return {"ok": True, "sent": False, "deduped": True, "count": new_count}
                except Exception:
                    pass
            if not _should_trigger(new_count, int(threshold)):
                return {"ok": True, "sent": False, "count": new_count}
        # send outside transaction
        base_url = (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").strip().rstrip("/")
        result = _send_ses(domain=domain, org_key=key, count=new_count, base_url=base_url)
        with transaction() as conn:
            conn.execute(
                "UPDATE grant_outreach_events SET last_sent_at=?, status=?, last_error=? WHERE org_key=?",
                (now if result.get("ok") else str(d.get("last_sent_at") or ""), "sent" if result.get("ok") else "send_failed", str(result.get("error") or ""), key),
            )
        return {"ok": bool(result.get("ok")), "sent": True, "dry_run": bool(result.get("dry_run")), "count": new_count}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}
