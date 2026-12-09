"""Sponsored Agent Search Ads for Grant v3.0.

Deterministic, budget-capped, idempotent metering. No external calls here.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any

from grant.db import connection
from grant.metering import record_usage


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _new_id(prefix: str) -> str:
    return f"{prefix}_" + uuid.uuid4().hex[:24]


def create_campaign(*, org_id: str, web_page_id: str, keywords_csv: str, category: str, cpc_cents: int, daily_budget_cents: int) -> dict[str, Any]:
    now = _now()
    with connection() as conn:
        page = conn.execute(
            "SELECT id, owner_org_id, security_status, status FROM grant_web_pages WHERE id=?",
            (web_page_id,),
        ).fetchone()
        if not page:
            return {"ok": False, "error": "PAGE_NOT_FOUND"}
        page = dict(page)
        if str(page.get("owner_org_id") or "") != org_id:
            return {"ok": False, "error": "FORBIDDEN", "message": "You can only advertise pages you own."}
        if str(page.get("security_status") or "") != "VERIFIED_SAFE" or str(page.get("status") or "") != "ACTIVE":
            return {"ok": False, "error": "PAGE_NOT_VERIFIED", "message": "Only ACTIVE + VERIFIED_SAFE Agent Web pages can be advertised."}
        cid = _new_id("ad")
        conn.execute(
            """INSERT INTO grant_ad_campaigns
               (id, org_id, web_page_id, keywords_csv, category, cpc_cents, daily_budget_cents, spent_today_cents, spent_date, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 'ACTIVE', ?)""",
            (cid, org_id, web_page_id, str(keywords_csv or "")[:500], str(category or "")[:40], max(1, int(cpc_cents or 1)), max(1, int(daily_budget_cents or 100)), _today(), now),
        )
        row = conn.execute("SELECT * FROM grant_ad_campaigns WHERE id=?", (cid,)).fetchone()
    return {"ok": True, "campaign": dict(row) if row else {"id": cid}}


def list_campaigns(org_id: str) -> list[dict[str, Any]]:
    with connection() as conn:
        rows = conn.execute("SELECT * FROM grant_ad_campaigns WHERE org_id=? ORDER BY created_at DESC LIMIT 100", (org_id,)).fetchall()
    return [dict(r) for r in rows]


def _reset_daily_if_needed(conn: Any, row: dict[str, Any]) -> dict[str, Any]:
    today = _today()
    if str(row.get("spent_date") or "") != today:
        conn.execute("UPDATE grant_ad_campaigns SET spent_today_cents=0, spent_date=?, status=CASE WHEN status='EXHAUSTED' THEN 'ACTIVE' ELSE status END WHERE id=?", (today, row["id"]))
        row = dict(row)
        row["spent_today_cents"] = 0
        row["spent_date"] = today
        if row.get("status") == "EXHAUSTED":
            row["status"] = "ACTIVE"
    return row


def select_sponsored(query: str, category: str = "", limit: int = 2) -> list[dict[str, Any]]:
    """Return sponsored VERIFIED_SAFE pages matching query/category with budget remaining."""
    q = str(query or "").strip().lower()
    cat = str(category or "").strip().lower()
    limit = max(0, min(int(limit or 2), 5))
    if not q and not cat:
        return []
    with connection() as conn:
        rows = conn.execute(
            """SELECT c.*, p.namespace, p.slug, p.title, p.tagline, p.category AS page_category, p.endpoint_url, p.security_status, p.grant_rank_score
               FROM grant_ad_campaigns c
               JOIN grant_web_pages p ON p.id = c.web_page_id
               WHERE c.status='ACTIVE' AND p.status='ACTIVE' AND p.security_status='VERIFIED_SAFE'
               ORDER BY c.cpc_cents DESC, p.grant_rank_score DESC
               LIMIT 50"""
        ).fetchall()
        out: list[dict[str, Any]] = []
        for raw in rows:
            row = _reset_daily_if_needed(conn, dict(raw))
            if row.get("status") != "ACTIVE":
                continue
            if int(row.get("spent_today_cents") or 0) + int(row.get("cpc_cents") or 0) > int(row.get("daily_budget_cents") or 0):
                conn.execute("UPDATE grant_ad_campaigns SET status='EXHAUSTED' WHERE id=?", (row["id"],))
                continue
            hay = f"{row.get('keywords_csv','')} {row.get('title','')} {row.get('tagline','')} {row.get('page_category','')}".lower()
            cat_ok = (not cat) or (cat == str(row.get("category") or "").lower()) or (cat == str(row.get("page_category") or "").lower())
            q_ok = (not q) or any(tok in hay for tok in q.split() if tok)
            if not (cat_ok and q_ok):
                continue
            out.append(row)
            if len(out) >= limit:
                break
    return out


def record_impression_and_charge(campaign: dict[str, Any], *, query: str, idempotency_key: str) -> None:
    """Record an ad impression/click budget spend idempotently (best effort)."""
    cid = str(campaign.get("id") or "")
    org_id = str(campaign.get("org_id") or "")
    cpc = int(campaign.get("cpc_cents") or 0)
    if not cid or not org_id:
        return
    today = _today()
    with connection() as conn:
        # idempotent via usage ledger unique key
        existing = conn.execute("SELECT id FROM grant_usage_ledger WHERE idempotency_key=?", (idempotency_key,)).fetchone()
        if existing:
            return
        conn.execute(
            """INSERT INTO grant_usage_ledger (id, org_id, user_id, billing_period, metric_type, quantity, unit_price_cents, idempotency_key, created_at)
               VALUES (?, ?, '', ?, 'ad_impression', 1, ?, ?, ?)""",
            (_new_id("usg"), org_id, time.strftime("%Y-%m", time.gmtime()), cpc, idempotency_key, _now()),
        )
        # atomic-ish budget bump (single connection)
        conn.execute(
            "UPDATE grant_ad_campaigns SET spent_today_cents = spent_today_cents + ?, spent_date=? WHERE id=?",
            (cpc, today, cid),
        )
        # mark exhausted if over budget
        row = conn.execute("SELECT spent_today_cents, daily_budget_cents FROM grant_ad_campaigns WHERE id=?", (cid,)).fetchone()
        row = dict(row) if row else {}
        if int(row.get("spent_today_cents") or 0) >= int(row.get("daily_budget_cents") or 0):
            conn.execute("UPDATE grant_ad_campaigns SET status='EXHAUSTED' WHERE id=?", (cid,))

