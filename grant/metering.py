"""Usage metering and plan entitlements for Grant v3.0 (Neon/SQLite safe).

Uses grant.db.connection() (pooled on Postgres). No background connections.
"""
from __future__ import annotations

import os
import time
import uuid
from typing import Any

from grant.db import connection

PLAN_DEFS: dict[str, dict[str, Any]] = {
    "free": {
        "name": "Free",
        "price_monthly_usd": 0,
        "price_monthly_inr": 0,
        "network_search_limit": 1000,
        "rewind_escrow_limit": 0,
        "allows_rewind_escrow": False,
        "allows_private_pages": False,
        "allows_custom_domains": False,
        "overage_usd_cents": None,
    },
    "builder_pro": {
        "name": "Builder Pro",
        "price_monthly_usd": 29,
        "price_monthly_inr": 2499,
        "network_search_limit": 25000,
        "rewind_escrow_limit": 1000,
        "allows_rewind_escrow": True,
        "allows_private_pages": True,
        "allows_custom_domains": True,
        "overage_usd_cents": 2,  # $0.02
        "overage_inr_paise": 150,  # Rs 1.50
    },
    "team_pro": {
        "name": "Team Pro",
        "price_monthly_usd": 249,
        "price_monthly_inr": 19999,
        "network_search_limit": 100000,
        "rewind_escrow_limit": 10000,
        "allows_rewind_escrow": True,
        "allows_private_pages": True,
        "allows_custom_domains": True,
        "overage_usd_cents": 2,
    },
    "enterprise": {
        "name": "Enterprise",
        "price_monthly_usd": 999,
        "price_monthly_inr": 85000,
        "network_search_limit": 10**9,
        "rewind_escrow_limit": 100000,
        "allows_rewind_escrow": True,
        "allows_private_pages": True,
        "allows_custom_domains": True,
        "overage_usd_cents": None,
    },
}

# Map legacy/internal plan ids to v3 names.
PLAN_ALIASES = {
    "solo": "free",
    "starter": "free",
    "pro": "builder_pro",
    "builder": "builder_pro",
    "team": "team_pro",
    "business": "team_pro",
}


def normalize_plan(plan: str | None) -> str:
    p = str(plan or "free").strip().lower().replace("-", "_")
    p = PLAN_ALIASES.get(p, p)
    return p if p in PLAN_DEFS else "free"


def plan_def(plan: str | None) -> dict[str, Any]:
    return PLAN_DEFS[normalize_plan(plan)]


def current_period() -> str:
    return time.strftime("%Y-%m", time.gmtime())


def _count_usage(conn: Any, org_id: str, period: str, metric_type: str) -> int:
    row = conn.execute(
        "SELECT COALESCE(SUM(quantity),0) AS n FROM grant_usage_ledger WHERE org_id=? AND billing_period=? AND metric_type=?",
        (org_id, period, metric_type),
    ).fetchone()
    return int((row["n"] if row else 0) or 0)


def get_usage_summary(org_id: str, plan: str | None) -> dict[str, Any]:
    p = normalize_plan(plan)
    d = plan_def(p)
    period = current_period()
    with connection() as conn:
        searches = _count_usage(conn, org_id, period, "network_search")
        rewinds = _count_usage(conn, org_id, period, "rewind_exec")
        escrows = _count_usage(conn, org_id, period, "escrow_exec")
        ad_impressions = _count_usage(conn, org_id, period, "ad_impression")
        ad_clicks = _count_usage(conn, org_id, period, "ad_click")
    protected_used = rewinds + escrows
    protected_limit = int(d["rewind_escrow_limit"])
    overage_runs = max(0, protected_used - protected_limit) if d["allows_rewind_escrow"] else 0
    overage_unit = int(d.get("overage_usd_cents") or 0)
    return {
        "org_id": org_id,
        "plan": p,
        "plan_name": d["name"],
        "billing_period": period,
        "network_search": {"used": searches, "limit": int(d["network_search_limit"]), "remaining": max(0, int(d["network_search_limit"]) - searches)},
        "protected_executions": {"used": protected_used, "limit": protected_limit, "remaining": max(0, protected_limit - protected_used), "rewind_exec": rewinds, "escrow_exec": escrows},
        "ads": {"impressions": ad_impressions, "clicks": ad_clicks},
        "estimated_overage": {"protected_runs": overage_runs, "unit_price_usd_cents": overage_unit, "estimated_usd_cents": overage_runs * overage_unit},
        "upgrade_url": "/pricing#builder-pro",
    }


def record_usage(org_id: str, user_id: str, metric_type: str, quantity: int = 1, idempotency_key: str = "", unit_price_cents: int = 0) -> dict[str, Any]:
    period = current_period()
    idem = idempotency_key.strip() or f"usage_{metric_type}_{org_id}_{uuid.uuid4().hex}"
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with connection() as conn:
        existing = conn.execute("SELECT id FROM grant_usage_ledger WHERE idempotency_key=?", (idem,)).fetchone()
        if existing:
            return {"ok": True, "idempotent": True, "id": str(existing["id"]), "billing_period": period}
        uid = "usg_" + uuid.uuid4().hex[:24]
        conn.execute(
            """INSERT INTO grant_usage_ledger (id, org_id, user_id, billing_period, metric_type, quantity, unit_price_cents, idempotency_key, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (uid, org_id, user_id or "", period, metric_type, int(quantity), int(unit_price_cents), idem, now),
        )
        return {"ok": True, "idempotent": False, "id": uid, "billing_period": period}


def check_quota(org_id: str, plan: str | None, metric_type: str) -> dict[str, Any]:
    p = normalize_plan(plan)
    d = plan_def(p)
    period = current_period()
    with connection() as conn:
        used = _count_usage(conn, org_id, period, metric_type)
    if metric_type == "network_search":
        limit = int(d["network_search_limit"])
        allowed = used < limit
        return {"allowed": allowed, "plan": p, "metric_type": metric_type, "used": used, "limit": limit, "remaining": max(0, limit - used)}
    if metric_type in ("rewind_exec", "escrow_exec"):
        if not d["allows_rewind_escrow"]:
            return {"allowed": False, "plan": p, "metric_type": metric_type, "used": used, "limit": 0, "remaining": 0, "upgrade_required": True, "required_plan": "builder_pro"}
        # count combined protected executions
        with connection() as conn:
            total = _count_usage(conn, org_id, period, "rewind_exec") + _count_usage(conn, org_id, period, "escrow_exec")
        limit = int(d["rewind_escrow_limit"])
        allowed = total < limit
        return {"allowed": allowed, "plan": p, "metric_type": metric_type, "used": total, "limit": limit, "remaining": max(0, limit - total), "upgrade_required": not allowed, "required_plan": "team_pro" if not allowed else None}
    return {"allowed": True, "plan": p, "metric_type": metric_type, "used": used, "limit": None, "remaining": None}


def require_rewind_escrow(org_id: str, plan: str | None, metric_type: str) -> dict[str, Any] | None:
    """Return an UPGRADE_REQUIRED payload when blocked, else None."""
    q = check_quota(org_id, plan, metric_type)
    if q.get("allowed"):
        return None
    p = normalize_plan(plan)
    return {
        "ok": False,
        "error": "UPGRADE_REQUIRED",
        "message": "1-Click State Rewind and Escrow Condition Locks are available on Builder Pro ($29/mo).",
        "required_plan": q.get("required_plan") or "builder_pro",
        "current_plan": p,
        "upgrade_url": "/pricing#builder-pro",
        "metric_type": metric_type,
        "usage": q,
    }

