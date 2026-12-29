"""Polar (USD) and Cashfree (INR) settlement sync + Day-15 Net-14 enforcement.

All network calls are best-effort and gracefully no-op when credentials are
absent, so local/offline/DB-outage operation never produces HTTP 500s.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Mapping

from grant import hit1

POLAR_API = "https://api.polar.sh/v1"
CASHFREE_API = "https://api.cashfree.com/pg"


def _post_json(url: str, payload: Mapping[str, Any], headers: Mapping[str, str], timeout: float = 3.0) -> dict[str, Any]:
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(dict(payload), separators=(",", ":")).encode("utf-8"),
            headers={"Content-Type": "application/json", **dict(headers)},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()[:65536]
            return {"ok": True, "status": resp.status, "body": raw.decode("utf-8", "replace")[:1000]}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__, "detail": "settlement_sync_unavailable"}


def polar_configured() -> bool:
    return bool((os.environ.get("POLAR_ACCESS_TOKEN") or "").strip())


def cashfree_configured() -> bool:
    return bool((os.environ.get("CASHFREE_APP_ID") or "").strip() and (os.environ.get("CASHFREE_SECRET_KEY") or "").strip())


def sync_net14_activation(state: Mapping[str, Any]) -> dict[str, Any]:
    """Record an activated Net-14 / Fleet Bundle receivable on both payment rails."""
    out: dict[str, Any] = {"polar": {"skipped": True}, "cashfree": {"skipped": True}}
    event = {
        "event": "net14.credit_line.activated",
        "approval_id": state.get("approval_id"),
        "org_domain": state.get("org_domain"),
        "plan": state.get("plan"),
        "amount_usd": 200 if "fleet" in str(state.get("plan") or "") else 20,
        "amount_inr": 16999 if "fleet" in str(state.get("plan") or "") else 1699,
        "due_at": state.get("due_at"),
        "ts": int(time.time()),
    }
    if polar_configured():
        token = os.environ["POLAR_ACCESS_TOKEN"].strip()
        out["polar"] = _post_json(
            f"{POLAR_API}/meter-events",
            {"name": "grant.net14.receivable", "metadata": event},
            {"Authorization": f"Bearer {token}"},
        )
    if cashfree_configured():
        app_id = os.environ["CASHFREE_APP_ID"].strip()
        secret = os.environ["CASHFREE_SECRET_KEY"].strip()
        out["cashfree"] = _post_json(
            f"{CASHFREE_API}/orders",
            {
                "order_id": f"net14_{str(state.get('approval_id') or '')[:40]}",
                "order_amount": event["amount_inr"],
                "order_currency": "INR",
                "customer_details": {"customer_id": str(state.get("org_domain") or "grant-org")[:60], "customer_email": f"billing@{state.get('org_domain') or 'grant.dev'}"},
                "order_meta": {"notes": json.dumps(event, separators=(",", ":"))[:400]},
            },
            {"x-client-id": app_id, "x-client-secret": secret, "x-api-version": "2024-01-01"},
        )
    return out


def sync_metered_usage(*, org_domain: str, tokens_saved: int, kind: str) -> dict[str, Any]:
    """Forward metered savings/usage events to Polar when configured."""
    if not polar_configured():
        return {"polar": {"skipped": True}, "org_domain": org_domain}
    token = os.environ["POLAR_ACCESS_TOKEN"].strip()
    return {
        "polar": _post_json(
            f"{POLAR_API}/meter-events",
            {"name": "grant.metered_usage", "metadata": {"org_domain": org_domain, "tokens_saved": int(tokens_saved), "kind": kind, "ts": int(time.time())}},
            {"Authorization": f"Bearer {token}"},
        ),
        "org_domain": org_domain,
    }


def sync_fleet_receivable(state: Mapping[str, Any]) -> dict[str, Any]:
    out = sync_net14_activation(state)
    out["fleet_days"] = hit1.FLEET_BUNDLE_DAYS
    out["whitelisted_domain"] = state.get("org_domain")
    return out


def enforce_day15_overdue(org_domain: str, *, now: int | None = None) -> dict[str, Any]:
    """Enforce Day-15 overdue: freeze domain, red badge, -300 reputation slash."""
    t = hit1._now() if now is None else int(now)
    org = str(org_domain or "").strip().lower()
    if not org:
        return {"ok": False, "status": "no_org"}
    rec = hit1.get_credit_line(str((hit1._ORG_UNLOCKS.get(org) or {}).get("approval_id") or ""))
    due = int((rec or {}).get("due_at") or (hit1._ORG_UNLOCKS.get(org) or {}).get("due_at") or 0)
    if due and t >= due:
        freeze = hit1.mark_org_overdue(org, now=t, slash_points=-300)
        return {"ok": True, "frozen": True, "org_domain": org, "freeze": freeze}
    if hit1.is_org_overdue(org):
        return {"ok": True, "frozen": True, "org_domain": org, "freeze": {"status": "invoice_overdue"}}
    return {"ok": True, "frozen": False, "org_domain": org, "due_at": due}
