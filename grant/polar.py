"""Polar (polar.sh) checkout + webhook helpers for Grant dual-rail routing.

No secrets are logged. Webhook verification uses constant-time comparison.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

import httpx

POLAR_API_BASE = "https://api.polar.sh/v1"
POLAR_SANDBOX_API_BASE = "https://sandbox-api.polar.sh/v1"
POLAR_API_VERSION = "2026-10"


def _env(name: str, default: str = "") -> str:
    return str(os.environ.get(name, default) or "").strip()


def polar_env() -> str:
    return "sandbox" if _env("POLAR_ENV").lower() == "sandbox" else "production"


def polar_api_base() -> str:
    return POLAR_SANDBOX_API_BASE if polar_env() == "sandbox" else POLAR_API_BASE


def polar_access_token() -> str:
    # Never log this value.
    return _env("POLAR_ACCESS_TOKEN")


def polar_product_id(plan: str) -> str:
    key = str(plan or "").strip().lower()
    mapping = {
        "plus": "POLAR_PRODUCT_ID_PLUS",
        "pro": "POLAR_PRODUCT_ID_PRO",
        "enterprise": "POLAR_PRODUCT_ID_ENTERPRISE",
        "meter_settlement": "POLAR_PRODUCT_ID_METER",
        "meter": "POLAR_PRODUCT_ID_METER",
        "listing": "POLAR_PRODUCT_ID_LISTING",
        "featured_listing": "POLAR_PRODUCT_ID_LISTING",
        "tier1": "POLAR_PRODUCT_ID_LISTING",
        "tier_1": "POLAR_PRODUCT_ID_LISTING",
        "listing_yearly": "POLAR_PRODUCT_ID_LISTING_YEARLY",
        "attestation_yearly": "POLAR_PRODUCT_ID_LISTING_YEARLY",
        "topup": "POLAR_PRODUCT_ID_TOPUP",
        "burst_topup": "POLAR_PRODUCT_ID_TOPUP",
        "fleet_6m": "POLAR_PRODUCT_ID_FLEET_6M",
        "fleet_bundle_6m": "POLAR_PRODUCT_ID_FLEET_6M",
        "fleet_bundle": "POLAR_PRODUCT_ID_FLEET_6M",
    }
    env_name = mapping.get(key)
    if not env_name:
        return ""
    pid = _env(env_name)
    # Yearly listing falls back to the monthly listing product if a dedicated
    # yearly product ID is not configured (metadata carries the interval).
    if not pid and key in {"listing_yearly", "attestation_yearly"}:
        pid = _env("POLAR_PRODUCT_ID_LISTING")
    # Accept operator-friendly alias keys pasted from Polar dashboard.
    if not pid and env_name == "POLAR_PRODUCT_ID_LISTING":
        pid = _env("POLAR_PRODUCT_TIER1_ID")
    if not pid and env_name == "POLAR_PRODUCT_ID_FLEET_6M":
        pid = _env("POLAR_PRODUCT_FLEET_6M_ID")
    return pid


def polar_ready_for_plan(plan: str) -> bool:
    return bool(polar_access_token() and polar_product_id(plan))


def create_checkout(
    *,
    plan: str,
    kya_id: str,
    email: str,
    success_url: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a Polar hosted checkout. Returns dict with checkout_url/url/id."""
    token = polar_access_token()
    product_id = polar_product_id(plan)
    if not token:
        raise RuntimeError("POLAR_ACCESS_TOKEN is not configured")
    if not product_id:
        raise RuntimeError(f"Polar product ID is not configured for plan '{plan}'")

    body: dict[str, Any] = {
        "products": [product_id],
        "success_url": success_url,
        "metadata": {k: v for k, v in (metadata or {}).items() if v is not None and str(v).strip() != ""},
    }
    clean_email = str(email or "").strip()
    if clean_email:
        body["customer_email"] = clean_email

    url = polar_api_base().rstrip("/") + "/checkouts/"
    headers = {
        "Authorization": f"Bearer {token}",
        "Polar-Version": POLAR_API_VERSION,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    with httpx.Client(timeout=20.0) as client:
        resp = client.post(url, headers=headers, json=body)
    if resp.status_code >= 400:
        # Do not include response body secrets; include safe status + short message.
        detail = ""
        try:
            j = resp.json()
            raw_detail = j.get("detail") if isinstance(j, dict) else j
            if isinstance(raw_detail, list):
                safe = []
                for item in raw_detail[:10]:
                    if isinstance(item, dict):
                        safe.append({
                            "loc": item.get("loc"),
                            "msg": str(item.get("msg") or "")[:200],
                            "type": str(item.get("type") or "")[:80],
                        })
                    else:
                        safe.append({"msg": str(item)[:200]})
                detail = json.dumps(safe, ensure_ascii=False)[:800]
            elif isinstance(j, dict):
                detail = str(j.get("detail") or j.get("error") or j.get("message") or "")[:300]
            else:
                detail = str(raw_detail)[:300]
        except Exception:
            detail = ""
        msg = f"Polar checkout failed (HTTP {resp.status_code})"
        if detail:
            msg += f": {detail}"
        raise RuntimeError(msg)
    data = resp.json() if resp.content else {}
    if not isinstance(data, dict):
        raise RuntimeError("Polar checkout returned invalid response")
    checkout_url = str(data.get("url") or "").strip()
    if not checkout_url.startswith("https://"):
        raise RuntimeError("Polar checkout URL missing")
    return {
        "ok": True,
        "provider": "polar",
        "checkout_url": checkout_url,
        "url": checkout_url,
        "checkout_id": str(data.get("id") or ""),
        "status": str(data.get("status") or ""),
    }


def verify_webhook(
    *,
    raw_body: bytes,
    webhook_id: str,
    webhook_timestamp: str,
    webhook_signature: str,
    secret: str,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> tuple[bool, str]:
    """Verify Standard Webhooks signature. Returns (ok, reason)."""
    wid = str(webhook_id or "").strip()
    wts = str(webhook_timestamp or "").strip()
    wsig = str(webhook_signature or "").strip()
    if not wid or not wts or not wsig:
        return False, "missing_headers"
    try:
        ts_int = int(wts)
    except Exception:
        return False, "invalid_timestamp"
    now_int = int(time.time()) if now is None else int(now)
    if abs(now_int - ts_int) > int(tolerance_seconds):
        return False, "stale_timestamp"

    s = str(secret or "").strip()
    if not s:
        return False, "secret_missing"

    signed_content = f"{wid}.{wts}.".encode("utf-8") + (raw_body or b"")

    # Try both decoded and literal secret candidates for compatibility.
    candidates: list[bytes] = []
    raw = s[6:] if s.startswith("whsec_") else s
    try:
        padded = raw + "=" * ((4 - len(raw) % 4) % 4)
        decoded = base64.b64decode(padded, validate=False)
        if decoded:
            candidates.append(decoded)
    except Exception:
        pass
    literal = s.encode("utf-8")
    if literal and literal not in candidates:
        candidates.append(literal)
    raw_lit = raw.encode("utf-8")
    if raw_lit and raw_lit not in candidates:
        candidates.append(raw_lit)

    # Parse signatures: space-separated, each like "v1,<base64sig>"
    sig_parts = []
    for part in wsig.split():
        part = part.strip()
        if not part:
            continue
        if "," in part:
            version, value = part.split(",", 1)
            if version.strip() == "v1":
                sig_parts.append(value.strip())
        else:
            # accept bare value defensively
            sig_parts.append(part)
    if not sig_parts:
        return False, "invalid_signature_format"

    for key in candidates:
        expected = base64.b64encode(hmac.new(key, signed_content, hashlib.sha256).digest()).decode("ascii")
        for provided in sig_parts:
            if hmac.compare_digest(expected, provided):
                return True, "ok"
    return False, "invalid_signature"


def normalize_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize Polar webhook payload to internal activation fields."""
    if not isinstance(payload, dict):
        return None
    event_type = str(payload.get("type") or payload.get("event_type") or "").strip().lower()
    allowed = {"order.paid", "subscription.active", "subscription.updated"}
    if event_type not in allowed:
        return None
    data = payload.get("data")
    if not isinstance(data, dict):
        data = {}
    meta = data.get("metadata")
    if not isinstance(meta, dict):
        # sometimes metadata may be at top-level
        meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}

    kya_id = str(meta.get("kya_id") or meta.get("org_id") or "").strip() or "kya_anon"
    tier = str(meta.get("tier") or meta.get("plan") or meta.get("intent") or "").strip().lower()
    if tier in {"meter", "meter_settlement", "meter-settle"}:
        tier = "meter_settlement"

    order_id = str(data.get("id") or data.get("order_id") or payload.get("id") or "").strip()
    if not order_id:
        order_id = str(meta.get("order_id") or "").strip()

    status = str(data.get("status") or "").strip().lower()
    # Map event type to active-ish status
    if event_type in {"order.paid", "subscription.active"}:
        status = "active"
    elif event_type == "subscription.updated":
        # only activate when subscription is active/trialing; ignore cancellations.
        if status in {"active", "trialing", "paid"}:
            status = "active"
        elif status in {"canceled", "cancelled", "revoked", "unpaid", "past_due"}:
            status = "inactive"
        else:
            # conservative: treat unknown updated as non-activating unless explicit active
            status = "inactive"

    amount = data.get("amount") or data.get("amount_total") or data.get("total_amount") or 0
    try:
        amount_cents = int(amount)
    except Exception:
        amount_cents = 0
    currency = str(data.get("currency") or meta.get("currency") or "USD").strip().upper() or "USD"
    checkout_id = str(data.get("checkout_id") or meta.get("checkout_id") or "").strip()

    return {
        "provider": "polar",
        "event_type": event_type,
        "event_id": str(payload.get("id") or order_id or "").strip(),
        "order_id": order_id,
        "checkout_id": checkout_id,
        "kya_id": kya_id,
        "tier": tier,
        "status": status,
        "amount_cents": amount_cents,
        "currency": currency,
        "metadata": meta,
    }
