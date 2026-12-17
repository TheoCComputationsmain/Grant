"""Hosted checkout links and provider-agnostic billing webhook helpers.

Grant never handles card data, wallet balances, escrow, refunds, or auto-deduction.
This module keeps one webhook verification and normalization pipeline; the
provider-specific link creation lives in :mod:`grant.cashfree`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

SAFE_ORG_ID = re.compile(r"^[A-Za-z0-9_-]{1,120}$")
SAFE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_WEBHOOK_AGE_SECONDS = 300
ENTERPRISE_ENV_KEY = "GRANT_ENTERPRISE_CONTACT_URL"
WEBHOOK_SECRET_ENV_KEY = "GRANT_BILLING_WEBHOOK_SECRET"
PAID_TIERS = frozenset({"plus", "pro", "enterprise"})


def safe_org_id(value: str | None) -> str:
    candidate = str(value or "").strip()
    return candidate if SAFE_ORG_ID.fullmatch(candidate) else ""


def _with_params(url: str, params: dict[str, str]) -> str:
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update({key: value for key, value in params.items() if value})
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
    )


def enterprise_contact_url(
    org_id: str | None,
    *,
    env: Mapping[str, str] | None = None,
) -> str | None:
    environ = env if env is not None else os.environ
    base = str(environ.get(ENTERPRISE_ENV_KEY, "")).strip()
    org = safe_org_id(org_id)
    if not base or not org:
        return None
    return _with_params(base, {"org_id": org, "plan": "enterprise"})


def _fresh(timestamp: str | None, *, now: float | None, milliseconds: bool) -> bool:
    try:
        sent_at = int(str(timestamp or "").strip())
    except (TypeError, ValueError):
        return False
    if milliseconds and sent_at > 10**12:
        sent_at //= 1000
    current = int(now if now is not None else time.time())
    return abs(current - sent_at) <= MAX_WEBHOOK_AGE_SECONDS


def verify_webhook(
    raw_body: bytes,
    signature: str | None,
    timestamp: str | None,
    *,
    secret: str | None = None,
    now: float | None = None,
    mode: str = "grant",
) -> bool:
    """Verify an HMAC-SHA256 webhook signature.

    ``grant`` uses hex over ``timestamp.raw_body``. ``cashfree`` uses Base64
    over ``timestamp + raw_body`` with millisecond timestamps. All comparisons
    are constant-time. No secret material is logged or returned.
    """
    if not raw_body or not signature or not timestamp or not secret:
        return False
    if not _fresh(timestamp, now=now, milliseconds=mode == "cashfree"):
        return False

    supplied = str(signature).strip()
    if mode == "cashfree":
        if supplied.startswith("sha256="):
            supplied = supplied[7:]
        signed = str(timestamp).strip().encode("ascii") + raw_body
        expected = base64.b64encode(
            hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
        ).decode("ascii")
        return hmac.compare_digest(expected, supplied)

    if supplied.startswith("sha256="):
        supplied = supplied[7:]
    try:
        supplied_bytes = bytes.fromhex(supplied)
    except ValueError:
        return False
    signed = str(timestamp).strip().encode("ascii") + b"." + raw_body
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()
    return hmac.compare_digest(expected, supplied_bytes)


def _first(mapping: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = mapping.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def normalize_email(value: str | None) -> str:
    """Return a comparable email or an empty string. Never logged."""
    candidate = str(value or "").strip().lower()
    if len(candidate) > 254 or not SAFE_EMAIL.fullmatch(candidate):
        return ""
    return candidate


# Grant-only Cashfree identifiers and fixed monthly amounts. Annual IDs and
# amounts are deliberately absent: annual checkout is not implemented.
BUNDLE_TIERS = {
    "plus_mira": "plus",
    "pro_mira": "pro",
    "enterprise_mira_fleet": "enterprise",
    "plus_holiday_monthly": "plus",
    "pro_holiday_monthly": "pro",
    "plus_mira_holiday_monthly": "plus",
    "pro_mira_holiday_monthly": "pro",
    "pro_mira_holiday_annual": "pro",
    "enterprise_mira_holiday_annual": "enterprise",
    "enterprise_mira_referral_annual": "enterprise",
}
LINK_PLANS = {
    "grant_plus_monthly_inr": "plus",
    "grant-plus-monthly-inr": "plus",
    "grant_plus_monthly_inr_link": "plus",
    "grant-plus-monthly-inr-link": "plus",
    "grant_pro_monthly_inr": "pro",
    "grant-pro-monthly-inr": "pro",
    "grant_pro_monthly_inr_link": "pro",
    "grant-pro-monthly-inr-link": "pro",
    "grant_plus_mira_monthly_inr": "plus_mira",
    "grant-plus-mira-monthly-inr": "plus_mira",
    "grant_plus_mira_monthly_inr_link": "plus_mira",
    "grant-plus-mira-monthly-inr-link": "plus_mira",
    "grant_pro_mira_monthly_inr": "pro_mira",
    "grant-pro-mira-monthly-inr": "pro_mira",
    "grant_pro_mira_monthly_inr_link": "pro_mira",
    "grant-pro-mira-monthly-inr-link": "pro_mira",
    # Holiday Founder's Lock-In (env-configured hosted forms / payment links)
    "grant_plus_holiday_monthly_inr": "plus_holiday_monthly",
    "grant-plus-holiday-monthly-inr": "plus_holiday_monthly",
    "grant_pro_holiday_monthly_inr": "pro_holiday_monthly",
    "grant-pro-holiday-monthly-inr": "pro_holiday_monthly",
    "grant_plus_mira_holiday_monthly_inr": "plus_mira_holiday_monthly",
    "grant-plus-mira-holiday-monthly-inr": "plus_mira_holiday_monthly",
    "grant_pro_mira_holiday_monthly_inr": "pro_mira_holiday_monthly",
    "grant-pro-mira-holiday-monthly-inr": "pro_mira_holiday_monthly",
    "grant_pro_mira_holiday_annual_inr": "pro_mira_holiday_annual",
    "grant-pro-mira-holiday-annual-inr": "pro_mira_holiday_annual",
    "grant_enterprise_mira_holiday_annual_inr": "enterprise_mira_holiday_annual",
    "grant-enterprise-mira-holiday-annual-inr": "enterprise_mira_holiday_annual",
    "grant_enterprise_mira_referral_annual_inr": "enterprise_mira_referral_annual",
    "grant-enterprise-mira-referral-annual-inr": "enterprise_mira_referral_annual",
}
AMOUNT_PLANS = {
    "INR": {
        Decimal("2400"): "plus",
        Decimal("12600"): "pro",
        Decimal("4400"): "plus_mira",
        Decimal("14600"): "pro_mira",
        Decimal("345000"): "enterprise_mira_fleet",
        # Holiday monthly lock-in
        Decimal("1440"): "plus_holiday_monthly",
        Decimal("10800"): "pro_holiday_monthly",
        Decimal("3600"): "plus_mira_holiday_monthly",
        Decimal("12960"): "pro_mira_holiday_monthly",
        # Holiday annual / referral unlock
        Decimal("50000"): "pro_mira_holiday_annual",
        Decimal("800000"): "enterprise_mira_holiday_annual",
        Decimal("15000"): "enterprise_mira_referral_annual",
    },
    "USD": {
        Decimal("20"): "plus",
        Decimal("150"): "pro",
        Decimal("50"): "plus_mira",
        Decimal("180"): "pro_mira",
        Decimal("4050"): "enterprise_mira_fleet",
        # Holiday monthly lock-in
        Decimal("12"): "plus_holiday_monthly",
        Decimal("90"): "pro_holiday_monthly",
        Decimal("30"): "plus_mira_holiday_monthly",
        Decimal("108"): "pro_mira_holiday_monthly",
        # Holiday annual / referral unlock
        Decimal("500"): "pro_mira_holiday_annual",
        Decimal("8000"): "enterprise_mira_holiday_annual",
        # $150 USD is ambiguous with Pro monthly; resolve via link_id/notes.
    },
}


def core_tier(plan: str) -> str:
    """Map a checkout slug (including bundles) to the entitlement tier."""
    key = str(plan or "").strip().lower().replace("-", "_")
    return BUNDLE_TIERS.get(key, key)


def resolve_bundle(plan: str) -> str:
    """Return the bundle slug for a checkout slug, or an empty string."""
    key = str(plan or "").strip().lower().replace("-", "_")
    return key if key in BUNDLE_TIERS else ""


def _decimal(value: str | None) -> Decimal | None:
    try:
        return Decimal(str(value or "").strip())
    except (InvalidOperation, ValueError):
        return None


def plan_from_ids_and_amount(*mappings: Mapping[str, Any]) -> str:
    """Resolve a tier from permanent link/form IDs or the paid amount."""
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        identifier = _first(mapping, "link_id", "form_id", "form_code", "cf_link_id")
        plan = LINK_PLANS.get(identifier.lower()) if identifier else ""
        if plan:
            return plan
        currency = _first(mapping, "link_currency", "order_currency", "currency").upper() or "INR"
        for key in (
            "link_amount_paid",
            "link_amount",
            "order_amount_paid",
            "order_amount",
            "amount",
        ):
            amount = _decimal(_first(mapping, key))
            if amount is not None and amount > 0:
                plan = AMOUNT_PLANS.get(currency, {}).get(amount)
                if plan:
                    return plan
    return ""


def customer_email_from(*mappings: Mapping[str, Any]) -> str:
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        email = normalize_email(_first(mapping, "customer_email", "email"))
        if email:
            return email
        customer = mapping.get("customer_details")
        if isinstance(customer, Mapping):
            email = normalize_email(_first(customer, "customer_email", "email"))
            if email:
                return email
    return ""


def payment_ref_from(*mappings: Mapping[str, Any]) -> str:
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        found = _first(
            mapping,
            "cf_payment_id",
            "payment_id",
            "transaction_id",
            "order_id",
            "cf_link_id",
            "link_id",
        )
        if found:
            return found
    return ""


def paid_at_from(*mappings: Mapping[str, Any]) -> str:
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        found = _first(mapping, "event_time", "payment_time", "paid_at", "created_at")
        if found:
            return found
    return ""


def _notes(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    if not isinstance(mapping, Mapping):
        return {}
    for key in ("link_notes", "metadata", "notes"):
        notes = mapping.get(key)
        if isinstance(notes, Mapping) and notes:
            return notes
    order = mapping.get("order")
    if isinstance(order, Mapping):
        for key in ("order_tags", "tags", "metadata"):
            notes = order.get(key)
            if isinstance(notes, Mapping) and notes:
                return notes
    link = mapping.get("link")
    if isinstance(link, Mapping):
        for key in ("link_notes", "metadata", "notes"):
            notes = link.get(key)
            if isinstance(notes, Mapping) and notes:
                return notes
    for key in ("object", "data", "order", "link"):
        nested = mapping.get(key)
        if isinstance(nested, Mapping):
            found = _notes(nested)
            if found:
                return found
    return {}


def _query_org_id(raw: str) -> str:
    if not raw:
        return ""
    try:
        query = dict(parse_qsl(urlsplit(raw).query, keep_blank_values=True))
    except ValueError:
        return ""
    return safe_org_id(query.get("org_id"))


def _org_from_payload(payload: Mapping[str, Any]) -> str:
    notes = _notes(payload)
    if notes:
        found = safe_org_id(_first(notes, "org_id", "grant_org_id", "client_reference_id"))
        if found:
            return found
    found = safe_org_id(_first(payload, "client_reference_id", "org_id"))
    if found:
        return found
    data = _as_mapping(payload.get("data"))
    obj = _as_mapping(data.get("object"))
    link = _as_mapping(data.get("link")) or _as_mapping(obj.get("link"))
    order = _as_mapping(data.get("order")) or _as_mapping(obj.get("order"))
    contexts = [payload, data, obj, link, order]
    for context in contexts:
        if not isinstance(context, Mapping):
            continue
        found = safe_org_id(_first(context, "client_reference_id", "org_id"))
        if found:
            return found
        for meta_key in ("link_meta", "order_meta"):
            meta = context.get(meta_key)
            if not isinstance(meta, Mapping):
                continue
            for key in ("return_url", "notify_url"):
                found = _query_org_id(_first(meta, key))
                if found:
                    return found
        for key in ("success_url", "cancel_url", "return_url"):
            found = _query_org_id(_first(context, key))
            if found:
                return found
    return ""


def _cashfree_event_id(payload: Mapping[str, Any], obj: Mapping[str, Any], status: str) -> str:
    top_level = _first(payload, "id")
    if top_level:
        return top_level
    data = _as_mapping(payload.get("data"))
    order = _as_mapping(obj.get("order")) or _as_mapping(data.get("order"))
    link = _as_mapping(obj.get("link")) or _as_mapping(data.get("link"))
    parts = [
        "cashfree",
        _first(obj, "cf_link_id", "link_id") or _first(link, "cf_link_id", "link_id"),
        status,
        _first(order, "transaction_id", "order_id")
        or _first(obj, "order_id", "cf_order_id")
        or _first(link, "order_id", "cf_order_id"),
    ]
    cleaned = [part for part in parts if part]
    return ":".join(cleaned) if len(cleaned) > 1 else ""


def _plan_slug_from_payload(payload: Mapping[str, Any], obj: Mapping[str, Any]) -> str:
    notes = _notes(obj) or _notes(payload)
    plan = _first(notes, "plan", "plan_tier", "grant_plan")
    data = _as_mapping(payload.get("data"))
    order = _as_mapping(obj.get("order")) or _as_mapping(data.get("order"))
    link = _as_mapping(obj.get("link")) or _as_mapping(data.get("link"))
    plan = (
        plan
        or _first(order, "plan", "plan_tier")
        or _first(obj, "plan", "plan_tier")
        or _first(link, "plan", "plan_tier")
        or _first(data, "plan", "plan_tier")
        or _first(payload, "plan", "plan_tier")
    )
    plan = plan.strip().lower().replace("-", "_")
    if plan:
        if plan in BUNDLE_TIERS:
            return plan
        return plan if plan in PAID_TIERS else "plus"
    return plan_from_ids_and_amount(obj, link, order, data, payload) or "plus"


def _plan_from_payload(payload: Mapping[str, Any], obj: Mapping[str, Any]) -> str:
    return core_tier(_plan_slug_from_payload(payload, obj))


def normalize_event(payload: Mapping[str, Any]) -> dict[str, str] | None:
    """Normalize generic hosted-checkout, Cashfree order and payment-link events."""
    if not isinstance(payload, Mapping):
        return None

    event_type = _first(payload, "type", "event_type").lower()
    data = payload.get("data")
    data = data if isinstance(data, Mapping) else {}
    obj: Mapping[str, Any] = (
        _as_mapping(data.get("object")) or _as_mapping(data.get("link")) or data
    )
    order = _as_mapping(obj.get("order")) or _as_mapping(data.get("order"))
    payment = _as_mapping(obj.get("payment")) or _as_mapping(data.get("payment"))
    link = _as_mapping(obj.get("link")) or _as_mapping(data.get("link"))
    form = _as_mapping(data.get("form")) or _as_mapping(obj.get("form"))

    org_id = _org_from_payload(obj) or _org_from_payload(data) or _org_from_payload(payload)
    if not org_id:
        return None

    order_status = (
        _first(order, "order_status", "link_status")
        or _first(obj, "order_status", "link_status", "status")
        or _first(link, "order_status", "link_status", "status")
        or _first(form, "order_status", "link_status")
        or _first(payload, "order_status", "link_status")
    ).upper()
    payment_status = (
        _first(payment, "payment_status", "transaction_status", "status")
        or _first(order, "payment_status", "transaction_status")
        or _first(obj, "payment_status", "transaction_status")
        or _first(link, "payment_status", "transaction_status")
        or _first(payload, "payment_status", "transaction_status")
    ).upper()
    status = order_status or payment_status or _first(payload, "status").upper()
    success_event = event_type in {
        "payment_link_event",
        "payment_success_webhook",
        "order_paid_webhook",
        "payment_link_payment",
        "payment_form_payment",
    }
    is_cashfree = success_event or bool(status)

    if is_cashfree:
        legacy_transaction = _first(order, "transaction_status").upper()
        cancelled = order_status in {"CANCELLED", "CANCELED", "EXPIRED"} or legacy_transaction in {
            "FAILED",
            "CANCELLED",
            "VOID",
        }
        blocked = order_status in {
            "PARTIALLY_PAID",
            "PENDING",
            "FAILED",
            "CANCELLED",
            "CANCELED",
            "EXPIRED",
        } or payment_status in {
            "FAILED",
            "PENDING",
            "DECLINED",
            "VOID",
            "CANCELLED",
            "CANCELED",
            "EXPIRED",
        }
        paid = not blocked and not cancelled and (
            order_status == "PAID"
            or payment_status in {"SUCCESS", "PAID"}
            or status in {"PAID", "SUCCESS"}
            or event_type in {"payment_success_webhook", "order_paid_webhook"}
        )
        if not cancelled and not paid:
            return None
        return {
            "org_id": org_id,
            "tier": "free" if cancelled else _plan_from_payload(payload, obj),
            "status": "canceled" if cancelled else "active",
            "event_type": event_type or "payment_link_event",
            "event_id": _cashfree_event_id(payload, obj, status),
            "customer_ref": _first(obj, "cf_link_id", "link_id")
            or _first(order, "order_id", "transaction_id")
            or _first(link, "cf_link_id", "link_id"),
            "checkout_id": _first(obj, "link_id", "cf_link_id", "id")
            or _first(order, "order_id", "transaction_id")
            or _first(link, "link_id", "cf_link_id", "id"),
            "payment_ref": payment_ref_from(payment, order, obj, link, form, payload),
            "paid_at": paid_at_from(payment, payload, obj, order),
            "bundle": "" if cancelled else resolve_bundle(_plan_slug_from_payload(payload, obj)),
        }

    if any(word in event_type for word in ("deleted", "canceled", "cancelled", "expired")):
        return {
            "org_id": org_id,
            "tier": "free",
            "status": "canceled",
            "event_type": event_type,
            "event_id": _first(payload, "id"),
            "customer_ref": _first(obj, "customer", "customer_id"),
            "checkout_id": _first(obj, "id", "checkout_id"),
            "bundle": "",
        }

    if any(word in event_type for word in ("completed", "paid", "active", "updated")):
        return {
            "org_id": org_id,
            "tier": _plan_from_payload(payload, obj),
            "status": "active",
            "event_type": event_type,
            "event_id": _first(payload, "id"),
            "customer_ref": _first(obj, "customer", "customer_id"),
            "checkout_id": _first(obj, "id", "checkout_id"),
            "payment_ref": _first(obj, "id", "checkout_id"),
            "paid_at": paid_at_from(payload, obj),
            "bundle": resolve_bundle(_plan_slug_from_payload(payload, obj)),
        }

    return None


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def normalize_cashfree_receipt(payload: Mapping[str, Any]) -> dict[str, str] | None:
    """Normalize a successful Cashfree payment into a minimal receipt.

    The email is normalized with LOWER(TRIM(...)) and is only used for the
    internal workspace match or unclaimed-receipt claim. It is never returned
    to a public response.
    """
    if not isinstance(payload, Mapping):
        return None
    event_type = _first(payload, "type", "event_type").lower()
    data = _as_mapping(payload.get("data"))
    obj = _as_mapping(data.get("object")) or _as_mapping(data.get("link")) or data
    form = _as_mapping(data.get("form")) or _as_mapping(obj.get("form"))
    order = _as_mapping(data.get("order")) or _as_mapping(obj.get("order"))
    payment = _as_mapping(data.get("payment")) or _as_mapping(obj.get("payment"))
    link = _as_mapping(obj.get("link")) or _as_mapping(data.get("link"))
    order_status = (
        _first(order, "order_status", "link_status")
        or _first(obj, "order_status", "link_status", "status")
        or _first(link, "order_status", "link_status", "status")
        or _first(payload, "order_status", "link_status")
    ).upper()
    payment_status = (
        _first(payment, "payment_status", "transaction_status", "status")
        or _first(order, "payment_status", "transaction_status")
        or _first(obj, "payment_status", "transaction_status")
        or _first(link, "payment_status", "transaction_status")
        or _first(payload, "payment_status", "transaction_status")
    ).upper()
    status = order_status or payment_status or _first(payload, "status").upper()
    blocked = order_status in {
        "PARTIALLY_PAID",
        "PENDING",
        "FAILED",
        "CANCELLED",
        "CANCELED",
        "EXPIRED",
    } or payment_status in {
        "FAILED",
        "PENDING",
        "DECLINED",
        "VOID",
        "CANCELLED",
        "CANCELED",
        "EXPIRED",
    }
    paid_status = not blocked and (
        status in {"PAID", "SUCCESS"}
        or payment_status in {"SUCCESS", "PAID"}
        or (
            any(word in event_type for word in ("success", "paid"))
            and order_status in {"", "PAID"}
        )
    )
    recognized = (
        event_type
        in {
            "payment_form_order_webhook",
            "payment_link_event",
            "payment_link_payment",
            "payment_form_payment",
            "payment_success_webhook",
            "order_paid_webhook",
        }
        or any(word in event_type for word in ("success", "paid"))
    )
    if not recognized or not paid_status:
        return None
    plan_slug = plan_from_ids_and_amount(form, order, obj, link, data, payload)
    plan = core_tier(plan_slug)
    if plan not in PAID_TIERS:
        return None
    email = customer_email_from(order, link, obj, data, payload)
    if not email:
        return None
    payment_ref = payment_ref_from(payment, order, link, obj, form, data, payload)
    if event_type == "payment_form_order_webhook":
        parts = ["cashfree_form", _first(form, "cf_form_id", "form_id"), payment_ref]
        event_id = ":".join(part for part in parts if part)
    else:
        event_id = _cashfree_event_id(payload, obj, status)
    event_id = event_id or payment_ref
    if not event_id:
        return None
    return {
        "event_id": event_id,
        "event_type": event_type or "cashfree_payment",
        "tier": plan,
        "bundle": resolve_bundle(plan_slug),
        "email": email,
        "payment_ref": payment_ref,
        "paid_at": paid_at_from(payload, data, obj, order, payment),
        "amount": _first(order, "order_amount", "order_amount_paid")
        or _first(payment, "payment_amount")
        or _first(obj, "link_amount", "link_amount_paid")
        or _first(link, "link_amount", "link_amount_paid"),
        "currency": _first(order, "order_currency", "currency")
        or _first(payment, "payment_currency")
        or _first(obj, "link_currency", "currency")
        or _first(link, "link_currency", "currency")
        or "INR",
    }


def normalize_form_event(
    payload: Mapping[str, Any], *, org_resolver: Any | None = None
) -> dict[str, str] | None:
    """Normalize a paid Cashfree payment-form submission to a plan-flip action.

    The payer's email is matched to a Grant workspace by ``org_resolver``. The
    email itself is never stored in the returned action, logged, or displayed.
    """
    receipt = normalize_cashfree_receipt(payload)
    if not receipt or receipt["event_type"] != "payment_form_order_webhook":
        return None
    org = ""
    if org_resolver is not None:
        org = safe_org_id(org_resolver(receipt["email"]))
    if not org:
        return None
    return {
        "org_id": org,
        "tier": receipt["tier"],
        "bundle": receipt.get("bundle", ""),
        "status": "active",
        "event_type": receipt["event_type"],
        "event_id": receipt["event_id"],
        "customer_ref": receipt["payment_ref"],
        "checkout_id": receipt["payment_ref"],
        "payment_ref": receipt["payment_ref"],
        "paid_at": receipt["paid_at"],
    }


def decode_webhook_body(raw_body: bytes) -> dict[str, Any] | None:
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    try:
        payload = json.loads(text)
        return payload if isinstance(payload, dict) else None
    except json.JSONDecodeError:
        pass
    parsed = parse_qs(text, keep_blank_values=True)
    for key in ("payload", "body", "data"):
        raw = parsed.get(key, [""])[0]
        if not raw:
            continue
        try:
            candidate = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict):
            return candidate
    return None
