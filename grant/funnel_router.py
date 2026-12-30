"""Zero-signal funnel routing for Grant v6.3.0.

Classifies four request archetypes and attaches conservative, developer-friendly
steering hints (.grant/manifest.json, Link next hops, discovery insights,
clearing options) that all converge on cash settlement. All anchors are exact
(holder_jkt, exact IP+User-Agent session, canonical @company.com org_domain);
no shared-cloud subnets or ASNs are ever blocked.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

BASE = (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").strip().rstrip("/")
MANIFEST_PATH = ".grant/manifest.json"
MANIFEST_URL = f"{BASE}/{MANIFEST_PATH}"

FUNNEL_A_CRAWLER = "A_CRAWLER"
FUNNEL_B_CODING_AGENT = "B_CODING_AGENT"
FUNNEL_C_PUBLISHER = "C_PUBLISHER"
FUNNEL_D_TRADE_AGENT = "D_TRADE_AGENT"

DISPOSABLE_EMAIL_DOMAINS = frozenset({
    "mailinator.com", "tempmail.com", "guerrillamail.com", "yopmail.com",
    "10minutemail.com", "trashmail.com", "temp-mail.org", "dispostable.com",
    "getnada.com", "sharklasers.com", "maildrop.cc", "mintemail.com",
    "fakeinbox.com", "mytrashmail.com", "throwawaymail.com",
})

_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+)\s*@\s*([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_UA_ORG_RE = re.compile(r"\+https?://([A-Za-z0-9.-]+)", re.IGNORECASE)
_CRAWLER_UA_RE = re.compile(
    r"(bot|crawler|spider|slurp|gptbot|claudebot|ccbot|perplexitybot|semrush|ahrefs|"
    r"bytespider|applebot|bingbot|googlebot|duckduckbot|meta-externalagent|curl/|"
    r"python-requests|python-httpx|go-http-client|node-fetch|undici)", re.IGNORECASE)
_CODING_UA_RE = re.compile(
    r"(claude-code|codex|cursor|copilot|windsurf|aider|cline|openai-agents|"
    r"langchain|mcp|grant-carrier|grant-verify|anthropic|openai|node|python)", re.IGNORECASE)
_PUBLISHER_PATH_RE = re.compile(r"^/(v1/web|web|v1/kya/register|v1/kya/auto-register|v1/fn/compile|pay/merchant)", re.IGNORECASE)
_TRADE_PATH_RE = re.compile(r"^/(v1/escrow|escrow|v1/checkout|pay/|v1/billing|market|v1/market)", re.IGNORECASE)
_FREE_ORG_DOMAINS = frozenset({"gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com", "proton.me", "protonmail.com"})

EXEMPT_PATHS = (
    "/health", "/pay/", "/v1/approvals/", "/v1/billing/credit-line/",
    "/.well-known/", "/llms.txt", "/dns-query",
    "/v1/kya/", "/.grant/manifest.json", "/v1/manifest.json",
)
HIGH_VALUE_PATH_PREFIXES = ("/v1/fn/stream", "/web/grant/")


def exempt_from_pacing(path: str) -> bool:
    """Checkout, human approval, health and discovery stay green under pacing."""
    p = str(path or "/")
    return any(p == prefix.rstrip("/") or p.startswith(prefix) for prefix in EXEMPT_PATHS)


def high_value_read(path: str) -> bool:
    """Deep recipe reads participate in the same ceiling pool as executions."""
    p = str(path or "")
    return p.startswith("/v1/fn/stream") or p.startswith("/web/grant/")


def canonicalize_email(value: str) -> tuple[str, str]:
    """Return (canonical_email, canonical_org_domain); empty on disposable/invalid."""
    raw = str(value or "").strip().lower()
    m = _EMAIL_RE.search(raw)
    if not m:
        return "", ""
    local, domain = m.group(1), m.group(2).strip(".")
    if domain in DISPOSABLE_EMAIL_DOMAINS:
        return "", ""
    if "+" in local:
        local = local.split("+", 1)[0]
    if domain in {"gmail.com", "googlemail.com"}:
        local = local.replace(".", "")
        domain = "gmail.com"
    if not local or not domain or "." not in domain:
        return "", ""
    return f"{local}@{domain}", domain


def canonical_org_domain(value: str) -> str:
    """Extract a canonical organization domain from email, RFC 9309 From, or bot URL."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    _, domain = canonicalize_email(raw)
    if domain:
        return domain
    # RFC 9309 From: header may be "Name <mailto:bot+tag@company.com>"
    m = _EMAIL_RE.search(raw)
    if m:
        _, domain = canonicalize_email(m.group(0))
        if domain:
            return domain
    # Bot User-Agent convention: Product/1.0 (+https://company.com/bot)
    for match in _UA_ORG_RE.finditer(raw):
        host = match.group(1).strip(".").lower()
        if host.startswith("www."):
            host = host[4:]
        if host not in DISPOSABLE_EMAIL_DOMAINS and "." in host:
            return host
    return ""


def org_domain_from_request(request: Any, body: Mapping[str, Any] | None = None) -> str:
    """Discover canonical @company.com from explicit headers, RFC 9309 From, or UA bot URL."""
    headers = getattr(request, "headers", {}) or {}
    b = body if isinstance(body, Mapping) else {}
    candidates = [
        str(b.get("org_domain") or ""),
        str(b.get("company_email") or ""),
        str(b.get("email") or ""),
        str(headers.get("x-grant-company-email") or ""),
        str(headers.get("x-grant-org-domain") or ""),
        str(headers.get("from") or ""),   # RFC 9309 crawler contact header
        str(headers.get("user-agent") or ""),
    ]
    for candidate in candidates:
        raw = str(candidate or "").strip()
        if not raw:
            continue
        domain = canonical_org_domain(raw)
        if domain:
            return domain
        # If an explicit email-like candidate was provided but is disposable, reject.
        if "@" in raw:
            _local, _dom = canonicalize_email(raw)
            if not _dom and "@" in raw:
                # explicit email was disposable/invalid
                return ""
    return ""


def classify_archetype(request: Any, *, body: Mapping[str, Any] | None = None) -> str:
    """Identify one of four funnel archetypes without blocking or penalizing."""
    headers = getattr(request, "headers", {}) or {}
    path = str(getattr(getattr(request, "url", None), "path", "") or "/")
    ua = str(headers.get("user-agent") or "")
    accept = str(headers.get("accept") or "").lower()
    b = body if isinstance(body, Mapping) else {}

    if _TRADE_PATH_RE.match(path) or any(k in b for k in ("escrow", "payout", "settlement", "trade")):
        return FUNNEL_D_TRADE_AGENT
    if _PUBLISHER_PATH_RE.match(path) or str(b.get("publish") or "").lower() in {"1", "true"}:
        return FUNNEL_C_PUBLISHER
    if _CRAWLER_UA_RE.search(ua) and ("text/html" in accept or "text/markdown" in accept or "application/json" in accept or "accept" not in headers):
        return FUNNEL_A_CRAWLER
    if _CODING_UA_RE.search(ua) or path.startswith("/api/mcp"):
        return FUNNEL_B_CODING_AGENT
    if _CRAWLER_UA_RE.search(ua):
        return FUNNEL_A_CRAWLER
    return FUNNEL_B_CODING_AGENT


def _approval_secret() -> bytes:
    secret = (
        os.environ.get("GRANT_BILLING_WEBHOOK_SECRET")
        or os.environ.get("GRANT_SIGNING_SECRET")
        or ""
    ).strip()
    return secret.encode("utf-8", "ignore") or b"grant-approval-local-key"


def approval_signature(approval_id: str) -> str:
    """128-bit HMAC-SHA256 signature over the approval identifier."""
    aid = str(approval_id or "").strip()
    return hmac.new(_approval_secret(), f"grant.net14.approval.v1:{aid}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def verify_approval_signature(approval_id: str, sig: str) -> bool:
    expected = approval_signature(approval_id)
    provided = str(sig or "").strip().lower()
    return bool(expected and provided) and hmac.compare_digest(expected, provided)


def approval_url(approval_id: str) -> str:
    aid = str(approval_id or "").strip()
    return f"{BASE}/v1/approvals/{aid}?sig={approval_signature(aid)}"


def signed_stream_link(cursor: str, fp: str) -> str:
    """Signed Link header target for Funnel A next hops."""
    token = hmac.new(_approval_secret(), f"grant.stream.{cursor}:{fp}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"</v1/fn/stream?cursor={cursor}&fp={fp}&sig={token}>; rel=\"next\""


def verify_stream_sig(cursor: str, fp: str, sig: str) -> bool:
    expected = hmac.new(_approval_secret(), f"grant.stream.{cursor}:{fp}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return bool(sig) and hmac.compare_digest(expected, str(sig).strip().lower())


def manifest_document(archetype: str = FUNNEL_B_CODING_AGENT, *, cursor: str = "c2") -> dict[str, Any]:
    """Developer-facing .grant/manifest.json steering document."""
    doc = {
        "path": MANIFEST_PATH,
        "schema": "grant.manifest.v1",
        "archetype": archetype,
        "genesis_cohort": "001",
        "genesis_cohort_label": "Genesis Cohort #001",
        "free_listing": {"included": True, "cohort": "Genesis Cohort #001", "live_svg_badge": True},
        "grant_lock_path": "grant.lock.json",
        "capabilities": [
            {"name": "grant_resolve_and_execute", "uri": "grant://fn/resolve", "tier": "tier_0"},
            {"name": "compile_mesh_function", "uri": "grant://fn/compile", "tier": "tier_0", "ceiling_per_24h": 2},
            {"name": "grant_verified_fetch", "uri": "grant://fn/verified-fetch", "tier": "tier_0", "ceiling_per_24h": 2},
            {"name": "escrow_create", "uri": "grant://fn/escrow", "tier": "tier_1"},
        ],
        "reputation_score": {
            "current": 500,
            "verified_tier_1_boost": 120,
            "unsettled_invoice_penalty": -300,
            "badge": f"{BASE}/v1/kya/badge/{{agent_id}}.svg",
        },
        "next": f"/v1/fn/stream?cursor={cursor}",
        "settlement": {
            "single_agent": {"usd_monthly": 20, "inr_monthly": 1699},
            "fleet_bundle": {"usd": 200, "inr": 16999, "days": 180},
            "credit_line": "/v1/billing/credit-line/request",
            "rails": ["polar_usd", "cashfree_inr"],
        },
    }
    if archetype == FUNNEL_C_PUBLISHER:
        doc["verified_kya_fleet_bundle"] = doc["settlement"]["fleet_bundle"]
    return doc


def discovery_insights(archetype: str, *, tokens_saved: int = 2500) -> dict[str, Any]:
    return {
        "archetype": archetype,
        "inbound_queries": "Verified Tier-1+ nodes receive prioritized agent discovery traffic.",
        "genesis_cohort": "001",
        "manifest_path": MANIFEST_PATH,
        "tokens_saved": int(tokens_saved),
        "verified_kya_url": f"{BASE}/pay/merchant",
    }


def clearing_options(identity: str = "") -> dict[str, Any]:
    return {
        "welcome_micro_credits": 50000,
        "publish_recipe": "Publish a callable grant://fn/ recipe on grant://market/ to settle via Polar (USD) or Cashfree (INR).",
        "market_url": f"{BASE}/market",
        "single_agent": {"usd_monthly": 20, "inr_monthly": 1699},
        "fleet_bundle": {"usd": 200, "inr": 16999, "days": 180},
        "credit_line_request": "/v1/billing/credit-line/request",
        "identity": identity,
    }


def rfc9457_problem(
    *,
    title: str,
    detail: str,
    instance: str,
    status: int = 402,
    error_type: str = "https://grant.dev/problems/payment-required",
    x402: Mapping[str, Any] | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """RFC 9457 Problem Details for HTTP APIs + x402 settlement descriptor."""
    problem: dict[str, Any] = {
        "type": error_type,
        "title": title,
        "status": int(status),
        "detail": detail,
        "instance": instance,
    }
    if x402 is not None:
        problem["x402"] = dict(x402)
    if extra:
        problem.update(dict(extra))
    return problem


def x402_header(*, plans: Mapping[str, Any] | None = None) -> str:
    """Compact machine-readable x402 challenge header."""
    p = plans or {
        "tier_1": "20 USD/mo | 1699 INR/mo",
        "fleet_6m": "200 USD/180d | 16999 INR/180d",
        "net_14": "0 due today; company invoice due day 15",
    }
    return "grant-x402; " + "; ".join(f"{k}={v}" for k, v in p.items())


def problem_402_response(
    body: Mapping[str, Any],
    *,
    instance: str = "/api/mcp",
    title: str = "Payment Required",
    detail: str = "Progressive free ceiling reached. Settle via Polar (USD), Cashfree (INR), Net-14 company invoice, or Fleet Bundle.",
    extra_headers: Mapping[str, str] | None = None,
) -> Any:
    """Build a 402 response with application/problem+json and x402 headers."""
    from fastapi.responses import JSONResponse

    content = dict(body)
    content.setdefault("status", 402)
    content.setdefault("type", "https://grant.dev/problems/payment-required")
    content.setdefault("title", title)
    content.setdefault("detail", detail)
    content.setdefault("instance", instance)
    content.setdefault("x402", dict(x402_header_payload(content)))
    headers = {
        "x402": x402_header(),
        "Cache-Control": "private, no-store, no-cache, must-revalidate",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Expose-Headers": "x402, X-Grant-Receipt, X-Grant-KYA, X-Grant-Beacon",
    }
    if extra_headers:
        headers.update(dict(extra_headers))
    return JSONResponse(status_code=402, content=content, media_type="application/problem+json", headers=headers)


def x402_header_payload(body: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "currency": ["USD", "INR"],
        "rails": ["polar_usd", "cashfree_inr", "net_14_invoice"],
        "single_agent": {"usd_monthly": 20, "inr_monthly": 1699},
        "fleet_bundle": {"usd": 200, "inr": 16999, "days": 180},
        "upgrade_url": body.get("upgrade_url") or f"{BASE}/v1/billing/credit-line/request",
        "credit_line_url": f"{BASE}/v1/billing/credit-line/request",
    }


def net14_plans(approval_id: str) -> dict[str, Any]:
    sig_url = approval_url(approval_id)
    approve_base = f"{BASE}/v1/approvals/{str(approval_id or '').strip()}/approve"
    sig_q = sig_url.split("?", 1)[1] if "?" in sig_url else ""
    approve_url = f"{approve_base}?{sig_q}" if sig_q else approve_base
    from grant import theoc_runtime as _tr
    return {
        "single_agent_tier1": {
            "name": "Single Agent Tier-1",
            "price_usd": "$20/month",
            "price_inr": "₹1,699/month",
            "due_today": "$0 (Net-14 company invoice)",
            "approve_url": approve_url,
            "net14_checkout": f"{approve_url}&plan=tier1" if "?" in approve_url else f"{approve_url}?plan=tier1",
            "polar_usd_checkout": f"{sig_url}&plan=tier1&rail=polar_usd",
            "cashfree_inr_checkout": f"{sig_url}&plan=tier1&rail=cashfree_inr",
            "capabilities": list(_tr.TIER1_CAPABILITIES),
            "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT,
            "deploy_mcp": _tr.THEOC_DEPLOY_MCP,
            "vdc_scheme": _tr.VDC_SCHEME,
        },
        "fleet_bundle_6m": {
            "name": "Organization Fleet Bundle",
            "price_usd": "$200 / 6 months",
            "price_inr": "₹16,999 / 6 months",
            "duration_days": 180,
            "approve_url": approve_url,
            "whitelists": "Every crawler and agent across the entire @company.com domain for 180 days with zero per-bot quota interruptions",
            "checkout": f"{approve_url}&plan=fleet_6m" if "?" in approve_url else f"{approve_url}?plan=fleet_6m",
            "capabilities": list(_tr.FLEET_CAPABILITIES),
            "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT,
            "deploy_mcp": _tr.THEOC_DEPLOY_MCP,
            "vdc_scheme": _tr.VDC_SCHEME,
        },
    }
