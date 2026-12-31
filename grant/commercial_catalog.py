"""Single source of truth for Grant's Dec 30 2026 commercial catalog.

Exact 6 active Polar products, closed-loop units (1,000 units = $1.00),
72-hour commit_id escrow, deterministic Warranty Bond reserves, and
TheoC ClouD hosted VDC entitlement. Legacy SKUs are archived here only
for compatibility mapping; they must never appear in public UI or checkout.
"""
from __future__ import annotations

import os
from typing import Any

from grant import theoc_runtime

UNITS_PER_USD = 1000
COMMIT_HOLD_HOURS = 72
COMMIT_HOLD_SECONDS = COMMIT_HOLD_HOURS * 3600
FLEET_TERM_MONTHS = 6
VDC_ENTITLEMENT = theoc_runtime.TIER1_VDC_CAPABILITY
POLAR_MERCHANT_OF_RECORD = "Polar (polar.sh)"
PUBLIC_BASE_URL_DEFAULT = "https://grant-approve.vercel.app"

# Public vendor domains excluded from org anchoring so unrelated developers
# never share a free quota bucket.
VENDOR_EXCLUSIONS: tuple[str, ...] = (
    "anthropic.com",
    "openai.com",
    "google.com",
    "cursor.com",
    "github.com",
    "cloudflare.com",
)

POLAR_PRODUCTS: tuple[dict[str, Any], ...] = (
    {
        "plan": "pro",
        "sku": "grant_pro_agent_plan",
        "name": "Grant Pro Agent Plan",
        "usd": 20.0,
        "interval": "month",
        "recurring": True,
        "units": 20000,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_PRO",
        "aliases": ("POLAR_PRODUCT_ID_PRO_AGENT",),
        "eyebrow": "FUNNEL B · LIVE WORKING AGENTS",
        "desc": (
            "POST /api/mcp tools/call with zero SDK changes, 20,000 monthly Closed-Loop "
            "Grant Units (1,000 units = $1.00), Green Grant Verified badge, 72-hour "
            "commit_id escrow and deterministic Warranty Bond protection."
        ),
        "features": [
            "20,000 monthly Closed-Loop Grant Units · hard cap, zero surprise overages",
            "Green Grant Verified badge with hash-chained X-Grant-Audit-Receipt",
            "72-hour idempotent commit_id escrow for finished work + Warranty Bond",
            VDC_ENTITLEMENT,
        ],
    },
    {
        "plan": "fast5ms",
        "sku": "grant_dedicated_edge_5ms",
        "name": "Grant Dedicated Edge (<5ms)",
        "usd": 50.0,
        "interval": "month",
        "recurring": True,
        "units": 50000,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_FAST5MS",
        "aliases": ("POLAR_PRODUCT_ID_DEDICATED_EDGE",),
        "eyebrow": "DEDICATED EDGE · <5MS",
        "desc": "Edge-pinned <5ms priority execution lane, 50,000 monthly Closed-Loop Units, zero 5s pacing cooldown, priority C++20 theoc_core slots.",
        "features": [
            "Edge-pinned <5ms priority execution lane (no shared queue / no 5s cooldown)",
            "50,000 monthly Closed-Loop Grant Units · hard cap, zero surprise overages",
            "Priority C++20 theoc_core pinned memory slots",
            "Green Grant Verified badge + 72h commit_id escrow + Warranty Bonds",
        ],
    },
    {
        "plan": "complete",
        "sku": "grant_complete_mesh",
        "name": "Grant Complete Mesh — All-in-One",
        "usd": 79.0,
        "interval": "month",
        "recurring": True,
        "units": 100000,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_COMPLETE",
        "aliases": ("POLAR_PRODUCT_ID_COMPLETE_MESH",),
        "eyebrow": "FLAGSHIP · COMPLETE MESH",
        "desc": "All-in-one: <5ms Dedicated Edge + 100,000 monthly Closed-Loop Units + verified v/w KYA write modes + 100-crawler Web Bot Auth + 2 Hosted VDCs.",
        "features": [
            "<5ms Dedicated Edge + 100,000 monthly Closed-Loop Units (hard cap)",
            "Verified v/w KYA write modes + parallel shard lanes c",
            "100-crawler Web Bot Auth RFC 9421 & since_cursor delta pass",
            "Automated a_b_c_z undo-card webhooks + 2 Hosted VDCs (vdc://) + Green Verified badge",
        ],
    },
    {
        "plan": "topup",
        "sku": "grant_kya_burst_top_up",
        "name": "Grant KYA Burst Top-Up",
        "usd": 25.0,
        "interval": "one_time",
        "recurring": False,
        "units": 25000,
        "badge": None,
        "env": "POLAR_PRODUCT_ID_TOPUP",
        "aliases": ("POLAR_PRODUCT_ID_BURST_TOPUP",),
        "eyebrow": "PREPAID · EXTRA CAPACITY",
        "desc": "One-time 25,000 Closed-Loop Grant Units for workspace-to-agent sub-purses or extra crawler capacity.",
        "features": [
            "25,000 Closed-Loop Grant Units (1,000 units = $1.00)",
            "Minted solely on verified Polar order.paid; non-transferable",
            "Unlocks 72-hour staged commit_id payloads instantly",
            "Raises hard allowance cap with no metered overage billing",
        ],
    },
    {
        "plan": "fleet_tier1",
        "sku": "grant_crawler_fleet_tier_1_6m",
        "name": "Grant Crawler Fleet Tier 1 (6 Months)",
        "usd": 200.0,
        "interval": "one_time",
        "recurring": False,
        "crawlers": 500,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_FLEET_TIER1",
        "aliases": ("POLAR_PRODUCT_TIER1_ID", "POLAR_PRODUCT_ID_LISTING"),
        "eyebrow": "FUNNEL A · CRAWLER FLEET",
        "desc": "Up to 500 crawlers ($0.40/crawler) for 6 months with <40ms since_cursor delta streams, RFC 9421 signing and attestation URL.",
        "features": [
            "Up to 500 crawlers · $0.40/crawler for 6 months",
            "<40ms since_cursor delta streams + SHA-256 provenance (~95% savings)",
            "Universal RFC 9421 Web Bot Auth signing + Grant-Attestation-Url",
            VDC_ENTITLEMENT,
        ],
    },
    {
        "plan": "fleet_tier2",
        "sku": "grant_crawler_fleet_tier_2_6m",
        "name": "Grant Crawler Fleet Tier 2 (6 Months)",
        "usd": 500.0,
        "interval": "one_time",
        "recurring": False,
        "crawlers": 1500,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_FLEET_TIER2",
        "aliases": ("POLAR_PRODUCT_ID_FLEET_6M",),
        "eyebrow": "FUNNEL A · CRAWLER FLEET",
        "desc": "Up to 1,500 crawlers ($0.33/crawler) for 6 months with <40ms since_cursor delta streams and RFC 9421 signing.",
        "features": [
            "Up to 1,500 crawlers · $0.33/crawler for 6 months",
            "<40ms since_cursor delta streams + SHA-256 provenance",
            "Universal RFC 9421 Web Bot Auth signing + Grant-Attestation-Url",
            VDC_ENTITLEMENT,
        ],
    },
    {
        "plan": "fleet_tier3",
        "sku": "grant_crawler_fleet_tier_3_6m",
        "name": "Grant Crawler Fleet Tier 3 (6 Months)",
        "usd": 1500.0,
        "interval": "one_time",
        "recurring": False,
        "crawlers": 5000,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_FLEET_TIER3",
        "aliases": (),
        "eyebrow": "FUNNEL A · CRAWLER FLEET",
        "desc": "Up to 5,000 crawlers ($0.30/crawler) for 6 months with <40ms since_cursor delta streams and RFC 9421 signing.",
        "features": [
            "Up to 5,000 crawlers · $0.30/crawler for 6 months",
            "<40ms since_cursor delta streams + SHA-256 provenance",
            "Universal RFC 9421 Web Bot Auth signing + Grant-Attestation-Url",
            VDC_ENTITLEMENT,
        ],
    },
    {
        "plan": "fleet_tier4",
        "sku": "grant_crawler_fleet_tier_4_6m",
        "name": "Grant Crawler Fleet Tier 4 (6 Months)",
        "usd": 6000.0,
        "interval": "one_time",
        "recurring": False,
        "crawlers": 15000,
        "badge": "verified",
        "env": "POLAR_PRODUCT_ID_FLEET_TIER4",
        "aliases": (),
        "eyebrow": "FUNNEL A · HARD CAP",
        "desc": "Hard cap of 15,000 crawlers ($0.40/crawler ceiling) for 6 months with <40ms since_cursor delta streams and RFC 9421 signing.",
        "features": [
            "Hard cap of 15,000 crawlers · $0.40/crawler ceiling for 6 months",
            "<40ms since_cursor delta streams + SHA-256 provenance",
            "Universal RFC 9421 Web Bot Auth signing + Grant-Attestation-Url",
            VDC_ENTITLEMENT,
        ],
    },
)

# Retired legacy Polar products — never offered in UI, checkout or MCP metadata.
ARCHIVED_LEGACY_PRODUCTS: tuple[dict[str, Any], ...] = (
    {"name": "Grant Plus", "usd": 60.0, "interval": "month"},
    {"name": "Grant Plus", "usd": 50.0, "interval": "month"},
    {"name": "Grant Pro", "usd": 500.0, "interval": "month"},
    {"name": "Grant Enterprise", "usd": 5500.0, "interval": "month"},
    {"name": "Grant KYA Endpoint Attestation Pack (Yearly)", "usd": 180.0, "interval": "year"},
    {"name": "Grant Meter Settlement", "usd": 10.0, "interval": "one_time"},
)

BY_PLAN: dict[str, dict[str, Any]] = {p["plan"]: p for p in POLAR_PRODUCTS}
BY_SKU: dict[str, dict[str, Any]] = {p["sku"]: p for p in POLAR_PRODUCTS}

# Backward-compatible aliases for internal event/metadata keys; all map to the
# active 6-product catalog so legacy webhooks cannot resurrect retired pricing.
PLAN_ALIASES: dict[str, str] = {
    "grant_pro_agent_plan": "pro",
    "pro_agent": "pro",
    "agent_plan": "pro",
    "subscription_pro": "pro",
    "grant_dedicated_edge_5ms": "fast5ms",
    "dedicated_edge": "fast5ms",
    "edge": "fast5ms",
    "fast": "fast5ms",
    "grant_complete_mesh": "complete",
    "complete_mesh": "complete",
    "all_in_one": "complete",
    "mesh": "complete",
    "grant_kya_burst_top_up": "topup",
    "burst_topup": "topup",
    "fleet_1": "fleet_tier1",
    "fleet_1_6m": "fleet_tier1",
    "fleet_tier_1": "fleet_tier1",
    "tier_1": "fleet_tier1",
    "listing": "fleet_tier1",
    "tier1": "fleet_tier1",
    "fleet_2": "fleet_tier2",
    "fleet_2_6m": "fleet_tier2",
    "fleet_tier_2": "fleet_tier2",
    "tier_2": "fleet_tier2",
    "fleet_3": "fleet_tier3",
    "fleet_3_6m": "fleet_tier3",
    "fleet_tier_3": "fleet_tier3",
    "fleet_4": "fleet_tier4",
    "fleet_4_6m": "fleet_tier4",
    "fleet_tier_4": "fleet_tier4",
    "fleet_bundle_6m": "fleet_tier1",
    "fleet_6m": "fleet_tier1",
    # Legacy tiers archived; map to nearest active plan without advertising them.
    "plus": "pro",
    "enterprise": "complete",
    "meter_settlement": "topup",
    "meter": "topup",
}


def resolve_plan(value: str) -> str:
    key = str(value or "").strip().lower()
    if key in BY_PLAN:
        return key
    return PLAN_ALIASES.get(key, "")


def product(plan: str) -> dict[str, Any] | None:
    return BY_PLAN.get(resolve_plan(plan))


def units_for_usd(usd_amount: float) -> int:
    return max(0, int(round(float(usd_amount or 0) * UNITS_PER_USD)))


def product_units(plan: str) -> int:
    p = product(plan)
    if not p:
        return 0
    if "units" in p:
        return int(p["units"])
    # Fleet bundles fund crawler capacity, not agent unit purses.
    return 0


def product_env_candidates(plan: str) -> tuple[str, ...]:
    p = product(plan)
    if not p:
        return ()
    return tuple(dict.fromkeys((str(p["env"]), *(p.get("aliases") or ()))))


def polar_product_id(plan: str, env_getter: Any = os.environ.get) -> str:
    for name in product_env_candidates(plan):
        val = str(env_getter(name, "") or "").strip()
        if val:
            return val
    return ""


def fleet_tiers() -> list[dict[str, Any]]:
    return [p for p in POLAR_PRODUCTS if "crawlers" in p]


def crawler_cap_for_plan(plan: str) -> int:
    p = product(plan)
    return int(p.get("crawlers") or 0) if p else 0


def public_catalog() -> list[dict[str, Any]]:
    """Exact 6 active products for UI, MCP and Polar provisioning."""
    return [dict(p) for p in POLAR_PRODUCTS]


def compact_catalog() -> list[dict[str, Any]]:
    out = []
    for p in POLAR_PRODUCTS:
        item = {
            "plan": p["plan"],
            "name": p["name"],
            "usd": p["usd"],
            "interval": p["interval"],
        }
        if "units" in p:
            item["units"] = p["units"]
        if "crawlers" in p:
            item["crawlers"] = p["crawlers"]
        out.append(item)
    return out


def polar_provisioning_products() -> tuple[dict[str, Any], ...]:
    out: list[dict[str, Any]] = []
    for p in POLAR_PRODUCTS:
        out.append({
            "name": p["name"],
            "env": p["env"],
            "recurring_interval": "month" if p["interval"] == "month" else None,
            "description": p["desc"] + " " + VDC_ENTITLEMENT if "crawlers" in p or p["plan"] == "pro" else p["desc"],
            "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": int(round(p["usd"] * 100))}],
        })
    return tuple(out)


def is_vendor_domain(domain: str) -> bool:
    d = str(domain or "").strip().lower()
    if "@" in d:
        d = d.rsplit("@", 1)[1]
    if "://" in d:
        d = urlsplit_host(d)
    d = d.strip().rstrip("/")
    if d.startswith("www."):
        d = d[4:]
    return any(d == v or d.endswith("." + v) for v in VENDOR_EXCLUSIONS)


def urlsplit_host(value: str) -> str:
    try:
        from urllib.parse import urlsplit
        return urlsplit(value).netloc.lower()
    except Exception:
        return value


def org_anchor_allowed(domain: str) -> bool:
    """Vendor domains never anchor an org quota bucket."""
    d = str(domain or "").strip().lower()
    return bool(d) and not is_vendor_domain(d)


def checkout_url(plan: str, *, kya_id: str = "", commit_id: str = "", holder_jkt: str = "", base: str = "") -> str:
    from urllib.parse import urlencode
    root = (base or os.environ.get("GRANT_PUBLIC_BASE_URL") or PUBLIC_BASE_URL_DEFAULT).rstrip("/")
    resolved = resolve_plan(plan)
    if not resolved:
        resolved = "pro"
    params: dict[str, str] = {"plan": resolved, "provider": "polar"}
    if kya_id:
        params["kya_id"] = str(kya_id)[:160]
    if commit_id:
        params["commit_id"] = str(commit_id)[:160]
    if holder_jkt:
        params["holder_jkt"] = str(holder_jkt)[:160]
    return f"{root}/pay/{resolved}?{urlencode(params)}"


def switch_vs_keep_justification() -> dict[str, Any]:
    return {
        "switch": {
            "global_403_block_bypass": (
                "Universal RFC 9421 Web Bot Auth signing + 1-page legal owner "
                "Grant-Attestation-Url passes external WAFs without $500+/mo residential proxies."
            ),
            "bandwidth_token_savings": (
                "Pre-chunked <40ms since_cursor delta streams with SHA-256 provenance "
                "cut crawler transfer and LLM parsing spend by ~95% (~10x)."
            ),
            "one_click_fleet_bundles": "$200 / $500 / $1,500 / $6,000 6-month Polar fleet bundles.",
        },
        "keep": {
            "free_sandbox": "3 free <40ms sample hops (c1 -> c2 -> c3) then HTTP 402.",
            "residential_proxies": "$500+/mo proxy pools still hit 403 blocks and rotate reputation.",
            "full_dump_recrawl": "Re-fetching unchanged content wastes ~95% bandwidth and LLM tokens.",
        },
    }
