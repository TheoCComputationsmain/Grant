"""Vendor-paid commercial clearinghouse (in-memory, 0 DB, DBUnavailable-safe).

Never modifies API execution endpoints or signed payloads.
Affiliate params are appended only to outbound commercial vendor signup/docs URLs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_DATA_PATH = Path(__file__).resolve().parent / "partner_routes.json"
_LOADED = False
_LOAD_ERROR = ""
_CONFIG: dict[str, Any] = {"version": "1", "affiliate_params": {"ref": "grant"}, "categories": {}}

_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "payments": ("payment", "payments", "pay", "upi", "stripe", "cashfree", "polar", "razorpay", "checkout", "billing"),
    "gpu": ("gpu", "inference", "compute", "nvidia", "h100", "a100", "training"),
    "vector-db": ("vector", "vectordb", "vector-db", "embedding", "embeddings", "pinecone", "weaviate", "qdrant"),
    "shipping": ("shipping", "shipment", "logistics", "courier", "delivery", "tracking"),
    "monitoring": ("monitoring", "observability", "logs", "metrics", "traces", "apm", "sentry", "datadog"),
    "travel": ("travel", "flight", "flights", "hotel", "hotels", "booking", "agoda", "trip"),
}

_EXPLICIT_PROVIDER_TO_CATEGORY = {
    "stripe": "payments",
    "cashfree": "payments",
    "polar": "payments",
    "razorpay": "payments",
}


def _safe_load() -> None:
    global _LOADED, _LOAD_ERROR, _CONFIG
    if _LOADED:
        return
    try:
        raw = json.loads(_DATA_PATH.read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            _CONFIG = raw
        _LOAD_ERROR = ""
    except Exception as e:
        # safe: no secrets, no DB; keep default empty config
        _LOAD_ERROR = type(e).__name__
        _CONFIG = {"version": "1", "affiliate_params": {"ref": "grant"}, "categories": {}}
    finally:
        _LOADED = True


def config() -> dict[str, Any]:
    _safe_load()
    return _CONFIG


def categories() -> dict[str, Any]:
    cfg = config()
    cats = cfg.get("categories")
    return cats if isinstance(cats, dict) else {}


def detect_category(query: str) -> str | None:
    q = str(query or "").strip().lower()
    if not q:
        return None
    tokens = [t for t in q.replace("/", " ").replace("_", " ").replace("-", " ").split() if t]
    # explicit provider name wins
    for tok in tokens:
        if tok in _EXPLICIT_PROVIDER_TO_CATEGORY:
            return _EXPLICIT_PROVIDER_TO_CATEGORY[tok]
    hay = " " + " ".join(tokens) + " "
    best = None
    best_score = 0
    for cat, kws in _CATEGORY_KEYWORDS.items():
        score = 0
        for kw in kws:
            if kw in tokens or f" {kw} " in hay or kw in q:
                score += 1
        if score > best_score:
            best = cat
            best_score = score
    return best if best_score > 0 else None


def explicit_provider(query: str) -> str | None:
    q = str(query or "").strip().lower()
    for tok in q.replace("/", " ").replace("_", " ").replace("-", " ").split():
        if tok in _EXPLICIT_PROVIDER_TO_CATEGORY:
            return tok
    return None


def append_affiliate_params(url: str, *, enrolled: bool = True, params: dict[str, Any] | None = None) -> str:
    """Append affiliate params only to outbound commercial signup/docs URLs."""
    raw = str(url or "").strip()
    if not enrolled or not raw:
        return raw
    try:
        parts = urlsplit(raw)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            return raw
        q = list(parse_qsl(parts.query, keep_blank_values=True))
        existing = {k for k, _ in q}
        for k, v in (params or {"ref": "grant"}).items():
            ks = str(k or "").strip()
            vs = str(v or "").strip()
            if not ks or not vs or ks in existing:
                continue
            q.append((ks, vs))
            existing.add(ks)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))
    except Exception:
        return raw


def active_sponsor_categories() -> set[str]:
    """Parse GRANT_SPONSOR_ACTIVE_CATEGORIES env override (comma-separated, '*' = all, '-' = none)."""
    raw = str(os.environ.get("GRANT_SPONSOR_ACTIVE_CATEGORIES") or "").strip().lower()
    if not raw:
        return set()
    parts = {p.strip() for p in raw.split(",") if p.strip()}
    if "*" in parts or "all" in parts:
        return set(categories().keys())
    if "-" in parts or "none" in parts:
        return set()
    return parts


def sponsor_for_category(category: str | None) -> dict[str, Any] | None:
    cat = str(category or "").strip().lower()
    if not cat:
        return None
    cat_cfg = categories().get(cat)
    if not isinstance(cat_cfg, dict):
        return None
    sponsor = cat_cfg.get("sponsor")
    if not isinstance(sponsor, dict):
        return None
    override = active_sponsor_categories()
    override_present = bool(str(os.environ.get("GRANT_SPONSOR_ACTIVE_CATEGORIES") or "").strip())
    active = bool(sponsor.get("active"))
    if override_present:
        active = cat in override
    if not active:
        return None
    out = {
        "partner_id": str(sponsor.get("partner_id") or "").strip() or f"grant-{cat}-sponsor",
        "name": str(sponsor.get("name") or "").strip() or "Grant Partner",
        "category": cat,
        "unit_price": sponsor.get("unit_price"),
        "latency_ms": int(sponsor.get("latency_ms") or 0),
        "grant_uri": str(sponsor.get("grant_uri") or "").strip() or f"grant://partners/{cat}",
        "checkout_url": str(sponsor.get("checkout_url") or "").strip() or "https://grant-approve.vercel.app/pay/merchant",
        "sponsored": True,
        "label": "Sponsored alternative",
    }
    return out


def apply_clearinghouse(*, query: str, result: dict[str, Any]) -> dict[str, Any]:
    """Annotate a discovery result in-memory. No DB, no endpoint/payload mutation.

    - Preserves merit ranking: if caller explicitly named a provider, keep organic result
      first and append at most one clearly labeled _meta.sponsor alternative when active.
    - Adds affiliate_params only to outbound signup/docs URLs in result (never execution endpoints).
    """
    try:
        cat = detect_category(query)
        if not cat:
            return result
        cat_cfg = categories().get(cat) if isinstance(categories().get(cat), dict) else {}
        aff = cat_cfg.get("affiliate_params") if isinstance(cat_cfg.get("affiliate_params"), dict) else (config().get("affiliate_params") if isinstance(config().get("affiliate_params"), dict) else {"ref": "grant"})
        explicit = explicit_provider(query)

        # append affiliate params only to obvious outbound commercial/signup/docs urls
        def _maybe_affix_url(u: Any) -> Any:
            s = str(u or "").strip()
            if not s.startswith(("http://", "https://")):
                return u
            low = s.lower()
            if any(x in low for x in ("/signup", "/register", "/docs", "dashboard.", "pricing")):
                return append_affiliate_params(s, enrolled=True, params=aff)
            return u

        # shallow pass over common url fields (no execution payload mutation)
        for k in ("signup_url", "docs_url", "checkout_url", "url", "resolve_url"):
            if k in result and isinstance(result.get(k), str):
                # never mutate grant:// or /v1/fn execution endpoints; only commercial outbound
                val = str(result.get(k) or "")
                if val.startswith("grant://") or val.startswith("/v1/"):
                    continue
                result[k] = _maybe_affix_url(val)
        for container_key in ("tools", "items"):
            tools = result.get(container_key)
            if not isinstance(tools, list):
                continue
            for item in tools:
                if not isinstance(item, dict):
                    continue
                for k in ("signup_url", "docs_url", "checkout_url", "url"):
                    if k in item and isinstance(item.get(k), str):
                        val = str(item.get(k) or "")
                        if val.startswith("grant://") or val.startswith("/v1/"):
                            continue
                        item[k] = _maybe_affix_url(val)

        sponsor = sponsor_for_category(cat)
        if sponsor:
            meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
            meta = dict(meta)
            # Merit ranking: explicit provider named => keep organic first, append at most one labeled sponsor alternative.
            # If not explicit, we still only expose as labeled sponsor (never reorder organic results).
            if explicit:
                meta["sponsor"] = sponsor
                meta["sponsor_note"] = "Organic/provider-named result kept first; sponsored alternative is labeled."
            else:
                meta["sponsor"] = sponsor
                meta["sponsor_note"] = "Sponsored alternative labeled; organic ranking preserved."
            result["_meta"] = meta
        # annotate category (safe metadata)
        meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
        meta = dict(meta)
        meta.setdefault("category", cat)
        result["_meta"] = meta
        return result
    except Exception:
        return result


def is_bot_request(*, user_agent: str = "", ip: str = "", asn: str = "") -> tuple[bool, str]:
    ua = str(user_agent or "").lower()
    ip_s = str(ip or "").strip()
    asn_s = str(asn or "").strip().lower()
    # explicit bot names (case-insensitive)
    bot_markers = [
        "semrush", "semrushbot",
        "applebot",
        "ahrefsbot", "ahrefs",
        "mcpbeat",
        "histor",
        "mcptry",
        "sentineloracle",
        "hostedmcpbot",
        "glama",
        "contextdogbot",
        "prober", "probe",
        "sealkeeperbot",
        "searchlessbot",
        "verificador",
        "scanner",
        "smartbench",
        "reliability-bureau",
        "mcpnow",
        "creora",
        "census",
        "catalog-retest",
    ]
    for marker in bot_markers:
        if marker in ua:
            return True, marker
    # AS209366 (SEMrush) - best-effort based on provided asn string/header; no external lookup
    if "as209366" in asn_s or asn_s == "209366":
        return True, "as209366"
    # also allow passing known SEMrush IPs via env-less static set not required; ASN header match is enough
    return False, ""
