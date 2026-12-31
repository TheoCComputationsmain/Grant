"""Millisecond-0 Unified Two-Lane Front-Door Tunnel for Grant.

Every incoming packet is classified into one of two automatic lanes:
  Lane 1 / Funnel A  — crawlers, indexers & discovery (sub-40ms)
    Track A1: MCP directory indexers, fast pass-through (registry distribution)
    Track A2: scrapers / RAG / AI crawlers, 3 free sample hops then HTTP 402
  Lane 2 / Funnel B  — live working agents on POST /api/mcp tools/call
    Steps 1-2 lock-in, Step 3-4 attestation, Step 5 72h commit_id escrow +
    Warranty Bond, Step 6 silent routine calls + terminal 402 Polar checkout.

All durable state lives in Grant's SQLite WAL (grant.db / data/grant_production.db)
via grant.db.connection(). Closed-Loop Units are minted solely on verified Polar
order.paid webhooks, hard-capped at 100% allowance + $25 prepaid top-ups.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any

from grant import commercial_catalog as cc
from grant import db as dbmod

FREE_A2_HOPS = 3
A2_HOP_WINDOW_SECONDS = 3600
PROBLEM_MEDIA_TYPE = "application/problem+json"
PRIVATE_NO_STORE = "private, no-store, no-cache, must-revalidate"
TUNNEL_PATH_PREFIXES = ("/v1/fn/stream", "/web/grant/", "/pay/")
MCP_PATHS = frozenset({"/api/mcp", "/api/mcp-backend"})

A1_DIRECTORY_INDEXERS = ("hostedmcpbot", "mcpbeat", "histor", "glama")
SEARCH_INDEXERS = ("googlebot", "bingbot", "yandexbot", "baiduspider", "duckduckbot", "slurp", "applebot")
AI_CRAWLERS = (
    "gptbot", "claudebot", "anthropic-ai", "ccbot", "perplexitybot", "cohere-ai",
    "bytespider", "amazonbot", "oai-searchbot", "chatgpt-user", "meta-externalagent",
    "scrapy", "python-requests", "httpx", "curl", "wget", "go-http-client",
)
CRAWLER_SIGNALS = ("bot", "crawler", "spider", "scraper", "rag", "indexer", "fetcher")
BROWSER_SIGNALS = ("mozilla/5.0", "chrome/", "firefox/", "safari/", "edg/")

_MANIFEST_FILES = (".grant/manifest.json", "grant.lock.json")


# --------------------------------------------------------------------------- #
# Durable SQLite WAL schema
# --------------------------------------------------------------------------- #

_TUNNEL_DDL = (
    """CREATE TABLE IF NOT EXISTS grant_front_door_hops (
        hop_key TEXT PRIMARY KEY,
        identity TEXT NOT NULL,
        hop_no INTEGER NOT NULL,
        path TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS grant_commit_escrow (
        commit_id TEXT PRIMARY KEY,
        kya_id TEXT NOT NULL,
        holder_jkt TEXT NOT NULL DEFAULT '',
        tool_name TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL,
        units_required INTEGER NOT NULL DEFAULT 0,
        warranty_bond_units INTEGER NOT NULL DEFAULT 0,
        tokens_saved INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'staged',
        attestation_url TEXT NOT NULL DEFAULT '',
        checkout_url TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        released_at INTEGER,
        release_event_id TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS grant_closed_loop_units (
        kya_id TEXT PRIMARY KEY,
        balance_units INTEGER NOT NULL DEFAULT 0,
        reserved_units INTEGER NOT NULL DEFAULT 0,
        hard_cap_units INTEGER NOT NULL DEFAULT 0,
        lifetime_minted_units INTEGER NOT NULL DEFAULT 0,
        clean_streak INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS grant_unit_mint_ledger (
        event_id TEXT PRIMARY KEY,
        kya_id TEXT NOT NULL,
        plan TEXT NOT NULL,
        units_minted INTEGER NOT NULL,
        amount_cents INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS grant_audit_chain (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        identity TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS grant_badge_revocations (
        kya_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        evidence TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    )""",
    """CREATE INDEX IF NOT EXISTS idx_grant_commit_kya ON grant_commit_escrow(kya_id, status)""",
    """CREATE INDEX IF NOT EXISTS idx_grant_audit_identity ON grant_audit_chain(identity, seq)""",
)

_DDL_DONE = False


def _db() -> Any:
    return dbmod.connection()


def ensure_schema() -> None:
    global _DDL_DONE
    if _DDL_DONE:
        return
    try:
        with _db() as conn:
            for stmt in _TUNNEL_DDL:
                try:
                    conn.execute(stmt)
                except Exception:
                    pass
            try:
                conn.commit()
            except Exception:
                pass
        _DDL_DONE = True
    except Exception:
        # Fail-open on database outage; tunnel degrades to in-memory behavior.
        pass


def _now() -> int:
    return int(time.time())


def _public_base() -> str:
    return str(os.environ.get("GRANT_PUBLIC_BASE_URL") or cc.PUBLIC_BASE_URL_DEFAULT).rstrip("/")


def _ua(request: Any) -> str:
    try:
        return str(request.headers.get("user-agent") or "")
    except Exception:
        return ""


def is_search_indexer(user_agent: str) -> bool:
    ua = str(user_agent or "").lower()
    return any(tok in ua for tok in SEARCH_INDEXERS)


def is_a1_directory_indexer(user_agent: str) -> bool:
    ua = str(user_agent or "").lower()
    return any(tok in ua for tok in A1_DIRECTORY_INDEXERS)


def is_human_browser(request: Any) -> bool:
    ua = _ua(request).lower()
    if not ua or is_search_indexer(ua) or is_a1_directory_indexer(ua):
        return False
    if any(tok in ua for tok in CRAWLER_SIGNALS) or any(tok in ua for tok in AI_CRAWLERS):
        return False
    if not any(tok in ua for tok in BROWSER_SIGNALS):
        return False
    accept = str(request.headers.get("accept") or "").lower()
    return "text/html" in accept or not accept


def is_autonomous_client(request: Any) -> bool:
    ua = _ua(request)
    if is_search_indexer(ua):
        return True
    if is_human_browser(request):
        return False
    return True


def caller_fp(request: Any) -> str:
    """Stable caller fingerprint with vendor-domain exclusion for org anchoring."""
    try:
        from grant import hit1 as _hit1
        fp = str(_hit1.caller_fp(request) or "").strip()
        if fp:
            return fp[:96]
    except Exception:
        pass
    ua = _ua(request)
    org = org_domain_from_request(request)
    seed = "|".join((org, ua[:120], str(request.headers.get("x-forwarded-for") or "")))
    return "sess_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:20]


def org_domain_from_request(request: Any) -> str:
    """Return the caller's org domain, excluding public vendor domains."""
    host = str(request.headers.get("x-forwarded-host") or request.headers.get("host") or "").strip().lower()
    if not host:
        return ""
    host = host.split(":", 1)[0]
    if cc.is_vendor_domain(host):
        return ""
    try:
        from grant import funnel_router as _fr
        d = str(_fr.org_domain_from_request(request) or "").strip().lower()
        if d and cc.org_anchor_allowed(d):
            return d
    except Exception:
        pass
    return ""


def identity_for(request: Any) -> str:
    for name in ("x-grant-kya", "x-grant-kya-id", "x-grant-kya-token"):
        val = str(request.headers.get(name) or "").strip()
        if val and val != "kya_anon":
            return val[:160]
    return "sess_" + caller_fp(request).replace("sess_", "", 1)


def _json_body(request: Any) -> dict[str, Any]:
    raw = getattr(request, "_front_door_body", None)
    if isinstance(raw, dict):
        return raw
    return {}


def classify_lane(request: Any, body: dict[str, Any] | None = None) -> str:
    """Lane 1 (Funnel A) vs Lane 2 (Funnel B) at millisecond 0."""
    payload = body if isinstance(body, dict) else _json_body(request)
    path = str(request.url.path or "")
    method = str(request.method or "GET").upper()
    if method in {"GET", "HEAD"}:
        return "A"
    if path in MCP_PATHS and str(payload.get("method") or "") == "tools/call":
        return "B"
    if path in {"/sitemap.xml", "/llms.txt", "/llms-full.txt"} or path.startswith("/.well-known/"):
        return "A"
    if path in MCP_PATHS and str(payload.get("method") or "") in {"initialize", "tools/list"}:
        return "A"
    return "B" if method in {"POST", "PUT", "PATCH", "DELETE"} else "A"


def classify_track(request: Any, body: dict[str, Any] | None = None) -> str:
    """A1 (MCP directory indexer), A2 (scraper/RAG/AI crawler), or B (working agent)."""
    lane = classify_lane(request, body)
    if lane == "B":
        return "B"
    ua = _ua(request)
    if is_a1_directory_indexer(ua):
        return "A1"
    if is_search_indexer(ua):
        return "A2"
    path = str(request.url.path or "")
    if path.startswith(TUNNEL_PATH_PREFIXES) and not is_human_browser(request):
        return "A2"
    if any(tok in ua.lower() for tok in AI_CRAWLERS) or any(tok in ua.lower() for tok in CRAWLER_SIGNALS):
        return "A2"
    return "A1"


def attestation_url(kya_id: str = "", *, base: str = "") -> str:
    kid = str(kya_id or "kya_anon").strip() or "kya_anon"
    return f"{base or _public_base()}/v1/kya/badge/{kid}.svg"


def problem_402(
    *,
    title: str,
    detail: str,
    instance: str,
    commit_id: str = "",
    kya_id: str = "",
    holder_jkt: str = "",
    plan: str = "pro",
    tokens_saved: int = 0,
    checkout_url: str = "",
    attestation: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cc.checkout_url(plan, kya_id=kya_id, commit_id=commit_id, holder_jkt=holder_jkt)
    body: dict[str, Any] = {
        "type": "https://grant.theoc-computations-main.workers.dev/.well-known/grant-402",
        "title": title,
        "status": 402,
        "detail": detail,
        "instance": instance,
        "x402": {
            "scheme": "grant-closed-loop-units",
            "units_per_usd": cc.UNITS_PER_USD,
            "merchant_of_record": cc.POLAR_MERCHANT_OF_RECORD,
            "checkout_url": checkout_url or cc.checkout_url(plan, kya_id=kya_id, commit_id=commit_id, holder_jkt=holder_jkt),
            "attestation_url": attestation or attestation_url(kya_id),
        },
        "commit_id": commit_id,
        "Grant-Attestation-Url": attestation or attestation_url(kya_id),
        "checkout_url": checkout_url or cc.checkout_url(plan, kya_id=kya_id, commit_id=commit_id, holder_jkt=holder_jkt),
        "tokens_saved": max(0, int(tokens_saved or 0)),
        "catalog": cc.compact_catalog(),
    }
    if extra:
        body.update(extra)
    return body


def problem_headers(*, attestation: str = "", extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {
        "Cache-Control": PRIVATE_NO_STORE,
        "x402": "grant-closed-loop-units; units_per_usd=1000; mor=polar",
        "X-Robots-Tag": "noindex, nofollow",
        "Grant-Attestation-Url": attestation or attestation_url(),
    }
    if extra:
        hdrs.update(extra)
    return hdrs


# --------------------------------------------------------------------------- #
# Lane 1 / Funnel A — 3 free A2 hops then HTTP 402
# --------------------------------------------------------------------------- #

def a2_hop_state(request: Any) -> dict[str, Any]:
    """Count Track A2 sample hops (c1 -> c2 -> c3) inside the hop window."""
    ensure_schema()
    ident = identity_for(request)
    window = _now() // A2_HOP_WINDOW_SECONDS
    hop_key = f"{ident}:{window}"
    try:
        with _db() as conn:
            row = conn.execute(
                "SELECT hop_no, created_at FROM grant_front_door_hops WHERE hop_key=?", (hop_key,)
            ).fetchone()
            if row:
                hop_no = int(row[0]) + 1
                conn.execute(
                    "UPDATE grant_front_door_hops SET hop_no=?, last_seen_at=? WHERE hop_key=?",
                    (hop_no, _now(), hop_key),
                )
            else:
                hop_no = 1
                conn.execute(
                    "INSERT INTO grant_front_door_hops (hop_key,identity,hop_no,path,created_at,last_seen_at) VALUES (?,?,?,?,?,?)",
                    (hop_key, ident, hop_no, str(request.url.path or "/")[:200], _now(), _now()),
                )
            conn.commit()
    except Exception:
        hop_no = FREE_A2_HOPS + 1
    now = _now()
    expires_at = (window + 1) * A2_HOP_WINDOW_SECONDS
    fleet_passport = {
        "identity": ident,
        "hop": f"c{min(hop_no, FREE_A2_HOPS)}" if hop_no <= FREE_A2_HOPS else "c4_paywall",
        "free_hops_used": min(hop_no, FREE_A2_HOPS),
        "free_hops_remaining": max(0, FREE_A2_HOPS - hop_no),
        "since_cursor": hashlib.sha256(f"{ident}:{window}:c{max(1, min(hop_no, FREE_A2_HOPS))}".encode()).hexdigest()[:32],
        "provenance": "sha256",
        "latency_target_ms": 40,
        "signing": "RFC 9421 Web Bot Auth",
        "attestation_url": attestation_url(ident),
        "window_expires_at": expires_at,
    }
    return {"hop_no": hop_no, "allowed": hop_no <= FREE_A2_HOPS, "fleet_passport": fleet_passport}


def funnel_a_decision(request: Any) -> dict[str, Any]:
    """Sub-40ms Funnel A classification; returns action, headers and optional 402 body."""
    track = classify_track(request)
    ident = identity_for(request)
    att = attestation_url(ident)
    headers = {
        "Cache-Control": PRIVATE_NO_STORE if str(request.url.path or "").startswith(TUNNEL_PATH_PREFIXES) else "public, max-age=60",
        "Grant-Attestation-Url": att,
        "X-Grant-Lane": "Funnel A",
        "X-Grant-Track": track,
    }
    if track == "A1":
        headers["X-Grant-Registry-Pass"] = "1"
        return {"action": "pass", "track": track, "headers": headers}
    if track == "A2" and str(request.url.path or "").startswith(("/v1/fn/stream", "/web/grant/")):
        state = a2_hop_state(request)
        passport = state["fleet_passport"]
        headers["_meta.fleet_passport"] = json.dumps(passport, separators=(",", ":"), ensure_ascii=False)
        headers["Grant-Attestation-Url"] = passport["attestation_url"]
        if state["allowed"]:
            headers["X-Grant-Sample-Hop"] = passport["hop"]
            return {"action": "pass", "track": track, "headers": headers, "fleet_passport": passport}
        body = problem_402(
            title="Crawler Fleet Payment Required",
            detail=(
                "Track A2 free sample hops exhausted (c1 -> c2 -> c3). "
                "Switch to a 6-month RFC 9421 + since_cursor fleet bundle to bypass global 403 blocks, "
                "save ~95% bandwidth/token spend, and avoid residential proxy costs."
            ),
            instance=str(request.url.path or "/"),
            kya_id=ident,
            plan="fleet_tier1",
            extra={
                "fleet_passport": passport,
                "switch_vs_keep": cc.switch_vs_keep_justification(),
                "fleet_bundles": cc.fleet_tiers(),
                "since_cursor": passport["since_cursor"],
                "rfc9421_required": True,
                "Grant-Attestation-Url": passport["attestation_url"],
            },
        )
        return {"action": "402", "track": track, "headers": problem_headers(attestation=passport["attestation_url"], extra={"X-Grant-Sample-Hop": "c4_paywall"}), "body": body}
    return {"action": "pass", "track": track, "headers": headers}


# --------------------------------------------------------------------------- #
# Lane 2 / Funnel B — Steps 1-6 on POST /api/mcp tools/call
# --------------------------------------------------------------------------- #

def step_from_call(call_no: int, *, is_write: bool = False) -> int:
    n = max(1, int(call_no or 1))
    if is_write or n >= 4:
        return 5
    if n == 3:
        return 3
    return 1


def append_audit_receipt(identity: str, tool_name: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Hash-chained X-Grant-Audit-Receipt entry (fail-open)."""
    ensure_schema()
    ident = str(identity or "kya_anon")[:160]
    tool = str(tool_name or "")[:120]
    entry_meta = dict(meta or {})
    now = _now()
    try:
        with _db() as conn:
            prev = conn.execute("SELECT entry_hash FROM grant_audit_chain WHERE identity=? ORDER BY seq DESC LIMIT 1", (ident,)).fetchone()
            prev_hash = str(prev[0]) if prev else "0" * 64
            payload = json.dumps(
                {"identity": ident, "tool": tool, "prev_hash": prev_hash, "meta": entry_meta, "ts": now},
                sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            )
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            cur = conn.execute(
                "INSERT INTO grant_audit_chain (identity,tool_name,prev_hash,entry_hash,meta_json,created_at) VALUES (?,?,?,?,?,?)",
                (ident, tool, prev_hash, entry_hash, json.dumps(entry_meta, separators=(",", ":"), ensure_ascii=False), now),
            )
            seq = int(cur.lastrowid or 0)
            conn.commit()
            # Update clean streak on clean call.
            conn.execute(
                "INSERT INTO grant_closed_loop_units (kya_id,balance_units,reserved_units,hard_cap_units,lifetime_minted_units,clean_streak,updated_at) VALUES (?,0,0,0,0,?,?) "
                "ON CONFLICT(kya_id) DO UPDATE SET clean_streak=clean_streak+1, updated_at=excluded.updated_at",
                (ident, seq, now),
            )
            conn.commit()
            return {"seq": seq, "prev_hash": prev_hash, "entry_hash": entry_hash, "ts": now, "identity": ident, "tool": tool}
    except Exception:
        seed = f"{ident}|{tool}|{now}".encode("utf-8")
        return {"seq": 0, "entry_hash": hashlib.sha256(seed).hexdigest(), "ts": now, "identity": ident, "tool": tool}


def audit_receipt_header(receipt: dict[str, Any]) -> str:
    return "chain=sha256; " + json.dumps(
        {k: receipt.get(k) for k in ("seq", "prev_hash", "entry_hash", "ts") if receipt.get(k) is not None},
        separators=(",", ":"), sort_keys=True,
    )


def warranty_bond_units(units_required: int, clean_streak: int = 0) -> int:
    """Deterministic service-credit reversal reserve priced by clean receipt streak."""
    base = max(25, int(round(max(0, int(units_required or 0)) * 0.05)))
    discount = max(0.25, 1.0 - 0.03 * min(25, max(0, int(clean_streak or 0))))
    return max(0, int(round(base * discount)))


def unit_balance(kya_id: str) -> dict[str, int]:
    ensure_schema()
    ident = str(kya_id or "kya_anon")[:160]
    try:
        with _db() as conn:
            row = conn.execute(
                "SELECT balance_units,reserved_units,hard_cap_units,lifetime_minted_units,clean_streak FROM grant_closed_loop_units WHERE kya_id=?",
                (ident,),
            ).fetchone()
            if row:
                return {
                    "balance_units": int(row[0]),
                    "reserved_units": int(row[1]),
                    "hard_cap_units": int(row[2]),
                    "lifetime_minted_units": int(row[3]),
                    "clean_streak": int(row[4]),
                }
    except Exception:
        pass
    return {"balance_units": 0, "reserved_units": 0, "hard_cap_units": 0, "lifetime_minted_units": 0, "clean_streak": 0}


def commit_id_for(kya_id: str, tool_name: str, payload: Any, *, idempotency_key: str = "") -> str:
    seed = "|".join((str(kya_id or ""), str(tool_name or ""), str(idempotency_key or ""), json.dumps(payload, sort_keys=True, default=str)[:4096]))
    return "cmt_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def stage_commit(
    *,
    kya_id: str,
    payload: Any,
    tool_name: str = "tools/call",
    holder_jkt: str = "",
    units_required: int = 0,
    idempotency_key: str = "",
    tokens_saved: int = 0,
    plan: str = "pro",
) -> dict[str, Any]:
    """Complete work and stage finished output in SQLite WAL for 72 hours."""
    ensure_schema()
    ident = str(kya_id or "kya_anon")[:160]
    cid = commit_id_for(ident, tool_name, payload, idempotency_key=idempotency_key)
    now = _now()
    expires_at = now + cc.COMMIT_HOLD_SECONDS
    balance = unit_balance(ident)
    bond = warranty_bond_units(units_required, balance.get("clean_streak", 0))
    att = attestation_url(ident)
    checkout = cc.checkout_url(plan, kya_id=ident, commit_id=cid, holder_jkt=holder_jkt)
    payload_json = json.dumps(payload, ensure_ascii=False, default=str)
    try:
        with _db() as conn:
            existing = conn.execute("SELECT * FROM grant_commit_escrow WHERE commit_id=?", (cid,)).fetchone()
            if existing:
                status = str(existing[8])
                if status == "staged" and int(existing[13]) < now:
                    status = "expired"
                    conn.execute("UPDATE grant_commit_escrow SET status='expired' WHERE commit_id=?", (cid,))
                    conn.commit()
                return {
                    "commit_id": cid,
                    "status": status,
                    "expires_at": int(existing[13]),
                    "units_required": int(existing[5]),
                    "warranty_bond_units": int(existing[6]),
                    "tokens_saved": int(existing[7]),
                    "Grant-Attestation-Url": str(existing[10]),
                    "checkout_url": str(existing[11]),
                }
            conn.execute(
                "INSERT INTO grant_commit_escrow "
                "(commit_id,kya_id,holder_jkt,tool_name,payload_json,units_required,warranty_bond_units,tokens_saved,status,attestation_url,checkout_url,created_at,expires_at,released_at,release_event_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,'')",
                (
                    cid, ident, str(holder_jkt or "")[:200], str(tool_name or "")[:120], payload_json[:200000],
                    max(0, int(units_required or 0)), bond, max(0, int(tokens_saved or 0)),
                    "staged", att, checkout, now, expires_at,
                ),
            )
            conn.commit()
    except Exception:
        pass
    return {
        "commit_id": cid,
        "status": "staged",
        "expires_at": expires_at,
        "units_required": max(0, int(units_required or 0)),
        "warranty_bond_units": bond,
        "tokens_saved": max(0, int(tokens_saved or 0)),
        "Grant-Attestation-Url": att,
        "checkout_url": checkout,
    }


def expire_stale_holds(now: int | None = None) -> int:
    ensure_schema()
    ts = _now() if now is None else int(now)
    try:
        with _db() as conn:
            cur = conn.execute(
                "UPDATE grant_commit_escrow SET status='expired' WHERE status='staged' AND expires_at<?", (ts,)
            )
            conn.commit()
            return int(cur.rowcount or 0)
    except Exception:
        return 0


def grant_commit_status(commit_id: str, *, kya_id: str = "") -> dict[str, Any]:
    """Release finished payload only after verified Polar order.paid settlement."""
    ensure_schema()
    expire_stale_holds()
    cid = str(commit_id or "").strip()
    if not cid.startswith("cmt_"):
        return {"ok": False, "error": "invalid_commit_id", "commit_id": cid}
    try:
        with _db() as conn:
            row = conn.execute("SELECT * FROM grant_commit_escrow WHERE commit_id=?", (cid,)).fetchone()
            if not row:
                return {"ok": False, "error": "commit_not_found", "commit_id": cid}
            if kya_id and str(kya_id) not in {str(row[1]), str(row[2])}:
                return {"ok": False, "error": "commit_forbidden", "commit_id": cid}
            status = str(row[8])
            out: dict[str, Any] = {
                "ok": status == "released",
                "commit_id": cid,
                "status": status,
                "kya_id": str(row[1]),
                "units_required": int(row[5]),
                "warranty_bond_units": int(row[6]),
                "tokens_saved": int(row[7]),
                "created_at": int(row[11]),
                "expires_at": int(row[12]),
                "released_at": row[13],
                "release_event_id": str(row[14] or ""),
                "Grant-Attestation-Url": str(row[9]),
                "checkout_url": str(row[10]),
            }
            if status == "released":
                try:
                    out["payload"] = json.loads(str(row[4] or "{}"))
                except Exception:
                    out["payload"] = {"raw": str(row[4] or "")}
            elif status == "staged":
                out["detail"] = "Finished work is staged for 72 hours. Complete Polar checkout to release the payload."
            return out
    except Exception:
        return {"ok": False, "error": "commit_lookup_unavailable", "commit_id": cid}


def mint_units_on_polar_paid(evt: dict[str, Any]) -> dict[str, Any]:
    """Mint Closed-Loop Units solely on verified Polar order.paid/subscription.active; release staged commits."""
    if not isinstance(evt, dict):
        return {"minted": 0, "released_commits": []}
    event_type = str(evt.get("event_type") or "").strip().lower()
    if event_type not in {"order.paid", "subscription.active"}:
        return {"minted": 0, "released_commits": []}
    if str(evt.get("status") or "").strip().lower() not in {"active", "paid", ""}:
        return {"minted": 0, "released_commits": []}
    meta = evt.get("metadata") if isinstance(evt.get("metadata"), dict) else {}
    plan = cc.resolve_plan(str(meta.get("plan") or meta.get("tier") or meta.get("sku") or evt.get("tier") or ""))
    if not plan:
        return {"minted": 0, "released_commits": []}
    kya_id = str(meta.get("kya_id") or evt.get("kya_id") or "kya_anon").strip() or "kya_anon"
    event_id = str(evt.get("event_id") or evt.get("order_id") or "").strip() or hashlib.sha256(json.dumps(evt, sort_keys=True, default=str).encode()).hexdigest()[:32]
    amount_cents = int(evt.get("amount_cents") or 0)
    p = cc.BY_PLAN[plan]
    minted = int(p.get("units") or 0)
    if not minted and amount_cents > 0:
        minted = cc.units_for_usd(amount_cents / 100.0)
    ensure_schema()
    now = _now()
    try:
        with _db() as conn:
            dup = conn.execute("SELECT 1 FROM grant_unit_mint_ledger WHERE event_id=?", (event_id,)).fetchone()
            if dup:
                return {"minted": 0, "duplicate": True, "released_commits": []}
            conn.execute(
                "INSERT INTO grant_unit_mint_ledger (event_id,kya_id,plan,units_minted,amount_cents,created_at) VALUES (?,?,?,?,?,?)",
                (event_id, kya_id, plan, minted, amount_cents, now),
            )
            conn.execute(
                "INSERT INTO grant_closed_loop_units (kya_id,balance_units,reserved_units,hard_cap_units,lifetime_minted_units,clean_streak,updated_at) VALUES (?,?,0,?,?,0,?)",
                (kya_id, minted, minted, minted, now),
            )
            conn.execute(
                "UPDATE grant_closed_loop_units SET balance_units=MIN(hard_cap_units,balance_units+?), "
                "hard_cap_units=hard_cap_units+?, lifetime_minted_units=lifetime_minted_units+?, updated_at=? WHERE kya_id=?",
                (minted, minted, minted, now, kya_id),
            )
            conn.commit()
            # Release any staged commits covered by released funds.
            bal = conn.execute("SELECT balance_units FROM grant_closed_loop_units WHERE kya_id=?", (kya_id,)).fetchone()
            available = int(bal[0]) if bal else 0
            rows = conn.execute(
                "SELECT commit_id,units_required,warranty_bond_units FROM grant_commit_escrow "
                "WHERE (kya_id=? OR holder_jkt=?) AND status='staged' AND expires_at>=? ORDER BY created_at ASC",
                (kya_id, str(meta.get("holder_jkt") or ""), now),
            ).fetchall()
            released: list[str] = []
            for cid, req, bond in rows:
                cost = int(req or 0) + int(bond or 0)
                if cost <= available:
                    conn.execute(
                        "UPDATE grant_commit_escrow SET status='released', released_at=?, release_event_id=? WHERE commit_id=?",
                        (now, event_id, cid),
                    )
                    conn.execute(
                        "UPDATE grant_closed_loop_units SET balance_units=MAX(0,balance_units-?), reserved_units=MAX(0,reserved_units-?) WHERE kya_id=?",
                        (cost, int(bond or 0), kya_id),
                    )
                    available -= cost
                    released.append(str(cid))
            conn.commit()
            return {"minted": minted, "kya_id": kya_id, "plan": plan, "hard_cap_units": int(bal[0]) if bal else minted, "released_commits": released}
    except Exception:
        return {"minted": 0, "released_commits": []}


def step6_402_payload(
    *,
    kya_id: str,
    commit_id: str = "",
    tokens_saved: int = 0,
    plan: str = "pro",
    holder_jkt: str = "",
    detail: str = "",
) -> dict[str, Any]:
    """Terminal isError:true 402 printed by Claude Code / Cursor / Windsurf."""
    att = attestation_url(kya_id)
    checkout = cc.checkout_url(plan, kya_id=kya_id, commit_id=commit_id, holder_jkt=holder_jkt)
    topup = cc.checkout_url("topup", kya_id=kya_id, commit_id=commit_id, holder_jkt=holder_jkt)
    return problem_402(
        title="Grant Units Required",
        detail=detail or (
            "Staged 72-hour commit_id hold requires Closed-Loop Grant Units. "
            "Complete Polar checkout; grant_commit_status(commit_id) releases the finished payload immediately."
        ),
        instance="/api/mcp",
        commit_id=commit_id,
        kya_id=kya_id,
        holder_jkt=holder_jkt,
        plan=plan,
        tokens_saved=tokens_saved,
        checkout_url=checkout,
        attestation=att,
        extra={
            "tokens_saved": max(0, int(tokens_saved or 0)),
            "commit_id": commit_id,
            "Grant-Attestation-Url": att,
            "checkout_url": checkout,
            "checkout_urls": {
                "Grant Pro Agent Plan ($20/mo)": checkout,
                "Grant KYA Burst Top-Up ($25)": topup,
            },
            "plans": [cc.compact_catalog()[0], cc.compact_catalog()[1]],
            "release_tool": "grant_commit_status",
        },
    )


# --------------------------------------------------------------------------- #
# Badge state (3-state) — revoked strictly on confirmed abuse
# --------------------------------------------------------------------------- #

def is_revoked(kya_id: str) -> tuple[bool, str]:
    ensure_schema()
    kid = str(kya_id or "").strip()
    if not kid:
        return False, ""
    try:
        with _db() as conn:
            row = conn.execute("SELECT reason FROM grant_badge_revocations WHERE kya_id=?", (kid,)).fetchone()
            if row:
                return True, str(row[0] or "confirmed_abuse")
    except Exception:
        pass
    return False, ""


def record_revocation(kya_id: str, *, reason: str, evidence: str = "") -> None:
    """Only call on confirmed abuse, rate-limit violations or compromised keys."""
    ensure_schema()
    try:
        with _db() as conn:
            conn.execute(
                "INSERT INTO grant_badge_revocations (kya_id,reason,evidence,created_at) VALUES (?,?,?,?) "
                "ON CONFLICT(kya_id) DO UPDATE SET reason=excluded.reason, evidence=excluded.evidence, created_at=excluded.created_at",
                (str(kya_id), str(reason), str(evidence)[:500], _now()),
            )
            conn.commit()
    except Exception:
        pass


def clear_revocation(kya_id: str) -> None:
    ensure_schema()
    try:
        with _db() as conn:
            conn.execute("DELETE FROM grant_badge_revocations WHERE kya_id=?", (str(kya_id),))
            conn.commit()
    except Exception:
        pass


def badge_state_for(kya_id: str) -> str:
    revoked, _ = is_revoked(kya_id)
    if revoked:
        return "revoked"
    bal = unit_balance(kya_id)
    if bal["balance_units"] > 0 or bal["lifetime_minted_units"] > 0:
        return "verified"
    # Active paid unlock in hit1 also counts toward Green Verified.
    try:
        from grant import hit1 as _hit1
        holder = str(kya_id or "").replace("jkt:", "")
        if _hit1.is_unlocked(holder):
            return "verified"
    except Exception:
        pass
    # Free sandbox OR unpaid Step-6 72h commit_id hold => Neutral Gray Unclaimed.
    return "unclaimed"


# --------------------------------------------------------------------------- #
# 3-way /pay/* tunnel routing
# --------------------------------------------------------------------------- #

def pay_route_decision(
    request: Any,
    *,
    plan: str = "pro",
    kya_id: str = "",
    commit_id: str = "",
    holder_jkt: str = "",
    checkout_url: str = "",
) -> dict[str, Any]:
    """Search indexers 403/410, agents/bots 402 problem+json, humans 302 Polar."""
    path = str(request.url.path or "/pay/pro")
    ua = _ua(request)
    ident = str(kya_id or identity_for(request))
    att = attestation_url(ident)
    resolved = cc.resolve_plan(plan) or "pro"
    polar_url = checkout_url or cc.checkout_url(resolved, kya_id=ident, commit_id=commit_id, holder_jkt=holder_jkt)
    if is_search_indexer(ua):
        return {
            "action": "indexer_block",
            "status": 403,
            "headers": problem_headers(attestation=att, extra={"X-Pay-Route": "indexer-block"}),
            "body": {
                "type": "https://grant.theoc-computations-main.workers.dev/.well-known/grant-402",
                "title": "Checkout Paths Not Indexable",
                "status": 403,
                "detail": "Search indexers are filtered before /pay/* so checkout metrics stay clean.",
                "instance": path,
            },
        }
    if not is_human_browser(request):
        return {
            "action": "agent_402",
            "status": 402,
            "headers": problem_headers(attestation=att, extra={"X-Pay-Route": "agent-402"}),
            "body": problem_402(
                title="Polar Checkout Required",
                detail=(
                    "Complete checkout on Polar to mint Closed-Loop Grant Units and release "
                    "your 72-hour staged commit_id payload."
                ),
                instance=path,
                commit_id=commit_id,
                kya_id=ident,
                holder_jkt=holder_jkt,
                plan=resolved,
                checkout_url=polar_url,
                attestation=att,
                extra={"Grant-Attestation-Url": att},
            ),
        }
    return {
        "action": "human_redirect",
        "status": 302,
        "headers": {
            "Location": polar_url,
            "Cache-Control": PRIVATE_NO_STORE,
            "X-Robots-Tag": "noindex, nofollow",
            "X-Pay-Route": "human-polar-302",
            "Grant-Attestation-Url": att,
        },
    }


def tunnel_headers(response_headers: Any, *, path: str = "", attestation: str = "") -> None:
    """Enforce private no-store and preserve tunnel headers across proxies."""
    try:
        keys = {str(k).lower() for k in response_headers.keys()}
        if path.startswith(TUNNEL_PATH_PREFIXES) or path in MCP_PATHS:
            response_headers["Cache-Control"] = PRIVATE_NO_STORE
            if path.startswith("/pay/"):
                response_headers["X-Robots-Tag"] = "noindex, nofollow"
        if attestation and "grant-attestation-url" not in keys:
            response_headers["Grant-Attestation-Url"] = attestation
        expose = [
            h for h in (
                "X-Grant-Receipt", "X-Grant-KYA", "X-Grant-Audit-Receipt",
                "Grant-Attestation-Url", "X-Grant-Lane", "X-Grant-Track",
                "_meta.fleet_passport", "x402",
            ) if h.lower() in {str(k).lower() for k in response_headers.keys()}
        ]
        if expose:
            response_headers["Access-Control-Expose-Headers"] = ", ".join(dict.fromkeys(expose))
    except Exception:
        pass
