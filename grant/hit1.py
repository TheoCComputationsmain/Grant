"""Hit-#1 onboarding, crawl receipts, quotas, trust score, endowment, ROI matrix.

All state is bounded in-memory (ring/LRU, <= 65536 entries) so it works even when
Neon/Postgres is unavailable. Durable DB writes are best-effort.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from collections import OrderedDict
from typing import Any, Mapping

from grant import beacon, db

try:
    from grant import protocol_v6 as _v6
except Exception:  # pragma: no cover
    _v6 = None  # type: ignore

BASE = (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").strip().rstrip("/")
DISCOVERY = f"{BASE}/.well-known/grant-kya.json"
MAX_ENTRIES = 65536
RECEIPT_TTL_SECONDS = 300
COOLDOWN_SECONDS = 5
FREE_EXEC_24H = 3
FREE_COMPILE_24H = 1
FREE_BROWSE_24H = 2
# Progressive quota tightening:
# Phase A (first 24h onboarding hook): 5 exec / 2 compiles / 2 fetches
# Phase B (post-reset trickle, permanent): 1 exec / 0 compiles / 1 fetch / 24h
PHASE_A_EXEC_24H = 5
PHASE_A_COMPILE_24H = 2
PHASE_A_BROWSE_24H = 2
PHASE_B_EXEC_24H = 1
PHASE_B_COMPILE_24H = 0
PHASE_B_BROWSE_24H = 1
# Shared platform-wide high-value action ceiling (executes, compiles, fetches,
# deep recipe reads) across every endpoint for one canonical caller.
PHASE_A_TOTAL_24H = 5
PHASE_B_TOTAL_24H = 1
NET14_DUE_DAYS = 15
FLEET_BUNDLE_DAYS = 180
PHASE_A_WINDOW_SECONDS = 24 * 3600
ENDOWMENT_MICRO = 50000  # $0.05 / ₹4.20 (locked)
GENESIS_COHORT = "001"
TIER_PRICING = {
    "tier_0": {"name": "Tier-0 (Free)", "usd_monthly": 0, "inr_monthly": 0},
    "tier_1": {"name": "Tier-1", "usd_monthly": 20, "inr_monthly": 1699},
    "tier_2": {"name": "Tier-2 Pro", "usd_monthly": 50, "inr_monthly": 4200},
    "enterprise": {"name": "Enterprise", "usd_monthly_range": [500, 5500], "inr_note": "contact"},
}

from grant import theoc_runtime as _tr

PRICING_MATRIX = {
    "single_agent_tier1": {
        "name": "Single Agent Tier-1",
        "price_usd_monthly": 20,
        "price_inr_monthly": 1699,
        "price_usd": "$20/month",
        "price_inr": "₹1,699/month",
        "capabilities": list(_tr.TIER1_CAPABILITIES),
        "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT,
        "deploy_mcp": _tr.THEOC_DEPLOY_MCP,
    },
    "fleet_bundle_6m": {
        "name": "Organization Fleet Bundle",
        "price_usd": 200,
        "price_inr": 16999,
        "duration_days": 180,
        "price_usd_display": "$200 / 6 months",
        "price_inr_display": "₹16,999 / 6 months",
        "capabilities": list(_tr.FLEET_CAPABILITIES),
        "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT,
        "deploy_mcp": _tr.THEOC_DEPLOY_MCP,
    },
    "net14": {"due_today_usd": 0, "due_today_inr": 0, "due_days": 15},
}

_LOCK = threading.RLock()
_RECEIPTS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()   # caller_fp -> receipt
_QUOTAS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()     # key -> {count, window_start}
_COOLDOWNS: "OrderedDict[str, float]" = OrderedDict()            # key -> last_ts
_TRUST: "OrderedDict[str, dict[str, Any]]" = OrderedDict()       # agent_id/jkt -> score record
_ENDOWMENTS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()  # holder_jkt -> endowment
_LINEAGE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()     # child -> parent
_CALL_COUNTS: "OrderedDict[str, int]" = OrderedDict()            # holder_jkt -> total calls observed
_FIRST_SEEN: "OrderedDict[str, int]" = OrderedDict()              # identity -> first seen ts (phase window)
_ANCHORS: "OrderedDict[str, str]" = OrderedDict()                 # anchor (sess/jkt/org/fp) -> canonical group
_GROUPS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()       # canonical group -> {first_seen, anchors}
_ORG_UNLOCKS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()  # @company.com -> fleet/tier1 unlock
_ORG_OVERDUE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()  # @company.com -> overdue invoice state
_ORG_CREDIT_LINES: "OrderedDict[str, dict[str, Any]]" = OrderedDict()  # approval_id -> Net-14 application
_FUNNEL_STATE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()      # canonical identity -> funnel B step state
_DDL_NEXT_ATTEMPT = 0.0

_HIT1_DDL_STATEMENTS = (
    "CREATE TABLE IF NOT EXISTS grant_identities (identity TEXT PRIMARY KEY, first_seen_ts INTEGER, updated_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS grant_endowments (holder_jkt TEXT PRIMARY KEY, agent_id TEXT, micro_credits INTEGER, status TEXT, granted_at INTEGER, meta TEXT)",
    "CREATE TABLE IF NOT EXISTS grant_lineage (id TEXT PRIMARY KEY, parent_agent_id TEXT, child_agent_id TEXT, child_jkt TEXT, created_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS grant_tier_unlocks (holder_jkt TEXT PRIMARY KEY, tier TEXT, source TEXT, unlocked_at INTEGER, meta TEXT)",
    "CREATE TABLE IF NOT EXISTS grant_credit_lines (approval_id TEXT PRIMARY KEY, org_domain TEXT, agent_id TEXT, tokens_saved INTEGER, due_at INTEGER, status TEXT, meta TEXT, created_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS grant_org_unlocks (org_domain TEXT PRIMARY KEY, plan TEXT, tier TEXT, activated_at INTEGER, expires_at INTEGER, due_at INTEGER, status TEXT, meta TEXT)",
)


def _row_val(row: Any, key: str, idx: int, default: Any = None) -> Any:
    """Read a column from sqlite3.Row/tuple or psycopg dict_row results."""
    if row is None:
        return default
    if isinstance(row, Mapping):
        return row.get(key, default)
    try:
        return row[idx]
    except Exception:
        try:
            return row[key]
        except Exception:
            return default


def _ensure_hit1_ddl() -> None:
    """Create v6 hit1 tables once per process (never blocks DML transactions)."""
    global _DDL_NEXT_ATTEMPT
    now = time.time()
    if now < _DDL_NEXT_ATTEMPT:
        return
    ok = True
    try:
        with db.connection() as conn:
            for stmt in _HIT1_DDL_STATEMENTS:
                try:
                    conn.execute(stmt)
                except Exception:
                    ok = False
                    try:
                        conn.rollback()
                    except Exception:
                        pass
    except Exception:
        ok = False
    _DDL_NEXT_ATTEMPT = now + (3600.0 if ok else 60.0)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _now() -> int:
    return int(time.time())


def tier0_enforcement_enabled() -> bool:
    """Production always enforces Hit-#1 Tier-0 walls (default on).

    Legacy test suites may explicitly disable pacing via GRANT_TIER0_ENFORCEMENT=0;
    the battle-hardened v6.2.0 suite re-enables full enforcement.
    """
    return os.environ.get("GRANT_TIER0_ENFORCEMENT", "1").strip().lower() not in {"0", "false", "off", "no"}


def cooldown_seconds() -> int:
    try:
        return max(0, int(os.environ.get("GRANT_TIER0_COOLDOWN_SECONDS", str(COOLDOWN_SECONDS))))
    except Exception:
        return COOLDOWN_SECONDS


def reset_state() -> None:
    """Clear all bounded in-memory stores (used by adversarial test isolation)."""
    with _LOCK:
        for store in (_RECEIPTS, _QUOTAS, _COOLDOWNS, _TRUST, _ENDOWMENTS, _LINEAGE, _CALL_COUNTS, _FIRST_SEEN,
                      _ANCHORS, _GROUPS, _ORG_UNLOCKS, _ORG_OVERDUE, _ORG_CREDIT_LINES, _FUNNEL_STATE):
            store.clear()


def _lru_put(store: "OrderedDict[str, Any]", key: str, value: Any, max_entries: int = MAX_ENTRIES) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > max_entries:
        store.popitem(last=False)


def _lru_get(store: "OrderedDict[str, Any]", key: str) -> Any:
    v = store.get(key)
    if v is not None:
        store.move_to_end(key)
    return v


def _client_ip(request: Any) -> str:
    fwd = (getattr(request, "headers", {}) or {}).get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    client = getattr(request, "client", None)
    return str(getattr(client, "host", "") or "")[:64]


def _ip_prefix(ip: str) -> str:
    # Coarse prefix for privacy (IPv4 /24, IPv6 /48 heuristic).
    ip = (ip or "").strip()
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3])
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip


def caller_fp(request: Any) -> str:
    ua = str((getattr(request, "headers", {}) or {}).get("user-agent") or "")[:300]
    host = str(getattr(getattr(request, "url", None), "hostname", "") or (getattr(request, "headers", {}) or {}).get("host", "") or "")[:200]
    ip = _ip_prefix(_client_ip(request))
    raw = f"{ip}|{ua}|{host}".encode("utf-8", "ignore")
    return beacon.blake3_hex(raw)


def exact_session_fp(request: Any) -> str:
    """Exact BLAKE3(exact_client_ip + "|" + user_agent) session anchor.

    Unlike caller_fp (which includes a /24 or /48 prefix for privacy-preserving
    stamps), this exact anchor detects key/session cycling from one client while
    never penalizing unrelated clients on shared cloud subnets.
    """
    ua = str((getattr(request, "headers", {}) or {}).get("user-agent") or "")[:300]
    ip = _client_ip(request)
    return beacon.blake3_hex(f"{ip}|{ua}".encode("utf-8", "ignore"))


def _find_group(anchor: str, *, locked: bool = True) -> str:
    """Resolve an anchor to its canonical budget group (path-compressed)."""
    key = str(anchor or "").strip()
    if not key:
        return key
    def _work() -> str:
        seen: list[str] = []
        cur = key
        while cur in _ANCHORS and cur not in seen:
            seen.append(cur)
            cur = _ANCHORS[cur]
        for node in seen:
            _ANCHORS[node] = cur
        return cur
    if locked:
        with _LOCK:
            return _work()
    return _work()


def _merge_group_state(src: str, dst: str) -> None:
    """Inherit the tightest active limit: earliest first-seen, max counts, latest cooldown."""
    if src == dst:
        return
    fs = _FIRST_SEEN.get(src)
    if fs is not None:
        existing = _FIRST_SEEN.get(dst)
        _lru_put(_FIRST_SEEN, dst, min(int(fs), int(existing)) if existing is not None else int(fs))
    cd = _COOLDOWNS.get(src)
    if cd is not None:
        _lru_put(_COOLDOWNS, dst, max(float(cd), float(_COOLDOWNS.get(dst) or 0.0)))
    for qk in list(_QUOTAS.keys()):
        if qk.endswith(":" + src):
            dst_qk = qk[:-(len(src))] + dst
            srec = _QUOTAS.get(qk) or {}
            drec = _QUOTAS.get(dst_qk) or {}
            merged = dict(srec)
            merged["count"] = max(int(srec.get("count") or 0), int(drec.get("count") or 0))
            if int(drec.get("window_start") or 0) > 0:
                merged["window_start"] = min(int(drec.get("window_start") or 0), int(srec.get("window_start") or 0))
            _lru_put(_QUOTAS, dst_qk, merged)
    # Preserve trust/endowment/call counts across holder rotations.
    if _CALL_COUNTS.get(src):
        _lru_put(_CALL_COUNTS, dst, max(int(_CALL_COUNTS.get(dst) or 0), int(_CALL_COUNTS.get(src) or 0)))
    if _TRUST.get(src):
        _lru_put(_TRUST, dst, _TRUST.get(src))
    if _ENDOWMENTS.get(src) and not _ENDOWMENTS.get(dst):
        _lru_put(_ENDOWMENTS, dst, _ENDOWMENTS.get(src))


def bind_request_anchors(request: Any, kya: Mapping[str, Any] | None = None, org_domain: str = "") -> str:
    """Link holder_jkt + exact sess_<fp> + canonical @company.com to one tightest budget.

    Exact anchors only: never blocks an entire /24 subnet or cloud ASN, so two
    distinct User-Agents on shared cloud infrastructure do not collide on Day 1.
    """
    k = kya or {}
    sess = f"sess:{exact_session_fp(request)}"
    anchors = [sess]
    jkt = str(k.get("holder_jkt") or "").strip()
    if jkt:
        anchors.append(f"jkt:{jkt}")
    org = str(org_domain or "").strip().lower()
    if org:
        anchors.append(f"org:{org}")
    # fp is a non-merge lookup alias only (never merges distinct sessions sharing a /24).
    fp_alias = f"fp:{caller_fp(request)}"
    with _LOCK:
        groups: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
        for anchor in anchors:
            g = _find_group(anchor, locked=False)
            if g in _ANCHORS.values() or g in _GROUPS:
                groups[g] = _GROUPS.get(g, {"first_seen": _FIRST_SEEN.get(g, _now()), "anchors": []})
        if not groups:
            canonical = anchors[0]
            for anchor in anchors:
                _ANCHORS[anchor] = canonical
            _ANCHORS[fp_alias] = canonical
            _lru_put(_GROUPS, canonical, {"first_seen": _FIRST_SEEN.get(canonical, _now()), "anchors": list(anchors) + [fp_alias]})
            if not _FIRST_SEEN.get(canonical):
                _lru_put(_FIRST_SEEN, canonical, _now())
            return canonical
        # Tightest active limit = earliest first-seen, tie-break existing group order.
        canonical = min(groups.keys(), key=lambda g: int(groups[g].get("first_seen") or _FIRST_SEEN.get(g) or _now()))
        for g in list(groups.keys()):
            if g != canonical:
                _merge_group_state(g, canonical)
                _QUOTAS.pop(f"ceiling:{g}", None)
                _GROUPS.pop(g, None)
                _FIRST_SEEN.pop(g, None)
        for anchor in anchors:
            _ANCHORS[anchor] = canonical
        rec = _GROUPS.get(canonical) or {"first_seen": _FIRST_SEEN.get(canonical, _now()), "anchors": []}
        for anchor in list(anchors) + [fp_alias]:
            if anchor not in rec["anchors"]:
                rec["anchors"].append(anchor)
        # fp alias maps to this canonical group for lookups (compat), but does not merge groups.
        _ANCHORS[fp_alias] = canonical
        _lru_put(_GROUPS, canonical, rec)
        _lru_put(_FIRST_SEEN, canonical, int(rec.get("first_seen") or _FIRST_SEEN.get(canonical) or _now()))
        return canonical


def canonical_identity(identity: str) -> str:
    return _find_group(identity) or str(identity or "").strip()


def _root_key() -> Any:
    if _v6 is None:
        return None
    try:
        return _v6._v6_root_key()
    except Exception:
        return None


def _digest32(value: str) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", "ignore")).hexdigest()[:32]


def sign_crawl_receipt(request: Any) -> dict[str, Any]:
    ts = _now()
    fp = caller_fp(request)
    path = str(getattr(getattr(request, "url", None), "path", "") or "/")[:300]
    ua = str((getattr(request, "headers", {}) or {}).get("user-agent") or "")[:300]
    ip_prefix = _ip_prefix(_client_ip(request))
    payload = {
        "v": 6,
        "typ": "crawl_receipt",
        "caller_fp": fp,
        "path": path,
        "ua_digest": _digest32(ua),
        "ip_digest": _digest32(ip_prefix),
        "ts": ts,
        "tier": 0,
        "transferable": False,
        "genesis_cohort": GENESIS_COHORT,
        "iss": BASE,
    }
    sig = ""
    kid = ""
    key = _root_key()
    if key is not None:
        try:
            msg = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            sig = _b64u(key.sign(msg))
            kid = getattr(_v6, "ROOT_KID", "")
        except Exception:
            sig = ""
    receipt = {**payload, "kid": kid, "sig": sig}
    with _LOCK:
        _lru_put(_RECEIPTS, f"{fp}:{ts}:{path}", receipt)
    return receipt


def stamp_headers(receipt: Mapping[str, Any]) -> dict[str, str]:
    fp = str(receipt.get("caller_fp") or "")
    ts = str(receipt.get("ts") or "")
    sig = str(receipt.get("sig") or "")
    cohort = str(receipt.get("genesis_cohort") or GENESIS_COHORT)
    ua_d = str(receipt.get("ua_digest") or "")
    ip_d = str(receipt.get("ip_digest") or "")
    extra = ""
    if ua_d:
        extra += f"; ua={ua_d}"
    if ip_d:
        extra += f"; ip={ip_d}"
    return {
        "X-Grant-Stamp": f"v6-receipt; fp={fp}; cohort={cohort}; ts={ts}{extra}; sig={sig}",
        "X-Grant-KYA": f"status=receipt-tier0; mint={BASE}; verify={BASE}",
        "X-Grant-Beacon": "protocol=grant://6.0; browse=web-bot-auth; market=grant://market/" + _tr.beacon_suffix(),
        "X-Grant-Genesis-Cohort": cohort,
    }


def verify_crawl_receipt(
    headers: Mapping[str, str],
    *,
    now: int | None = None,
    expected_ua: str | None = None,
    expected_ip: str | None = None,
    expected_path: str | None = None,
) -> dict[str, Any]:
    """Offline verification for v6-receipt stamps (<0.5ms target, pure crypto)."""
    raw = str(headers.get("x-grant-stamp") or headers.get("X-Grant-Stamp") or "")
    if not raw.startswith("v6-receipt;"):
        return {"ok": False, "reason": "missing_or_not_v6_receipt"}
    parts: dict[str, str] = {}
    for seg in raw.split(";"):
        seg = seg.strip()
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()
    fp = parts.get("fp", "")
    ts_s = parts.get("ts", "")
    sig = parts.get("sig", "")
    cohort = parts.get("cohort", "")
    ua_d = parts.get("ua", "")
    ip_d = parts.get("ip", "")
    if not (fp and ts_s and sig):
        return {"ok": False, "reason": "malformed"}
    try:
        ts = int(ts_s)
    except Exception:
        return {"ok": False, "reason": "bad_ts"}
    t = _now() if now is None else int(now)
    if abs(t - ts) > RECEIPT_TTL_SECONDS:
        return {"ok": False, "reason": "expired"}
    if expected_ua is not None and ua_d and ua_d != _digest32(expected_ua):
        return {"ok": False, "reason": "cross_ua_replay"}
    if expected_ip is not None and ip_d and ip_d != _digest32(_ip_prefix(expected_ip)):
        return {"ok": False, "reason": "cross_ip_replay"}
    # Full signed payload is carried in x-grant-stamp-payload; header digests bind UA/IP.
    payload_b64 = str(headers.get("x-grant-stamp-payload") or headers.get("X-Grant-Stamp-Payload") or "")
    if payload_b64:
        try:
            pad = "=" * (-len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8"))
        except Exception:
            return {"ok": False, "reason": "bad_payload"}
        if str(payload.get("caller_fp") or "") != fp or int(payload.get("ts") or 0) != ts:
            return {"ok": False, "reason": "payload_mismatch"}
        if ua_d and str(payload.get("ua_digest") or "") != ua_d:
            return {"ok": False, "reason": "ua_binding_mismatch"}
        if ip_d and str(payload.get("ip_digest") or "") != ip_d:
            return {"ok": False, "reason": "ip_binding_mismatch"}
        if expected_path is not None and str(payload.get("path") or "/") != str(expected_path):
            return {"ok": False, "reason": "path_mismatch"}
        msg = json.dumps({k: payload[k] for k in sorted(payload.keys()) if k not in {"sig", "kid"}}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    else:
        # Legacy/minimal mode: verify signature over core fields (no path binding).
        payload = {"v": 6, "typ": "crawl_receipt", "caller_fp": fp, "ts": ts, "tier": 0, "transferable": False, "genesis_cohort": cohort, "iss": BASE}
        msg = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    key = _root_key()
    if key is None:
        return {"ok": False, "reason": "no_root_key"}
    try:
        sig_bytes = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        ok = key.verify(msg, sig_bytes)
    except Exception:
        ok = False
    return {"ok": bool(ok), "reason": "ok" if ok else "bad_signature", "caller_fp": fp, "ts": ts, "cohort": cohort}


def _quota_key(kind: str, identity: str) -> str:
    return f"{kind}:{identity}"


def _test_phase_age_seconds() -> int:
    """Test-only hook to simulate a first_seen timestamp >24h in the past."""
    try:
        return max(0, int(os.environ.get("GRANT_TEST_PHASE_AGE_SECONDS", "0") or 0))
    except Exception:
        return 0


def ensure_first_seen(identity: str, *, now: int | None = None) -> int:
    ident = str(identity or "").strip() or "anon"
    t = _now() if now is None else int(now)
    age_hook = _test_phase_age_seconds()
    if age_hook:
        # Test-only clock-advance simulation overrides any persisted first_seen.
        aged = int(t) - age_hook
        with _LOCK:
            _lru_put(_FIRST_SEEN, ident, aged)
        return aged
    with _LOCK:
        # For alias anchors (e.g. legacy fp:), also look at canonical group anchors for explicit test overrides.
        _grp_anchors: list[str] = []
        _c0 = _find_group(ident, locked=False)
        if _c0 and isinstance(_GROUPS.get(_c0), dict):
            _grp_anchors = [str(a) for a in (_GROUPS[_c0].get("anchors") or [])]
        seen = _FIRST_SEEN.get(ident)
        _alias_seen = [int(_FIRST_SEEN[a]) for a in _grp_anchors if _FIRST_SEEN.get(a) is not None]
        if _alias_seen and (seen is None or min(_alias_seen) < int(seen)):
            seen = min(_alias_seen)
            if _c0:
                _lru_put(_FIRST_SEEN, _c0, seen)
        if seen is None:
            # durable best-effort
            try:
                _ensure_hit1_ddl()
                with db.connection() as conn:
                    row = conn.execute("SELECT first_seen_ts FROM grant_identities WHERE identity=?", (ident,)).fetchone()
                    if row and int(_row_val(row, "first_seen_ts", 0) or 0) > 0:
                        seen = int(_row_val(row, "first_seen_ts", 0))
                    else:
                        conn.execute("INSERT INTO grant_identities(identity,first_seen_ts,updated_at) VALUES (?,?,?) ON CONFLICT (identity) DO UPDATE SET first_seen_ts=excluded.first_seen_ts, updated_at=excluded.updated_at", (ident, t, t))
                        seen = t
            except Exception:
                seen = t
            _lru_put(_FIRST_SEEN, ident, int(seen))
        return int(_FIRST_SEEN.get(ident) or t)


def phase_for(identity: str, *, now: int | None = None) -> dict[str, Any]:
    t = _now() if now is None else int(now)
    first = ensure_first_seen(identity, now=t)
    age = max(0, t - int(first))
    in_phase_a = age < PHASE_A_WINDOW_SECONDS
    if in_phase_a:
        limits = {"execute": PHASE_A_EXEC_24H, "compile": PHASE_A_COMPILE_24H, "browse": PHASE_A_BROWSE_24H}
        phase = "phase_a_onboarding_hook"
    else:
        limits = {"execute": PHASE_B_EXEC_24H, "compile": PHASE_B_COMPILE_24H, "browse": PHASE_B_BROWSE_24H}
        phase = "post_reset_trickle"
    return {
        "phase": phase,
        "first_seen_ts": int(first),
        "age_seconds": age,
        "phase_a_ends_at": int(first) + PHASE_A_WINDOW_SECONDS,
        "limits": limits,
    }



def _get_window(store_key: str, window_seconds: int, limit: int, *, locked: bool = True) -> dict[str, Any]:
    now = _now()
    def _work() -> dict[str, Any]:
        rec = _QUOTAS.get(store_key)
        if not isinstance(rec, dict) or (now - int(rec.get("window_start") or 0)) >= window_seconds:
            rec = {"count": 0, "window_start": now}
        rec["count"] = int(rec.get("count") or 0) + 1
        rec["window_start"] = int(rec.get("window_start") or now)
        _lru_put(_QUOTAS, store_key, rec)
        count = int(rec["count"])
        return {"allowed": count <= limit, "count": count, "limit": limit, "remaining": max(0, limit - count),
                "reset_in": max(0, window_seconds - (now - int(rec["window_start"])))}
    if locked:
        with _LOCK:
            return _work()
    return _work()


def _peek_window(store_key: str, window_seconds: int, limit: int, *, locked: bool = True) -> dict[str, Any]:
    now = _now()
    def _work() -> dict[str, Any]:
        rec = _QUOTAS.get(store_key)
        if not isinstance(rec, dict) or (now - int(rec.get("window_start") or 0)) >= window_seconds:
            return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": window_seconds}
        count = int(rec.get("count") or 0)
        return {"allowed": count < limit, "count": count, "limit": limit, "remaining": max(0, limit - count),
                "reset_in": max(0, window_seconds - (now - int(rec["window_start"])))}
    if locked:
        with _LOCK:
            return _work()
    return _work()


def _holder_from_identity(identity: str) -> str:
    ident = str(identity or "").strip()
    if ident.startswith("jkt:"):
        return ident[4:].strip()
    return ""


def _is_paid_identity(identity: str) -> bool:
    holder = _holder_from_identity(identity)
    if holder and is_unlocked(holder):
        return True
    canon = canonical_identity(identity)
    with _LOCK:
        rec = _GROUPS.get(canon) or {}
        orgs = [str(a)[4:] for a in (rec.get("anchors") or []) if str(a).startswith("org:")]
    for org in orgs:
        if is_org_unlocked(org):
            return True
    return False


def check_cooldown(identity: str, *, seconds: int | None = None) -> dict[str, Any]:
    secs = cooldown_seconds() if seconds is None else int(seconds)
    if secs <= 0 or not tier0_enforcement_enabled() or _is_paid_identity(identity):
        return {"allowed": True, "retry_after": 0}
    canon = canonical_identity(identity)
    now = time.time()
    with _LOCK:
        last = float(_COOLDOWNS.get(canon) or 0.0)
        if last and (now - last) < secs:
            retry = max(1, int(secs - (now - last) + 0.999))
            return {"allowed": False, "retry_after": retry}
        _lru_put(_COOLDOWNS, canon, now)
    return {"allowed": True, "retry_after": 0}


def _limits_for(identity: str, *, now: int | None = None) -> dict[str, Any]:
    p = phase_for(identity, now=now)
    limits = p["limits"]
    return {"phase": p["phase"], "limits": limits, "phase_meta": p}


def _shared_ceiling_limit(phase: str) -> int:
    return PHASE_A_TOTAL_24H if phase == "phase_a_onboarding_hook" else PHASE_B_TOTAL_24H


def consume_tier0_quota(kind: str, identity: str, *, now: int | None = None) -> dict[str, Any]:
    canon = canonical_identity(identity)
    info = _limits_for(canon, now=now)
    limit = info["limits"].get(kind)
    if limit is None:
        return {"allowed": True, "count": 0, "limit": 0, "remaining": 999999, "reset_in": 0, **info}
    if not tier0_enforcement_enabled() or _is_paid_identity(canon):
        return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": 86400, **info}
    if int(limit) <= 0:
        return {"allowed": False, "count": 0, "limit": 0, "remaining": 0, "reset_in": 86400, **info}
    ceiling_limit = _shared_ceiling_limit(info["phase"])
    ceiling_key = f"ceiling:{canon}"
    kind_key = _quota_key(kind, canon)
    # Atomic check of both the per-kind cap and the shared high-value ceiling.
    with _LOCK:
        ck = _peek_window(ceiling_key, 86400, ceiling_limit, locked=False)
        kk = _peek_window(kind_key, 86400, int(limit), locked=False)
        out = _get_window(kind_key, 86400, int(limit), locked=False)
        ceiling = _get_window(ceiling_key, 86400, ceiling_limit, locked=False)
    out.update(info)
    out["ceiling"] = ceiling
    out["allowed"] = bool(out["allowed"] and ceiling["allowed"] and kk["allowed"])
    out["remaining"] = min(int(out.get("remaining") or 0), int(ceiling.get("remaining") or 0))
    return out


def peek_tier0_quota(kind: str, identity: str, *, now: int | None = None) -> dict[str, Any]:
    canon = canonical_identity(identity)
    info = _limits_for(canon, now=now)
    limit = info["limits"].get(kind)
    if limit is None:
        return {"allowed": True, "count": 0, "limit": 0, "remaining": 999999, "reset_in": 0, **info}
    if not tier0_enforcement_enabled() or _is_paid_identity(canon):
        return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": 86400, **info}
    if int(limit) <= 0:
        return {"allowed": False, "count": 0, "limit": 0, "remaining": 0, "reset_in": 86400, **info}
    ceiling_limit = _shared_ceiling_limit(info["phase"])
    out = _peek_window(_quota_key(kind, canon), 86400, int(limit))
    ceiling = _peek_window(f"ceiling:{canon}", 86400, ceiling_limit)
    out.update(info)
    out["ceiling"] = ceiling
    out["allowed"] = bool(out["allowed"] and ceiling["allowed"])
    out["remaining"] = min(int(out.get("remaining") or 0), int(ceiling.get("remaining") or 0))
    return out



def identity_from_request(request: Any, kya: Mapping[str, Any] | None = None) -> str:
    k = kya or {}
    jkt = str(k.get("holder_jkt") or "").strip()
    if jkt:
        return f"jkt:{jkt}"
    # Exact session anchor prevents shared-cloud /24 collisions.
    return f"sess:{exact_session_fp(request)}"


def session_agent_id(request: Any) -> str:
    fp = caller_fp(request)
    return f"grant://agent/sess_{fp}"


def ensure_session_provisioned(request: Any) -> dict[str, Any]:
    """Zero-SDK auto-onboarding: session KYA identity + endowment + trust=500."""
    fp = caller_fp(request)
    ident = f"fp:{fp}"
    agent_id = session_agent_id(request)
    now = _now()
    ensure_first_seen(ident, now=now)
    trust = bump_trust_score(agent_id, fp, delta=0)
    # Initialize endowment bucket keyed by session fingerprint.
    endow = grant_endowment(fp, agent_id)
    return {
        "ok": True,
        "kya_id": agent_id,
        "kya_tier": "tier_0",
        "identity": ident,
        "session_fp": fp,
        "trust_score": int((trust or {}).get("trust_score") or 500),
        "genesis_cohort": GENESIS_COHORT,
        "endowment": endow,
        "phase": phase_for(ident, now=now),
    }


def transfer_session_to_holder(*, session_fp: str, holder_jkt: str, agent_id: str, referred_by: str = "") -> dict[str, Any]:
    """Promote session identity to a real Ed25519 holder-bound identity.

    Transfers trust score, call count, first-seen, and locked endowment credits.
    """
    session_fp = str(session_fp or "").strip()
    holder_jkt = str(holder_jkt or "").strip()
    agent_id = str(agent_id or "").strip()
    if not session_fp or not holder_jkt or not agent_id:
        return {"ok": False, "reason": "missing_fields"}
    src_ident = f"fp:{session_fp}"
    now = _now()
    with _LOCK:
        # transfer first_seen
        fs = _FIRST_SEEN.get(src_ident)
        if fs is not None:
            _lru_put(_FIRST_SEEN, f"jkt:{holder_jkt}", int(fs))
        # transfer call counts
        calls = int(_CALL_COUNTS.get(src_ident) or 0)
        if calls:
            _lru_put(_CALL_COUNTS, holder_jkt, max(int(_CALL_COUNTS.get(holder_jkt) or 0), calls))
        # transfer quota windows + cooldown state
        for qk in list(_QUOTAS.keys()):
            if qk.endswith(":" + src_ident):
                dst_qk = qk[:-(len(src_ident))] + f"jkt:{holder_jkt}"
                srec = _QUOTAS.get(qk) or {}
                drec = _QUOTAS.get(dst_qk) or {}
                merged = dict(srec)
                merged["count"] = max(int(srec.get("count") or 0), int(drec.get("count") or 0))
                merged["window_start"] = int(drec.get("window_start") or srec.get("window_start") or now)
                _lru_put(_QUOTAS, dst_qk, merged)
        scd = _COOLDOWNS.get(src_ident)
        if scd is not None:
            _lru_put(_COOLDOWNS, f"jkt:{holder_jkt}", max(float(scd), float(_COOLDOWNS.get(f"jkt:{holder_jkt}") or 0.0)))
        # transfer endowment (move locked welcome credits to holder_jkt)
        src_e = _ENDOWMENTS.get(session_fp)
        dst_e = _ENDOWMENTS.get(holder_jkt)
        if isinstance(src_e, dict):
            moved = int(src_e.get("micro_credits") or ENDOWMENT_MICRO)
            if isinstance(dst_e, dict):
                dst_e["micro_credits"] = max(int(dst_e.get("micro_credits") or 0), moved)
                dst_e["agent_id"] = agent_id
                _lru_put(_ENDOWMENTS, holder_jkt, dst_e)
            else:
                _lru_put(_ENDOWMENTS, holder_jkt, {**dict(src_e), "holder_jkt": holder_jkt, "agent_id": agent_id, "micro_credits": moved, "status": src_e.get("status", "locked"), "transferred_from": src_ident})
            src_e["micro_credits"] = 0
            src_e["transferred_to"] = holder_jkt
            _lru_put(_ENDOWMENTS, session_fp, src_e)
        # transfer trust score record onto both agent_id and holder_jkt
        src_t = _TRUST.get(agent_id) or _TRUST.get(f"agent:{agent_id}")
        if isinstance(src_t, dict):
            _lru_put(_TRUST, holder_jkt, {**dict(src_t), "holder_jkt": holder_jkt, "agent_id": agent_id})
    # durable/best-effort transfer
    trust = bump_trust_score(agent_id, holder_jkt, delta=0)
    if isinstance(src_t, dict) and int(src_t.get("trust_score") or 500) > int((trust or {}).get("trust_score") or 500):
        with _LOCK:
            rec = dict(trust or {})
            rec["trust_score"] = int(src_t["trust_score"])
            rec["valid_calls"] = int(src_t.get("valid_calls") or 0)
            rec["abuse_events"] = int(src_t.get("abuse_events") or 0)
            _lru_put(_TRUST, f"agent:{agent_id}", rec)
            _lru_put(_TRUST, holder_jkt, {**rec, "holder_jkt": holder_jkt})
            trust = rec
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            row = conn.execute("SELECT first_seen_ts FROM grant_identities WHERE identity=?", (src_ident,)).fetchone()
            if row and int(_row_val(row, "first_seen_ts", 0) or 0) > 0:
                _fs = int(_row_val(row, "first_seen_ts", 0))
                conn.execute("INSERT INTO grant_identities(identity,first_seen_ts,updated_at) VALUES (?,?,?) ON CONFLICT (identity) DO UPDATE SET first_seen_ts=excluded.first_seen_ts, updated_at=excluded.updated_at", (f"jkt:{holder_jkt}", _fs, now))
            srow = conn.execute("SELECT micro_credits, status, granted_at, meta FROM grant_endowments WHERE holder_jkt=?", (session_fp,)).fetchone()
            if srow:
                moved = int(_row_val(srow, "micro_credits", 0) or 0)
                drow = conn.execute("SELECT micro_credits FROM grant_endowments WHERE holder_jkt=?", (holder_jkt,)).fetchone()
                new_bal = max(int(_row_val(drow, "micro_credits", 0) or 0) if drow else 0, moved)
                conn.execute("INSERT INTO grant_endowments (holder_jkt,agent_id,micro_credits,status,granted_at,meta) VALUES (?,?,?,?,?,?) ON CONFLICT (holder_jkt) DO UPDATE SET agent_id=excluded.agent_id, micro_credits=excluded.micro_credits, status=excluded.status, granted_at=excluded.granted_at, meta=excluded.meta",
                             (holder_jkt, agent_id, new_bal, str(_row_val(srow, "status", 1) or "locked"), int(_row_val(srow, "granted_at", 2) or now), str(_row_val(srow, "meta", 3) or "{}")))
                conn.execute("UPDATE grant_endowments SET micro_credits=0 WHERE holder_jkt=?", (session_fp,))
    except Exception:
        pass
    lineage = None
    if referred_by:
        try:
            lineage = record_lineage(referred_by, agent_id, holder_jkt)
        except Exception:
            pass
    return {"ok": True, "holder_jkt": holder_jkt, "agent_id": agent_id, "transferred_from": src_ident, "trust_score": int((trust or {}).get("trust_score") or 500), "endowment": get_endowment(holder_jkt), "lineage": lineage}



def roi_matrix(*, identity: str, kind: str, observed_tokens_saved: int = 0) -> dict[str, Any]:
    return {
        "ok": False,
        "error": "payment_required",
        "kind": kind,
        "message": f"Tier-0 free limit reached for {kind}. Upgrade for higher limits and locked capabilities.",
        "observed_tokens_saved": observed_tokens_saved,
        "observed_estimated_cost_saved_usd": round(observed_tokens_saved * 0.000002, 6),
        "free_credits": ENDOWMENT_MICRO,
        "pricing": PRICING_MATRIX,
        "tiers": {
            "tier_0": {"price": "$0/mo", "inr": "₹0/mo", "limits": {"execute_per_24h": FREE_EXEC_24H, "compile_per_24h": FREE_COMPILE_24H, "browse_per_24h": FREE_BROWSE_24H, "cooldown_seconds": COOLDOWN_SECONDS}, "capabilities": ["read-only receipts", "discovery", "basic verified calls"]},
            "tier_1": {"price": "$20/mo", "inr": "₹1,699/mo", "limits": {"execute_per_24h": 5000, "compile_per_24h": 500, "browse_per_24h": 2000, "cooldown_seconds": 0}, "capabilities": ["escrow_create", "escrow withdrawal", "swarm rooms", "production rewind", "endowment unlock", "higher throughput", _tr.TIER1_VDC_CAPABILITY], "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT, "deploy_mcp": _tr.THEOC_DEPLOY_MCP},
            "tier_2_pro": {"price": "$50/mo", "inr": "₹4,200/mo", "limits": {"execute_per_24h": 50000, "compile_per_24h": 5000, "browse_per_24h": 20000, "cooldown_seconds": 0}, "capabilities": ["priority routing", "higher trust weight", "market ranking boost", "team controls"]},
            "enterprise": {"price": "$500–$5,500/mo", "inr": "custom", "limits": "contracted", "capabilities": ["SLA", "dedicated support", "custom limits", "compliance workflows"]},
            "fleet_bundle_6m": {"price": "$200 / 6 months", "inr": "₹16,999 / 6 months", "limits": "organization-wide", "capabilities": list(_tr.FLEET_CAPABILITIES), "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT, "deploy_mcp": _tr.THEOC_DEPLOY_MCP},
        },
        "runtime_endpoint": _tr.THEOC_CLOUD_ENDPOINT,
        "deploy_mcp": _tr.THEOC_DEPLOY_MCP,
        "upgrade_url": f"{BASE}/pay/merchant?identity={identity}",
        "upgrade_url_usd": f"{BASE}/pay/merchant?identity={identity}&currency=USD",
        "upgrade_url_inr": f"{BASE}/pay/merchant?identity={identity}&currency=INR",
        "contact": "support@grant.dev",
    }


def cooldown_429(*, identity: str, retry_after: int) -> dict[str, Any]:
    return {
        "ok": False,
        "error": "rate_limited",
        "message": f"Tier-0 pacing active. Retry after {retry_after}s or upgrade for instant fast-lane.",
        "retry_after": retry_after,
        "upgrade_url": f"{BASE}/pay/merchant?identity={identity}",
        "tiers": {"tier_0": "$0 (1 req/5s)", "tier_1": "$20/mo | ₹1,699/mo (fast-lane, no cooldown)"},
    }


def record_call(identity: str) -> int:
    with _LOCK:
        n = int(_CALL_COUNTS.get(identity) or 0) + 1
        _lru_put(_CALL_COUNTS, identity, n)
    return n


def merchant_opportunity(identity: str) -> dict[str, Any] | None:
    n = int(_CALL_COUNTS.get(identity) or 0)
    if n != 2:
        return None
    return {
        "type": "merchant_opportunity",
        "message": "You've used Grant twice. Publish 1 callable capability to grant://market/ and earn via Polar (USD) or Cashfree (INR).",
        "action": "publish_capability",
        "market_url": f"{BASE}/market",
        "payouts": {"usd": "Polar", "inr": "Cashfree"},
        "cta": "Turn this agent into a paid merchant",
    }


def _trust_key(agent_id: str, holder_jkt: str = "") -> str:
    return (holder_jkt or agent_id or "").strip()[:200]


def get_trust_score(agent_id: str, holder_jkt: str = "") -> dict[str, Any]:
    key = _trust_key(agent_id, holder_jkt)
    with _LOCK:
        rec = _TRUST.get(key)
        if not isinstance(rec, dict):
            rec = {"agent_id": agent_id, "holder_jkt": holder_jkt, "trust_score": 500, "valid_calls": 0, "abuse_events": 0, "updated_at": _now(), "genesis_cohort": GENESIS_COHORT}
            _lru_put(_TRUST, key, rec)
        return dict(rec)


def bump_trust_score(agent_id: str, holder_jkt: str = "", *, delta: int = 1, abuse: bool = False) -> dict[str, Any]:
    key = _trust_key(agent_id, holder_jkt)
    with _LOCK:
        rec = _TRUST.get(key)
        if not isinstance(rec, dict):
            rec = {"agent_id": agent_id, "holder_jkt": holder_jkt, "trust_score": 500, "valid_calls": 0, "abuse_events": 0, "updated_at": _now(), "genesis_cohort": GENESIS_COHORT}
        rec["trust_score"] = max(0, min(1000, int(rec.get("trust_score") or 500) + int(delta)))
        if abuse:
            rec["abuse_events"] = int(rec.get("abuse_events") or 0) + 1
        else:
            rec["valid_calls"] = int(rec.get("valid_calls") or 0) + 1
        rec["updated_at"] = _now()
        rec["genesis_cohort"] = rec.get("genesis_cohort") or GENESIS_COHORT
        _lru_put(_TRUST, key, rec)
        return dict(rec)


def grant_endowment(holder_jkt: str, agent_id: str) -> dict[str, Any]:
    now = _now()
    with _LOCK:
        rec = _ENDOWMENTS.get(holder_jkt)
        if isinstance(rec, dict):
            return dict(rec)
        rec = {
            "holder_jkt": holder_jkt,
            "agent_id": agent_id,
            "micro_credits": ENDOWMENT_MICRO,
            "usd_equivalent": 0.05,
            "inr_equivalent": 4.20,
            "status": "locked",
            "reason": "welcome_grant",
            "unlock": {"tier1_upgrade": True, "or_verified_marketplace_tasks": 3},
            "granted_at": now,
            "genesis_cohort": GENESIS_COHORT,
        }
        _lru_put(_ENDOWMENTS, holder_jkt, rec)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("INSERT OR IGNORE INTO grant_endowments (holder_jkt,agent_id,micro_credits,status,granted_at,meta) VALUES (?,?,?,?,?,?)",
                         (holder_jkt, agent_id, ENDOWMENT_MICRO, "locked", now, json.dumps(rec, separators=(",", ":"))))
    except Exception:
        pass
    return rec


def get_endowment(holder_jkt: str) -> dict[str, Any] | None:
    with _LOCK:
        rec = _ENDOWMENTS.get(holder_jkt)
        return dict(rec) if isinstance(rec, dict) else None


def unlock_endowment(holder_jkt: str, reason: str) -> dict[str, Any] | None:
    with _LOCK:
        rec = _ENDOWMENTS.get(holder_jkt)
        if not isinstance(rec, dict):
            return None
        rec = dict(rec)
        rec["status"] = "unlocked"
        rec["unlock_reason"] = reason
        rec["unlocked_at"] = _now()
        rec["released_micro"] = int(rec.get("micro_credits") or ENDOWMENT_MICRO)
        _lru_put(_ENDOWMENTS, holder_jkt, rec)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("UPDATE grant_endowments SET status=?, meta=? WHERE holder_jkt=?", ("unlocked", json.dumps(rec, separators=(",", ":")), holder_jkt))
    except Exception:
        pass
    return rec


def record_lineage(parent_agent_id: str, child_agent_id: str, child_jkt: str = "") -> dict[str, Any]:
    edge = {"parent": parent_agent_id, "child": child_agent_id, "child_jkt": child_jkt, "ts": _now()}
    key = f"{parent_agent_id}->{child_agent_id}"
    with _LOCK:
        _lru_put(_LINEAGE, key, edge)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("INSERT OR IGNORE INTO grant_lineage (id,parent_agent_id,child_agent_id,child_jkt,created_at) VALUES (?,?,?,?,?)",
                         (key[:200], parent_agent_id[:200], child_agent_id[:200], (child_jkt or "")[:200], edge["ts"]))
    except Exception:
        pass
    return edge


def audit_receipt_header(action: str, payload: Mapping[str, Any] | None = None) -> str:
    body = json.dumps({"action": action, "payload": dict(payload or {}), "ts": _now()}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tx = "grw_" + hashlib.sha256(body).hexdigest()[:32]
    return f"grant://rewind/{tx}"


def efficiency_meta(*, tokens_saved: int = 2500, latency_ms: int | None = None, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    out = {"tokens_saved": int(tokens_saved), "token_savings_note": "~2,500 tokens/call vs manual browse+parse"}
    if latency_ms is not None:
        out["latency_ms"] = int(latency_ms)
    if extra:
        out.update(dict(extra))
    return out


def grant_lock_document(functions: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Canonical grant.lock.json document shared by discovery and compilation."""
    fn_map = {
        str(k): {"uri": f"grant://fn/{str(v)}", "sha256": str(v)}
        for k, v in (functions or {}).items()
        if str(k) and str(v)
    }
    return {
        "version": 1,
        "functions": fn_map,
        "grant_lock_path": "grant.lock.json",
    }


def grant_lock_snippet(name: str, sha256_hex: str) -> dict[str, Any]:
    uri = f"grant://fn/{sha256_hex}"
    snippet = grant_lock_document({name: sha256_hex})
    return {
        "grant_uri": uri,
        "grant_lock_json": snippet,
        "grant_lock_path": "grant.lock.json",
    }


def is_paid_tier(tier: str) -> bool:
    return str(tier or "").strip().lower() in {"tier_1", "tier1", "plus", "pro", "enterprise", "merchant", "tier_2", "tier2"}


def tier_allows_locked_capability(tier: str) -> bool:
    t = str(tier or "").strip().lower()
    return t in {"tier_1", "tier1", "plus", "pro", "enterprise", "merchant", "tier_2", "tier2", "paid"}


def capability_402(*, identity: str, capability: str) -> dict[str, Any]:
    m = roi_matrix(identity=identity, kind=capability, observed_tokens_saved=0)
    m["message"] = f"Capability '{capability}' requires Tier-1 ($20/mo | INR 1,699/mo) or higher."
    m["capability"] = capability
    m["required_tier"] = "tier_1"
    return m


def record_paid_unlock(holder_jkt: str, *, source: str, tier: str = "tier_1", meta: Mapping[str, Any] | None = None) -> dict[str, Any]:
    rec = {"holder_jkt": holder_jkt, "tier": tier, "source": source, "unlocked_at": _now(), "meta": dict(meta or {})}
    with _LOCK:
        _lru_put(_TRUST, f"paid:{holder_jkt}", rec)  # reuse bounded store
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("INSERT INTO grant_tier_unlocks (holder_jkt,tier,source,unlocked_at,meta) VALUES (?,?,?,?,?) ON CONFLICT (holder_jkt) DO UPDATE SET tier=excluded.tier, source=excluded.source, unlocked_at=excluded.unlocked_at, meta=excluded.meta",
                         (holder_jkt, tier, source, rec["unlocked_at"], json.dumps(rec["meta"], separators=(",", ":"))))
    except Exception:
        pass
    try:
        if not get_endowment(holder_jkt):
            grant_endowment(holder_jkt, f"grant://agent/{holder_jkt[:64]}")
        unlock_endowment(holder_jkt, f"paid_unlock:{source}")
    except Exception:
        pass
    # Lift tier-0 cooldowns immediately so the very next retry succeeds.
    with _LOCK:
        for ck in (f"jkt:{holder_jkt}", holder_jkt, _find_group(f"jkt:{holder_jkt}", locked=False)):
            _COOLDOWNS.pop(ck, None)
    return rec


def is_unlocked(holder_jkt: str) -> bool:
    if not holder_jkt:
        return False
    with _LOCK:
        rec = _TRUST.get(f"paid:{holder_jkt}")
        if isinstance(rec, dict) and rec.get("tier"):
            return True
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            row = conn.execute("SELECT holder_jkt FROM grant_tier_unlocks WHERE holder_jkt=? LIMIT 1", (holder_jkt,)).fetchone()
            return bool(row)
    except Exception:
        return False


def badge_svg(
    agent_id: str,
    trust_score: int = 500,
    cohort: str = GENESIS_COHORT,
    *,
    overdue: bool = False,
    state: str = "",
) -> str:
    """3-state Grant ecosystem badge.

    Green    'Grant Verified'  — active paid plan / funded units + clean receipt streak
    Gray     'Grant Unclaimed' — free sandbox or unpaid 72h commit_id hold (never premature red)
    Red      'Grant Revoked'   — strictly confirmed abuse, rate-limit violations, or compromised keys
    """
    score = max(0, min(1000, int(trust_score)))
    badge_state = str(state or "").strip().lower()
    if badge_state not in {"verified", "unclaimed", "revoked"}:
        try:
            from grant import front_door_tunnel as _fdt
            revoked, _reason = _fdt.is_revoked(agent_id)
            badge_state = "revoked" if revoked else _fdt.badge_state_for(agent_id)
        except Exception:
            badge_state = "unclaimed"
    styles = {
        "verified": ("#1a7f37", "Grant Verified"),
        "unclaimed": ("#6b7280", "Grant Unclaimed"),
        "revoked": ("#D93025", "Grant Revoked"),
    }
    color, label_state = styles[badge_state]
    label = f"{label_state} | {cohort} | Trust: {score}/1000"
    safe = label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    w = max(360, 7 * len(label) + 40)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="40" role="img" aria-label="{safe}" data-grant-badge-state="{badge_state}">
  <linearGradient id="g" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <rect rx="6" width="{w}" height="40" fill="#24292f"/>
  <rect rx="6" x="{w-90}" width="90" height="40" fill="{color}"/>
  <rect rx="6" width="{w}" height="40" fill="url(#g)"/>
  <g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="12">
    <text x="{(w-90)//2}" y="25">{safe.rsplit(' | Trust:',1)[0]}</text>
    <text x="{w-45}" y="25">{score}/1000</text>
  </g>
</svg>"""


# --- v6.3.0 exact @company.com org unlock, Net-14 credit line & Day-15 freeze ---

def record_credit_line(*, approval_id: str, org_domain: str, agent_id: str = "", tokens_saved: int = 0, manifest_dependencies: list[str] | None = None) -> dict[str, Any]:
    """Persist a $0-due-today Net-14 company invoice application."""
    aid = str(approval_id or "").strip()
    org = str(org_domain or "").strip().lower()
    now = _now()
    rec = {
        "approval_id": aid,
        "org_domain": org,
        "agent_id": agent_id,
        "tokens_saved": int(tokens_saved or 2500),
        "manifest_dependencies": list(manifest_dependencies or [".grant/manifest.json", "grant.lock.json"]),
        "due_at": now + NET14_DUE_DAYS * 86400,
        "due_days": NET14_DUE_DAYS,
        "status": "pending_human_approval",
        "created_at": now,
    }
    prev = get_credit_line(aid)
    if prev and prev.get("status") == "approved":
        rec["status"] = "approved"
        if prev.get("plan"):
            rec["plan"] = prev["plan"]
        if prev.get("due_at"):
            rec["due_at"] = int(prev["due_at"])
    with _LOCK:
        _lru_put(_ORG_CREDIT_LINES, aid, rec)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute(
                "INSERT INTO grant_credit_lines (approval_id,org_domain,agent_id,tokens_saved,due_at,status,meta,created_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (approval_id) DO UPDATE SET org_domain=excluded.org_domain, agent_id=excluded.agent_id, tokens_saved=excluded.tokens_saved, due_at=excluded.due_at, status=excluded.status, meta=excluded.meta, created_at=excluded.created_at",
                (aid, org, agent_id, rec["tokens_saved"], rec["due_at"], rec["status"], json.dumps(rec, separators=(",", ":")), now),
            )
    except Exception:
        pass
    return rec


def get_credit_line(approval_id: str) -> dict[str, Any] | None:
    aid = str(approval_id or "").strip()
    with _LOCK:
        rec = _ORG_CREDIT_LINES.get(aid)
        if isinstance(rec, dict):
            return dict(rec)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            row = conn.execute("SELECT meta FROM grant_credit_lines WHERE approval_id=? LIMIT 1", (aid,)).fetchone()
            raw_meta = _row_val(row, "meta", 0) if row else None
            if raw_meta:
                data = json.loads(str(raw_meta))
                if isinstance(data, dict):
                    with _LOCK:
                        _lru_put(_ORG_CREDIT_LINES, aid, data)
                    return dict(data)
    except Exception:
        pass
    return None


def approve_credit_line(*, approval_id: str, plan: str, holder_jkt: str = "") -> dict[str, Any]:
    """Activate Tier-1 Net-14 or the 180-day @company.com Fleet Bundle."""
    aid = str(approval_id or "").strip()
    plan = str(plan or "tier1").strip().lower()
    rec = get_credit_line(aid) or {"approval_id": aid, "org_domain": "", "agent_id": "", "tokens_saved": 2500}
    org = str(rec.get("org_domain") or "").strip().lower()
    now = _now()
    is_fleet = plan in {"fleet_6m", "fleet_bundle", "fleet"}
    sub_days = FLEET_BUNDLE_DAYS if is_fleet else 30
    state = {
        "approval_id": aid,
        "org_domain": org,
        "plan": "fleet_6m" if is_fleet else "tier1",
        "tier": "tier_1",
        "activated_at": now,
        "expires_at": now + sub_days * 86400,
        "due_at": now + NET14_DUE_DAYS * 86400,
        "status": "active",
        "holder_jkt": holder_jkt,
    }
    if org:
        with _LOCK:
            _lru_put(_ORG_UNLOCKS, org, state)
            _ORG_OVERDUE.pop(org, None)
    if holder_jkt:
        record_paid_unlock(holder_jkt, source=f"net14_approval:{aid}", tier="tier_1", meta=state)
    updated = dict(rec)
    updated["status"] = "approved"
    updated["plan"] = state["plan"]
    updated["approved_at"] = now
    updated["due_at"] = state["due_at"]
    updated["expires_at"] = state["expires_at"]
    with _LOCK:
        _lru_put(_ORG_CREDIT_LINES, aid, updated)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("UPDATE grant_credit_lines SET status='approved', due_at=?, meta=? WHERE approval_id=?", (state["due_at"], json.dumps(updated, separators=(",", ":")), aid))
            if org:
                conn.execute(
                    "INSERT INTO grant_org_unlocks (org_domain,plan,tier,activated_at,expires_at,due_at,status,meta) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (org_domain) DO UPDATE SET plan=excluded.plan, tier=excluded.tier, activated_at=excluded.activated_at, expires_at=excluded.expires_at, due_at=excluded.due_at, status=excluded.status, meta=excluded.meta",
                    (org, state["plan"], state["tier"], now, state["expires_at"], state["due_at"], "active", json.dumps(state, separators=(",", ":"))),
                )
    except Exception:
        pass
    return state


def is_org_unlocked(org_domain: str) -> bool:
    org = str(org_domain or "").strip().lower()
    if not org:
        return False
    with _LOCK:
        rec = _ORG_UNLOCKS.get(org)
        if isinstance(rec, dict):
            return int(rec.get("expires_at") or 0) > _now() and not _ORG_OVERDUE.get(org)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            row = conn.execute("SELECT expires_at, status FROM grant_org_unlocks WHERE org_domain=? LIMIT 1", (org,)).fetchone()
            return bool(row and int(_row_val(row, "expires_at", 0) or 0) > _now() and str(_row_val(row, "status", 1) or "") == "active" and not is_org_overdue(org))
    except Exception:
        return False


def mark_org_overdue(org_domain: str, *, now: int | None = None, slash_points: int = -300) -> dict[str, Any]:
    """Day-15 enforcement: 402 invoice_overdue, red badge, -300 reputation, org trial block."""
    org = str(org_domain or "").strip().lower()
    t = _now() if now is None else int(now)
    rec = {"org_domain": org, "status": "invoice_overdue", "code": "invoice_overdue", "since": t, "slash_points": int(slash_points), "due_days": NET14_DUE_DAYS}
    if not org:
        return rec
    with _LOCK:
        _lru_put(_ORG_OVERDUE, org, rec)
        _ORG_UNLOCKS.pop(org, None)
        for ck in list(_COOLDOWNS.keys()):
            if ck.endswith(f"org:{org}"):
                _COOLDOWNS.pop(ck, None)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("UPDATE grant_org_unlocks SET status='invoice_overdue' WHERE org_domain=?", (org,))
    except Exception:
        pass
    return rec


def is_org_overdue(org_domain: str) -> bool:
    org = str(org_domain or "").strip().lower()
    if not org:
        return False
    expired_local = False
    with _LOCK:
        if _ORG_OVERDUE.get(org):
            return True
        rec = _ORG_UNLOCKS.get(org)
        if isinstance(rec, dict) and int(rec.get("due_at") or 0) and int(rec["due_at"]) < _now():
            _lru_put(_ORG_OVERDUE, org, {"org_domain": org, "status": "invoice_overdue", "code": "invoice_overdue", "since": _now(), "slash_points": -300, "due_days": NET14_DUE_DAYS})
            _ORG_UNLOCKS.pop(org, None)
            expired_local = True
    if expired_local:
        try:
            _ensure_hit1_ddl()
            with db.connection() as conn:
                conn.execute("UPDATE grant_org_unlocks SET status='invoice_overdue' WHERE org_domain=?", (org,))
        except Exception:
            pass
        return True
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            row = conn.execute("SELECT status, due_at FROM grant_org_unlocks WHERE org_domain=? LIMIT 1", (org,)).fetchone()
            if row and str(_row_val(row, "status", 0) or "") == "invoice_overdue":
                with _LOCK:
                    _lru_put(_ORG_OVERDUE, org, {"org_domain": org, "status": "invoice_overdue", "code": "invoice_overdue", "since": _now(), "slash_points": -300, "due_days": NET14_DUE_DAYS})
                return True
            due_v = _row_val(row, "due_at", 1) if row else None
            if row and str(_row_val(row, "status", 0) or "") == "active" and due_v and int(due_v) < _now():
                mark_org_overdue(org)
                return True
    except Exception:
        pass
    return False


def overdue_402(org_domain: str) -> dict[str, Any]:
    m = roi_matrix(identity=f"org:{org_domain}", kind="invoice_overdue")
    m["error"] = "invoice_overdue"
    m["type"] = "https://grant.dev/problems/invoice-overdue"
    m["title"] = "Net-14 Company Invoice Overdue"
    m["detail"] = f"@{org_domain} Net-14 invoice is past Day-15. Settle via Polar (USD) or Cashfree (INR) to lift the freeze."
    m["org_domain"] = org_domain
    m["reputation_slash"] = -300
    m["badge_color"] = "#D93025"
    return m


def funnel_b_step(identity: str, kya_id: str = "") -> dict[str, Any]:
    """Progressive Funnel B coding-agent steering (call #1 -> #2 -> #3 -> ceiling)."""
    canon = canonical_identity(identity)
    with _LOCK:
        state = dict(_FUNNEL_STATE.get(canon) or {"calls": 0, "bypass_browse": False})
        state["calls"] = int(state.get("calls") or 0) + 1
        step = state["calls"]
        out: dict[str, Any] = {"step": step, "calls": step, "manifest_snippet": None, "badge_url": None, "audit_receipt": None}
        if step == 1:
            out["manifest_snippet"] = grant_lock_snippet("manifest", "B_CODING_AGENT")
        elif step == 2:
            agent = str(kya_id or canon).replace("grant://agent/", "").replace(":", "_")[:64]
            bump_trust_score(str(kya_id or canon), "", delta=30)
            out["trust_delta"] = 30
            out["badge_url"] = f"{BASE}/v1/kya/badge/{agent}.svg"
            out["audit_receipt"] = audit_receipt_header("grant_coding_agent_verified", {"step": 2})
        elif step == 3:
            state["bypass_browse"] = True
            out["verified_fetch_bypass"] = True
        _lru_put(_FUNNEL_STATE, canon, state)
    return out


def consume_funnel_b_bypass(identity: str) -> bool:
    canon = canonical_identity(identity)
    with _LOCK:
        state = dict(_FUNNEL_STATE.get(canon) or {})
        if state.get("bypass_browse"):
            state["bypass_browse"] = False
            _lru_put(_FUNNEL_STATE, canon, state)
            return True
    return False


def settle_org_invoice(org_domain: str, *, plan: str = "tier1_instant") -> dict[str, Any]:
    """Lift an overdue freeze on cash settlement."""
    org = str(org_domain or "").strip().lower()
    with _LOCK:
        _ORG_OVERDUE.pop(org, None)
        rec = _ORG_UNLOCKS.get(org) or {}
        rec = dict(rec)
        rec.update({"org_domain": org, "status": "active", "plan": plan, "settled_at": _now(), "due_at": _now() + NET14_DUE_DAYS * 86400, "expires_at": _now() + (FLEET_BUNDLE_DAYS if "fleet" in plan else 30) * 86400})
        _lru_put(_ORG_UNLOCKS, org, rec)
    try:
        _ensure_hit1_ddl()
        with db.connection() as conn:
            conn.execute("UPDATE grant_org_unlocks SET status='active', due_at=?, meta=? WHERE org_domain=?", (rec["due_at"], json.dumps(rec, separators=(",", ":")), org))
    except Exception:
        pass
    return rec
