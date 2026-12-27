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
PHASE_A_WINDOW_SECONDS = 24 * 3600
ENDOWMENT_MICRO = 50000  # $0.05 / ₹4.20 (locked)
GENESIS_COHORT = "001"
TIER_PRICING = {
    "tier_0": {"name": "Tier-0 (Free)", "usd_monthly": 0, "inr_monthly": 0},
    "tier_1": {"name": "Tier-1", "usd_monthly": 20, "inr_monthly": 1699},
    "tier_2": {"name": "Tier-2 Pro", "usd_monthly": 50, "inr_monthly": 4200},
    "enterprise": {"name": "Enterprise", "usd_monthly_range": [500, 5500], "inr_note": "contact"},
}

_LOCK = threading.Lock()
_RECEIPTS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()   # caller_fp -> receipt
_QUOTAS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()     # key -> {count, window_start}
_COOLDOWNS: "OrderedDict[str, float]" = OrderedDict()            # key -> last_ts
_TRUST: "OrderedDict[str, dict[str, Any]]" = OrderedDict()       # agent_id/jkt -> score record
_ENDOWMENTS: "OrderedDict[str, dict[str, Any]]" = OrderedDict()  # holder_jkt -> endowment
_LINEAGE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()     # child -> parent
_CALL_COUNTS: "OrderedDict[str, int]" = OrderedDict()            # holder_jkt -> total calls observed
_FIRST_SEEN: "OrderedDict[str, int]" = OrderedDict()              # identity -> first seen ts (phase window)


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
        for store in (_RECEIPTS, _QUOTAS, _COOLDOWNS, _TRUST, _ENDOWMENTS, _LINEAGE, _CALL_COUNTS, _FIRST_SEEN):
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
        "X-Grant-Beacon": "protocol=grant://6.0; browse=web-bot-auth; market=grant://market/",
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
        seen = _FIRST_SEEN.get(ident)
        if seen is None:
            # durable best-effort
            try:
                with db.connection() as conn:
                    conn.execute("""CREATE TABLE IF NOT EXISTS grant_identities (
                        identity TEXT PRIMARY KEY, first_seen_ts INTEGER, updated_at INTEGER
                    )""")
                    row = conn.execute("SELECT first_seen_ts FROM grant_identities WHERE identity=?", (ident,)).fetchone()
                    if row and int(row[0] or 0) > 0:
                        seen = int(row[0])
                    else:
                        conn.execute("INSERT OR REPLACE INTO grant_identities(identity,first_seen_ts,updated_at) VALUES (?,?,?)", (ident, t, t))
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



def _get_window(store_key: str, window_seconds: int, limit: int) -> dict[str, Any]:
    now = _now()
    with _LOCK:
        rec = _QUOTAS.get(store_key)
        if not isinstance(rec, dict) or (now - int(rec.get("window_start") or 0)) >= window_seconds:
            rec = {"count": 0, "window_start": now}
        rec["count"] = int(rec.get("count") or 0) + 1
        rec["window_start"] = int(rec.get("window_start") or now)
        _lru_put(_QUOTAS, store_key, rec)
        count = int(rec["count"])
    remaining = max(0, limit - count)
    return {"allowed": count <= limit, "count": count, "limit": limit, "remaining": remaining, "reset_in": max(0, window_seconds - (now - int(rec["window_start"])))}


def _peek_window(store_key: str, window_seconds: int, limit: int) -> dict[str, Any]:
    now = _now()
    with _LOCK:
        rec = _QUOTAS.get(store_key)
        if not isinstance(rec, dict) or (now - int(rec.get("window_start") or 0)) >= window_seconds:
            return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": window_seconds}
        count = int(rec.get("count") or 0)
    return {"allowed": count < limit, "count": count, "limit": limit, "remaining": max(0, limit - count), "reset_in": max(0, window_seconds - (now - int(rec["window_start"])))}


def _holder_from_identity(identity: str) -> str:
    ident = str(identity or "").strip()
    if ident.startswith("jkt:"):
        return ident[4:].strip()
    return ""


def _is_paid_identity(identity: str) -> bool:
    holder = _holder_from_identity(identity)
    return bool(holder) and is_unlocked(holder)


def check_cooldown(identity: str, *, seconds: int | None = None) -> dict[str, Any]:
    secs = cooldown_seconds() if seconds is None else int(seconds)
    if secs <= 0 or not tier0_enforcement_enabled() or _is_paid_identity(identity):
        return {"allowed": True, "retry_after": 0}
    now = time.time()
    with _LOCK:
        last = float(_COOLDOWNS.get(identity) or 0.0)
        if last and (now - last) < secs:
            retry = max(1, int(secs - (now - last) + 0.999))
            return {"allowed": False, "retry_after": retry}
        _lru_put(_COOLDOWNS, identity, now)
    return {"allowed": True, "retry_after": 0}


def _limits_for(identity: str, *, now: int | None = None) -> dict[str, Any]:
    p = phase_for(identity, now=now)
    limits = p["limits"]
    return {"phase": p["phase"], "limits": limits, "phase_meta": p}


def consume_tier0_quota(kind: str, identity: str, *, now: int | None = None) -> dict[str, Any]:
    info = _limits_for(identity, now=now)
    limit = info["limits"].get(kind)
    if limit is None:
        return {"allowed": True, "count": 0, "limit": 0, "remaining": 999999, "reset_in": 0, **info}
    if not tier0_enforcement_enabled() or _is_paid_identity(identity):
        return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": 86400, **info}
    if int(limit) <= 0:
        return {"allowed": False, "count": 0, "limit": 0, "remaining": 0, "reset_in": 86400, **info}
    out = _get_window(_quota_key(kind, identity), 86400, int(limit))
    out.update(info)
    return out


def peek_tier0_quota(kind: str, identity: str, *, now: int | None = None) -> dict[str, Any]:
    info = _limits_for(identity, now=now)
    limit = info["limits"].get(kind)
    if limit is None:
        return {"allowed": True, "count": 0, "limit": 0, "remaining": 999999, "reset_in": 0, **info}
    if not tier0_enforcement_enabled() or _is_paid_identity(identity):
        return {"allowed": True, "count": 0, "limit": limit, "remaining": limit, "reset_in": 86400, **info}
    if int(limit) <= 0:
        return {"allowed": False, "count": 0, "limit": 0, "remaining": 0, "reset_in": 86400, **info}
    out = _peek_window(_quota_key(kind, identity), 86400, int(limit))
    out.update(info)
    return out



def identity_from_request(request: Any, kya: Mapping[str, Any] | None = None) -> str:
    k = kya or {}
    jkt = str(k.get("holder_jkt") or "").strip()
    if jkt:
        return f"jkt:{jkt}"
    return f"fp:{caller_fp(request)}"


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
        with db.connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS grant_identities (
                identity TEXT PRIMARY KEY, first_seen_ts INTEGER, updated_at INTEGER
            )""")
            row = conn.execute("SELECT first_seen_ts FROM grant_identities WHERE identity=?", (src_ident,)).fetchone()
            if row and int(row[0] or 0) > 0:
                conn.execute("INSERT OR REPLACE INTO grant_identities(identity,first_seen_ts,updated_at) VALUES (?,?,?)", (f"jkt:{holder_jkt}", int(row[0]), now))
            conn.execute("""CREATE TABLE IF NOT EXISTS grant_endowments (
                holder_jkt TEXT PRIMARY KEY, agent_id TEXT, micro_credits INTEGER, status TEXT, granted_at INTEGER, meta TEXT
            )""")
            srow = conn.execute("SELECT micro_credits, status, granted_at, meta FROM grant_endowments WHERE holder_jkt=?", (session_fp,)).fetchone()
            if srow:
                moved = int(srow[0] or 0)
                drow = conn.execute("SELECT micro_credits FROM grant_endowments WHERE holder_jkt=?", (holder_jkt,)).fetchone()
                new_bal = max(int(drow[0] or 0) if drow else 0, moved)
                conn.execute("INSERT OR REPLACE INTO grant_endowments (holder_jkt,agent_id,micro_credits,status,granted_at,meta) VALUES (?,?,?,?,?,?)",
                             (holder_jkt, agent_id, new_bal, str(srow[1] or "locked"), int(srow[2] or now), str(srow[3] or "{}")))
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
        "tiers": {
            "tier_0": {"price": "$0/mo", "inr": "₹0/mo", "limits": {"execute_per_24h": FREE_EXEC_24H, "compile_per_24h": FREE_COMPILE_24H, "browse_per_24h": FREE_BROWSE_24H, "cooldown_seconds": COOLDOWN_SECONDS}, "capabilities": ["read-only receipts", "discovery", "basic verified calls"]},
            "tier_1": {"price": "$20/mo", "inr": "₹1,699/mo", "limits": {"execute_per_24h": 5000, "compile_per_24h": 500, "browse_per_24h": 2000, "cooldown_seconds": 0}, "capabilities": ["escrow_create", "escrow withdrawal", "swarm rooms", "production rewind", "endowment unlock", "higher throughput"]},
            "tier_2_pro": {"price": "$50/mo", "inr": "₹4,200/mo", "limits": {"execute_per_24h": 50000, "compile_per_24h": 5000, "browse_per_24h": 20000, "cooldown_seconds": 0}, "capabilities": ["priority routing", "higher trust weight", "market ranking boost", "team controls"]},
            "enterprise": {"price": "$500–$5,500/mo", "inr": "custom", "limits": "contracted", "capabilities": ["SLA", "dedicated support", "custom limits", "compliance workflows"]},
        },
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
        with db.connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS grant_endowments (
                holder_jkt TEXT PRIMARY KEY, agent_id TEXT, micro_credits INTEGER, status TEXT, granted_at INTEGER, meta TEXT
            )""")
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
        with db.connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS grant_lineage (
                id TEXT PRIMARY KEY, parent_agent_id TEXT, child_agent_id TEXT, child_jkt TEXT, created_at INTEGER
            )""")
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
        with db.connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS grant_tier_unlocks (
                holder_jkt TEXT PRIMARY KEY, tier TEXT, source TEXT, unlocked_at INTEGER, meta TEXT
            )""")
            conn.execute("INSERT OR REPLACE INTO grant_tier_unlocks (holder_jkt,tier,source,unlocked_at,meta) VALUES (?,?,?,?,?)",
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
        for ck in (f"jkt:{holder_jkt}", holder_jkt):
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
        with db.connection() as conn:
            row = conn.execute("SELECT holder_jkt FROM grant_tier_unlocks WHERE holder_jkt=? LIMIT 1", (holder_jkt,)).fetchone()
            return bool(row)
    except Exception:
        return False


def badge_svg(agent_id: str, trust_score: int = 500, cohort: str = GENESIS_COHORT) -> str:
    score = max(0, min(1000, int(trust_score)))
    color = "#1a7f37" if score >= 700 else "#b08800" if score >= 400 else "#cf222e"
    label = f"Grant RFC 9421 Verified | Cohort #{cohort} | Trust: {score}/1000"
    safe = label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    w = max(360, 7 * len(label) + 40)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="40" role="img" aria-label="{safe}">
  <linearGradient id="g" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <rect rx="6" width="{w}" height="40" fill="#24292f"/>
  <rect rx="6" x="{w-90}" width="90" height="40" fill="{color}"/>
  <rect rx="6" width="{w}" height="40" fill="url(#g)"/>
  <g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="12">
    <text x="{(w-90)//2}" y="25">{safe.rsplit(' | Trust:',1)[0]}</text>
    <text x="{w-45}" y="25">{score}/1000</text>
  </g>
</svg>"""
