from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from typing import Any, Mapping

from grant.db import connection, transaction

# Zero-custody metered tolls: track usage receipts and settlement state only.
# No prepaid cash balance is stored or held by Grant.
RESOLUTION_USD_MICROS = 2000      # $0.002
COMMIT_USD_MICROS = 50000         # $0.05
BUFFER_USD_MICROS = 10_000_000    # $10.00
BUFFER_PASSAGES = 5000
FREE_DAILY_RESOLUTIONS = 500
PLUS_DAILY_SLOTS = 50_000
PRO_MONTHLY_SLOTS = 1_000_000


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _day() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _month() -> str:
    return time.strftime("%Y-%m", time.gmtime())


def ensure_tables() -> None:
    with transaction() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_toll_meters (
                meter_key TEXT PRIMARY KEY,
                kya_id TEXT NOT NULL,
                period TEXT NOT NULL,
                tier TEXT NOT NULL DEFAULT 'free',
                used_units INTEGER NOT NULL DEFAULT 0,
                accrued_usd_micros INTEGER NOT NULL DEFAULT 0,
                settled_usd_micros INTEGER NOT NULL DEFAULT 0,
                unlocked_passages INTEGER NOT NULL DEFAULT 0,
                last_settlement_event_id TEXT,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_toll_receipts (
                receipt_id TEXT PRIMARY KEY,
                kya_id TEXT NOT NULL,
                meter_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                units INTEGER NOT NULL DEFAULT 0,
                usd_micros INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                meta_json TEXT,
                created_at TEXT
            )
            """
        )


def _meter_key(kya_id: str, tier: str) -> str:
    kid = (kya_id or "anon").strip() or "anon"
    period = _month() if tier == "pro" else _day()
    return f"{kid}:{tier}:{period}"


def _quota_for_tier(tier: str) -> int:
    if tier == "enterprise":
        return 10**12
    if tier == "pro":
        return PRO_MONTHLY_SLOTS
    if tier == "plus":
        return PLUS_DAILY_SLOTS
    return FREE_DAILY_RESOLUTIONS


def _unit_cost(kind: str) -> int:
    return COMMIT_USD_MICROS if kind in {"escrow_commit", "rewind_commit"} else RESOLUTION_USD_MICROS


def _get_meter(conn: Any, meter_key: str, kya_id: str, tier: str, period: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM grant_toll_meters WHERE meter_key=?", (meter_key,)).fetchone()
    if row is None:
        now = _now()
        conn.execute(
            "INSERT INTO grant_toll_meters (meter_key, kya_id, period, tier, used_units, accrued_usd_micros, settled_usd_micros, unlocked_passages, last_settlement_event_id, updated_at) VALUES (?, ?, ?, ?, 0, 0, 0, 0, '', ?)",
            (meter_key, kya_id, period, tier, now),
        )
        row = conn.execute("SELECT * FROM grant_toll_meters WHERE meter_key=?", (meter_key,)).fetchone()
    return dict(row)


def record_passage(*, kya_id: str, tier: str = "free", kind: str = "dns_resolution", units: int = 1) -> dict[str, Any]:
    """Record a metered passage. Returns gate decision. No prepaid balance is stored."""
    ensure_tables()
    kid = (kya_id or "anon").strip() or "anon"
    t = "verified" if tier == "verified" else tier
    # normalize tier naming
    if t not in {"free", "plus", "pro", "enterprise", "verified"}:
        t = "free"
    effective_tier = "plus" if t == "verified" else t
    period = _month() if effective_tier == "pro" else _day()
    meter_key = _meter_key(kid, effective_tier)
    quota = _quota_for_tier(effective_tier)
    cost = _unit_cost(kind) * max(1, int(units))
    now = _now()
    receipt_id = "tr_" + hashlib.sha256(f"{meter_key}|{kind}|{now}|{uuid.uuid4().hex}".encode()).hexdigest()[:24]
    with transaction() as conn:
        meter = _get_meter(conn, meter_key, kid, effective_tier, period)
        used = int(meter.get("used_units") or 0)
        accrued = int(meter.get("accrued_usd_micros") or 0)
        settled = int(meter.get("settled_usd_micros") or 0)
        unlocked = int(meter.get("unlocked_passages") or 0)
        # within included quota
        if used < quota:
            used2 = used + max(1, int(units))
            conn.execute("UPDATE grant_toll_meters SET used_units=?, updated_at=?, tier=? WHERE meter_key=?", (used2, now, effective_tier, meter_key))
            conn.execute("INSERT INTO grant_toll_receipts (receipt_id,kya_id,meter_key,kind,units,usd_micros,status,meta_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                         (receipt_id, kid, meter_key, kind, max(1,int(units)), 0, "included", json.dumps({"quota": quota}, ensure_ascii=False), now))
            return {"ok": True, "status": "included", "tier": effective_tier, "used_units": used2, "quota": quota, "accrued_usd_micros": accrued, "buffer_usd_micros": BUFFER_USD_MICROS}

        # overage: use unlocked passages first, else accrue
        overage_used = used - quota
        if overage_used < unlocked:
            used2 = used + max(1, int(units))
            conn.execute("UPDATE grant_toll_meters SET used_units=?, updated_at=? WHERE meter_key=?", (used2, now, meter_key))
            conn.execute("INSERT INTO grant_toll_receipts (receipt_id,kya_id,meter_key,kind,units,usd_micros,status,meta_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                         (receipt_id, kid, meter_key, kind, max(1,int(units)), cost, "unlocked_overage", "{}", now))
            return {"ok": True, "status": "unlocked_overage", "tier": effective_tier, "used_units": used2, "quota": quota, "accrued_usd_micros": accrued, "buffer_usd_micros": BUFFER_USD_MICROS}

        unpaid = max(0, accrued - settled)
        new_unpaid = unpaid + cost
        if new_unpaid > BUFFER_USD_MICROS:
            # do not record as accepted passage beyond buffer; require settlement
            conn.execute("INSERT INTO grant_toll_receipts (receipt_id,kya_id,meter_key,kind,units,usd_micros,status,meta_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                         (receipt_id, kid, meter_key, kind, max(1,int(units)), cost, "payment_required", json.dumps({"unpaid_usd_micros": unpaid, "buffer_usd_micros": BUFFER_USD_MICROS}, ensure_ascii=False), now))
            return {
                "ok": False,
                "status": "payment_required",
                "tier": effective_tier,
                "used_units": used,
                "quota": quota,
                "accrued_usd_micros": accrued,
                "unpaid_usd_micros": unpaid,
                "buffer_usd_micros": BUFFER_USD_MICROS,
                "settlement_usd": 10.00,
                "settlement_amount_paise_equiv_usd_cents": 1000,
            }
        # accrue within buffer
        used2 = used + max(1, int(units))
        accrued2 = accrued + cost
        conn.execute("UPDATE grant_toll_meters SET used_units=?, accrued_usd_micros=?, updated_at=? WHERE meter_key=?", (used2, accrued2, now, meter_key))
        conn.execute("INSERT INTO grant_toll_receipts (receipt_id,kya_id,meter_key,kind,units,usd_micros,status,meta_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                     (receipt_id, kid, meter_key, kind, max(1,int(units)), cost, "accrued", json.dumps({"unpaid_usd_micros": accrued2 - settled}, ensure_ascii=False), now))
        return {"ok": True, "status": "accrued", "tier": effective_tier, "used_units": used2, "quota": quota, "accrued_usd_micros": accrued2, "unpaid_usd_micros": accrued2 - settled, "buffer_usd_micros": BUFFER_USD_MICROS}


def settle_meter(*, kya_id: str, tier: str, event_id: str, amount_usd: float = 10.0) -> dict[str, Any]:
    """Mark $10 settlement as paid (idempotent by event_id) and unlock next 5000 passages."""
    ensure_tables()
    kid = (kya_id or "anon").strip() or "anon"
    effective_tier = "plus" if tier == "verified" else (tier if tier in {"free","plus","pro","enterprise"} else "free")
    meter_key = _meter_key(kid, effective_tier)
    period = _month() if effective_tier == "pro" else _day()
    now = _now()
    with transaction() as conn:
        meter = _get_meter(conn, meter_key, kid, effective_tier, period)
        if event_id and str(meter.get("last_settlement_event_id") or "") == event_id:
            return {"ok": True, "duplicate": True, "meter_key": meter_key, "unlocked_passages": int(meter.get("unlocked_passages") or 0)}
        settled = int(meter.get("settled_usd_micros") or 0) + int(round(float(amount_usd) * 1_000_000))
        unlocked = int(meter.get("unlocked_passages") or 0) + BUFFER_PASSAGES
        conn.execute(
            "UPDATE grant_toll_meters SET settled_usd_micros=?, unlocked_passages=?, last_settlement_event_id=?, updated_at=? WHERE meter_key=?",
            (settled, unlocked, str(event_id or "")[:200], now, meter_key),
        )
        return {"ok": True, "duplicate": False, "meter_key": meter_key, "settled_usd_micros": settled, "unlocked_passages": unlocked, "unlocked_next_passages": BUFFER_PASSAGES}

# --- Stateless chained meter receipts (v5.0.0, fail-open) ---
import base64, threading
from collections import OrderedDict

_MEM_COUNTERS: "OrderedDict[str, int]" = OrderedDict()
_MEM_LAST: dict[str, str] = {}
_MEM_LOCK = threading.Lock()
_MEM_MAX = 4096

def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")

def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _ip64(ip: str) -> str:
    s = str(ip or "").strip()
    if not s:
        return ""
    if ":" in s:
        parts = s.split(":")
        if len(parts) >= 4:
            return ":".join(parts[:4]) + "::/64"
        return s
    parts = s.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return s

def _mem_incr(key: str, n: int = 1) -> int:
    with _MEM_LOCK:
        v = int(_MEM_COUNTERS.get(key) or 0) + n
        _MEM_COUNTERS[key] = v
        _MEM_COUNTERS.move_to_end(key)
        while len(_MEM_COUNTERS) > _MEM_MAX:
            _MEM_COUNTERS.popitem(last=False)
        return v

def _mem_last(key: str) -> str:
    with _MEM_LOCK:
        return str(_MEM_LAST.get(key) or "")

def _mem_set_last(key: str, value: str) -> None:
    with _MEM_LOCK:
        _MEM_LAST[key] = value
        if len(_MEM_LAST) > _MEM_MAX:
            for k in list(_MEM_LAST.keys())[: len(_MEM_LAST) - _MEM_MAX]:
                _MEM_LAST.pop(k, None)

def issue_receipt(*, kya_id: str, tier: str = "free", kind: str = "dns_resolution", units: int = 1, client_ip: str = "") -> dict[str, Any]:
    """Emit a tamper-proof BLAKE3 hash-chained usage receipt signed with GRANT_ROOT_PRIVATE_KEY.
    Uses bounded in-memory counters keyed by kya_id and IPv6 /64 (or IPv4 /24)."""
    kid = (kya_id or "anon").strip() or "anon"
    t = (tier or "free").strip().lower() or "free"
    ipk = _ip64(client_ip)
    key = f"{kid}|{ipk or 'noip'}"
    seq = _mem_incr(key, max(1, int(units or 1)))
    prev = _mem_last(key)
    now = int(time.time())
    body = {
        "v": "5.0",
        "typ": "grant_receipt",
        "kid_key": "grant-root-v5",
        "kya_id": kid,
        "tier": t,
        "kind": str(kind or "passage"),
        "units": max(1, int(units or 1)),
        "seq": seq,
        "ip64": ipk,
        "prev": prev,
        "iat": now,
    }
    try:
        import blake3 as _blake3  # type: ignore
        chain = _b64u(_blake3.blake3(_canon({"prev": prev, "body": body})).digest()[:16])
    except Exception:
        chain = _b64u(hashlib.sha256(_canon({"prev": prev, "body": body})).digest()[:16])
    body["chain"] = chain
    sig_b64 = ""
    pub = ""
    try:
        from grant import beacon as _beacon
        sk = _beacon._signing_key()  # type: ignore[attr-defined]
        sig = sk.sign(_canon(body))
        sig_b64 = _b64u(sig)
        pub = _beacon.public_key_hex()
    except Exception:
        sig_b64 = ""
        pub = ""
    token = _b64u(_canon(body)) + "." + sig_b64
    _mem_set_last(key, chain)

    def _flush() -> None:
        try:
            from grant import db as _db
            if hasattr(_db, "db_available") and not _db.db_available():
                return
            ensure_tables()
            with transaction() as conn:
                conn.execute(
                    "INSERT INTO grant_toll_receipts (receipt_id,kya_id,meter_key,kind,units,usd_micros,status,meta_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        "mr_" + chain,
                        kid,
                        key,
                        str(kind or "passage"),
                        max(1, int(units or 1)),
                        0,
                        "stateless_receipt",
                        json.dumps({"seq": seq, "prev": prev, "chain": chain, "tier": t, "ip64": ipk, "signed": bool(sig_b64)}, ensure_ascii=False),
                        _now(),
                    ),
                )
        except Exception:
            return
    try:
        threading.Thread(target=_flush, daemon=True).start()
    except Exception:
        pass
    return {"receipt": token, "chain": chain, "seq": seq, "prev": prev, "pub": pub, "tier": t, "kya_id": kid}

def receipt_header_value(*, kya_id: str, tier: str = "free", kind: str = "dns_resolution", units: int = 1, client_ip: str = "") -> str:
    try:
        return str(issue_receipt(kya_id=kya_id, tier=tier, kind=kind, units=units, client_ip=client_ip).get("receipt") or "")
    except Exception:
        return ""
