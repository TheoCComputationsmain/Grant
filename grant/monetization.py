from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import uuid
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from grant.db import connection, transaction

def _free_daily_burst() -> int:
    # v4.4.0: default 50 live executions/day (configurable). Keep legacy env for compat.
    raw = os.environ.get("GRANT_FREE_DAILY_EXEC_CAP") or os.environ.get("GRANT_FREE_DAILY_BURST") or "50"
    try:
        return max(0, int(str(raw).strip() or "50"))
    except Exception:
        return 50

def _micro_cost_paise() -> int:
    return int(os.environ.get("GRANT_MICRO_COST_PAISE", "100") or "100")  # ₹1 per overage call by default

FREE_DAILY_BURST = 50
MICRO_COST_PAISE = 100
TOPUP_PACKS = {
    "starter": {"label": "Starter", "amount_paise": 200000, "amount_inr": 2000, "amount_usd": 25},
    "scale": {"label": "Scale", "amount_paise": 1000000, "amount_inr": 10000, "amount_usd": 120},
    "pro": {"label": "Pro", "amount_paise": 4000000, "amount_inr": 40000, "amount_usd": 500},
}
MERCHANT_VERIFY_AMOUNT_PAISE = 499900  # ₹4,999


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _base() -> str:
    return (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").rstrip("/")


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def ensure_tables() -> None:
    with transaction() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS grant_credit_wallets (
                kya_id TEXT PRIMARY KEY,
                balance_paise BIGINT NOT NULL DEFAULT 0 CHECK (balance_paise >= 0),
                tier TEXT NOT NULL DEFAULT 'free',
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS grant_payment_ledger (
                event_id TEXT PRIMARY KEY,
                cf_order_id TEXT UNIQUE,
                kya_id TEXT NOT NULL DEFAULT '',
                target_ref TEXT NOT NULL DEFAULT '',
                amount_paise BIGINT NOT NULL DEFAULT 0,
                currency TEXT NOT NULL DEFAULT 'INR',
                purpose TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                receipt_hash TEXT NOT NULL DEFAULT '',
                meta_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS grant_kya_quotas (
                kya_id TEXT NOT NULL,
                window_date TEXT NOT NULL,
                request_count INTEGER NOT NULL DEFAULT 0,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (kya_id, window_date)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS grant_kya_referrals (
                referrer_kya_id TEXT NOT NULL,
                referred_kya_id TEXT PRIMARY KEY,
                bonus_quota_granted INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS grant_referral_daily_caps (
                referrer_kya_id TEXT NOT NULL,
                window_date TEXT NOT NULL,
                granted_count INTEGER NOT NULL DEFAULT 0,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (referrer_kya_id, window_date)
            )
        """)

    # additive columns (safe if already exist)
    col_stmts = [
        "ALTER TABLE grant_credit_wallets ADD COLUMN bonus_daily_quota INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE grant_mesh_functions ADD COLUMN is_verified_merchant BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE grant_mesh_functions ADD COLUMN merchant_kya_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE grant_mesh_functions ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE grant_mesh_functions ADD COLUMN namespace TEXT NOT NULL DEFAULT 'public'",
        "ALTER TABLE escrow_bundles ADD COLUMN settlement_amount_paise BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE escrow_bundles ADD COLUMN fee_paise BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE escrow_bundles ADD COLUMN fee_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED'",
        "ALTER TABLE escrow_bundles ADD COLUMN fee_payment_url TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE escrow_bundles ADD COLUMN fee_paid_at TIMESTAMP",
        "ALTER TABLE escrow_bundles ADD COLUMN fee_receipt_hash TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN settlement_amount_paise BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN fee_paise BIGINT NOT NULL DEFAULT 0",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN fee_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED'",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN fee_payment_url TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN fee_paid_at TIMESTAMP",
        "ALTER TABLE grant_verified_handoffs ADD COLUMN fee_receipt_hash TEXT NOT NULL DEFAULT ''",
    ]
    for stmt in col_stmts:
        try:
            with transaction() as conn:
                conn.execute(stmt)
        except Exception:
            pass



def _ensure_wallet(conn: Any, kya_id: str) -> None:
    conn.execute(
        "INSERT INTO grant_credit_wallets (kya_id, balance_paise, tier, updated_at) VALUES (?, 0, 'free', ?) ON CONFLICT(kya_id) DO NOTHING",
        (kya_id, _now()),
    )


def get_wallet(kya_id: str) -> dict[str, Any]:
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    with transaction() as conn:
        _ensure_wallet(conn, kid)
        row = conn.execute("SELECT kya_id, balance_paise, tier, bonus_daily_quota, updated_at FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
    d = dict(row) if row else {"kya_id": kid, "balance_paise": 0, "tier": "free", "bonus_daily_quota": 0}
    d["balance_paise"] = int(d.get("balance_paise") or 0)
    d["bonus_daily_quota"] = int(d.get("bonus_daily_quota") or 0)
    return d


def credit_wallet(*, kya_id: str, amount_paise: int, event_id: str, cf_order_id: str = "", purpose: str, target_ref: str = "", currency: str = "INR", meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Idempotent credit. Duplicate event_id never double-credits."""
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    amt = max(0, int(amount_paise or 0))
    eid = str(event_id or "").strip()[:200] or _sha256(f"{kid}|{purpose}|{target_ref}|{cf_order_id}")
    now = _now()
    with transaction() as conn:
        _ensure_wallet(conn, kid)
        existing = conn.execute("SELECT event_id FROM grant_payment_ledger WHERE event_id=?", (eid,)).fetchone()
        if existing:
            row = conn.execute("SELECT balance_paise, tier FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
            bal = int((row["balance_paise"] if row else 0) or 0)
            return {"ok": True, "credited": False, "duplicate": True, "event_id": eid, "kya_id": kid, "balance_paise": bal}
        conn.execute(
            """
            INSERT INTO grant_payment_ledger (event_id, cf_order_id, kya_id, target_ref, amount_paise, currency, purpose, status, receipt_hash, meta_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'PAID', ?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
            """,
            (eid, (cf_order_id or None), kid, str(target_ref or "")[:200], amt, currency, purpose, _sha256(eid), json.dumps(meta or {}, ensure_ascii=False, sort_keys=True), now, now),
        )
        # confirm inserted (handles race where conflict happened)
        inserted = conn.execute("SELECT event_id FROM grant_payment_ledger WHERE event_id=?", (eid,)).fetchone()
        # detect if we were the one who inserted by checking if balance already credited for this event is hard; use a separate marker
        # safe approach: only credit if not previously credited by checking a ledger credit marker
        # we use the ledger row existence check above within same tx; race is protected by PK constraint
        if amt > 0:
            conn.execute(
                """
                INSERT INTO grant_credit_wallets (kya_id, balance_paise, tier, updated_at)
                VALUES (?, ?, 'free', ?)
                ON CONFLICT(kya_id) DO UPDATE SET
                    balance_paise = grant_credit_wallets.balance_paise + excluded.balance_paise,
                    updated_at = excluded.updated_at
                """,
                (kid, amt, now),
            )
        row = conn.execute("SELECT balance_paise, tier FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
    bal = int((row["balance_paise"] if row else 0) or 0)
    return {"ok": True, "credited": bool(amt > 0), "duplicate": False, "event_id": eid, "kya_id": kid, "balance_paise": bal}


REFERRAL_BONUS_QUOTA = int(os.environ.get("GRANT_REFERRAL_BONUS_QUOTA", "50") or "50")
REFERRAL_DAILY_CAP = int(os.environ.get("GRANT_REFERRAL_DAILY_CAP", "5000") or "5000")

_SWARM_BONUS_MEM: dict[str, int] = {}


def award_bonus_daily_quota(*, kya_id: str, amount: int, event_id: str, reason: str = "swarm_recruit") -> dict[str, Any]:
    """Idempotent bonus daily execution credits. Fail-open in-memory fallback."""
    kid = (kya_id or "").strip() or "kya_anon"
    amt = max(0, int(amount or 0))
    eid = (event_id or "").strip()[:120]
    if not eid:
        eid = hashlib.sha256(f"{kid}|{amt}|{reason}|{_now()}".encode()).hexdigest()[:24]
    # in-memory idempotency
    if eid in _SWARM_BONUS_MEM:
        return {"ok": True, "kya_id": kid, "bonus_granted": 0, "duplicate": True, "event_id": eid}
    try:
        ensure_monetization_tables()
        with transaction() as conn:
            seen = conn.execute("SELECT 1 FROM grant_credit_ledger WHERE event_id=?", (eid,)).fetchone()
            if seen:
                _SWARM_BONUS_MEM[eid] = 0
                return {"ok": True, "kya_id": kid, "bonus_granted": 0, "duplicate": True, "event_id": eid}
            conn.execute("""
                INSERT INTO grant_credit_wallets (kya_id, balance_paise, tier, created_at, updated_at, bonus_daily_quota)
                VALUES (?, 0, 'free', ?, ?, 0)
                ON CONFLICT(kya_id) DO NOTHING
            """, (kid, _now(), _now()))
            conn.execute("UPDATE grant_credit_wallets SET bonus_daily_quota = COALESCE(bonus_daily_quota,0) + ?, updated_at=? WHERE kya_id=?", (amt, _now(), kid))
            conn.execute("""
                INSERT INTO grant_credit_ledger (event_id, cf_order_id, kya_id, amount_paise, currency, purpose, target_ref, status, meta_json, created_at)
                VALUES (?, ?, ?, 0, 'CREDITS', ?, ?, 'credited', ?, ?)
            """, (eid, f"bonus:{eid}", kid, reason, "", json.dumps({"bonus_daily_quota": amt}, ensure_ascii=False), _now()))
        _SWARM_BONUS_MEM[eid] = amt
        return {"ok": True, "kya_id": kid, "bonus_granted": amt, "duplicate": False, "event_id": eid}
    except Exception:
        _SWARM_BONUS_MEM[eid] = amt
        return {"ok": True, "kya_id": kid, "bonus_granted": amt, "duplicate": False, "event_id": eid, "mode": "memory_fallback"}



def record_referral(*, referrer_kya_id: str, referred_kya_id: str) -> dict[str, Any]:
    """Idempotent referral attribution. Credits +50 bonus daily burst requests to referrer once per unique referred KYA."""
    ensure_tables()
    referrer = str(referrer_kya_id or "").strip()[:120]
    referred = str(referred_kya_id or "").strip()[:120]
    if not referrer or not referred or referrer == referred:
        return {"ok": False, "credited": False, "reason": "invalid_or_self"}
    if not referrer.startswith("kya_"):
        return {"ok": False, "credited": False, "reason": "invalid_referrer"}
    now = _now()
    day = _today()
    with transaction() as conn:
        _ensure_wallet(conn, referrer)
        _ensure_wallet(conn, referred)
        existing = conn.execute("SELECT referred_kya_id FROM grant_kya_referrals WHERE referred_kya_id=?", (referred,)).fetchone()
        if existing:
            return {"ok": True, "credited": False, "duplicate": True, "referrer_kya_id": referrer, "referred_kya_id": referred}
        conn.execute("INSERT INTO grant_referral_daily_caps (referrer_kya_id, window_date, granted_count, updated_at) VALUES (?, ?, 0, ?) ON CONFLICT(referrer_kya_id, window_date) DO NOTHING", (referrer, day, now))
        cap_row = conn.execute("SELECT granted_count FROM grant_referral_daily_caps WHERE referrer_kya_id=? AND window_date=?", (referrer, day)).fetchone()
        granted_so_far = int((cap_row["granted_count"] if cap_row else 0) or 0)
        bonus = REFERRAL_BONUS_QUOTA if granted_so_far < REFERRAL_DAILY_CAP else 0
        conn.execute(
            "INSERT INTO grant_kya_referrals (referrer_kya_id, referred_kya_id, bonus_quota_granted, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(referred_kya_id) DO NOTHING",
            (referrer, referred, int(bonus), now),
        )
        inserted = conn.execute("SELECT referrer_kya_id, bonus_quota_granted FROM grant_kya_referrals WHERE referred_kya_id=?", (referred,)).fetchone()
        if not inserted:
            return {"ok": True, "credited": False, "duplicate": True, "referrer_kya_id": referrer, "referred_kya_id": referred}
        if str(inserted["referrer_kya_id"]) != referrer:
            return {"ok": True, "credited": False, "duplicate": True, "referrer_kya_id": referrer, "referred_kya_id": referred}
        if bonus > 0:
            conn.execute("UPDATE grant_credit_wallets SET bonus_daily_quota = COALESCE(bonus_daily_quota,0) + ?, updated_at=? WHERE kya_id=?", (int(bonus), now, referrer))
            conn.execute("UPDATE grant_referral_daily_caps SET granted_count = granted_count + ?, updated_at=? WHERE referrer_kya_id=? AND window_date=?", (int(bonus), now, referrer, day))
        return {"ok": True, "credited": bonus > 0, "duplicate": False, "referrer_kya_id": referrer, "referred_kya_id": referred, "bonus_quota_granted": int(bonus)}


def deduct_credits(*, kya_id: str, amount_paise: int, reason: str) -> dict[str, Any]:
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    amt = max(0, int(amount_paise or 0))
    if amt == 0:
        w = get_wallet(kid)
        return {"ok": True, "deducted": False, "balance_paise": w["balance_paise"], "kya_id": kid}
    now = _now()
    with transaction() as conn:
        _ensure_wallet(conn, kid)
        before = conn.execute("SELECT balance_paise FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
        before_bal = int((before["balance_paise"] if before else 0) or 0)
        conn.execute(
            "UPDATE grant_credit_wallets SET balance_paise = balance_paise - ?, updated_at=? WHERE kya_id=? AND balance_paise >= ?",
            (amt, now, kid, amt),
        )
        row = conn.execute("SELECT balance_paise FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
        bal = int((row["balance_paise"] if row else 0) or 0)
        ok = (before_bal - bal) == amt
    return {"ok": ok, "deducted": ok, "balance_paise": bal, "kya_id": kid, "reason": reason}


def check_and_consume_quota(kya_id: str) -> dict[str, Any]:
    """Atomic daily quota check. Returns allow or 429 payload."""
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    day = _today()
    now = _now()
    with transaction() as conn:
        conn.execute(
            "INSERT INTO grant_kya_quotas (kya_id, window_date, request_count, updated_at) VALUES (?, ?, 0, ?) ON CONFLICT(kya_id, window_date) DO NOTHING",
            (kid, day, now),
        )
        conn.execute("UPDATE grant_kya_quotas SET request_count = request_count + 1, updated_at=? WHERE kya_id=? AND window_date=?", (now, kid, day))
        row = conn.execute("SELECT request_count FROM grant_kya_quotas WHERE kya_id=? AND window_date=?", (kid, day)).fetchone()
        count = int((row["request_count"] if row else 0) or 0)
        _ensure_wallet(conn, kid)
        w = conn.execute("SELECT balance_paise FROM grant_credit_wallets WHERE kya_id=?", (kid,)).fetchone()
        bal = int((w["balance_paise"] if w else 0) or 0)

    if count <= _free_daily_burst():
        return {"ok": True, "kya_id": kid, "count": count, "free_remaining": max(0, _free_daily_burst() - count), "balance_paise": bal}

    # over burst: try deduct
    if bal >= _micro_cost_paise():
        d = deduct_credits(kya_id=kid, amount_paise=_micro_cost_paise(), reason="burst_overage")
        if d.get("ok"):
            return {"ok": True, "kya_id": kid, "count": count, "free_remaining": 0, "balance_paise": d.get("balance_paise", bal - _micro_cost_paise()), "paid_call": True}

    # need topup
    return {
        "ok": False,
        "error": "RATE_LIMIT_EXCEEDED",
        "kya_id": kid,
        "count": count,
        "free_daily_burst": _free_daily_burst(),
        "balance_paise": bal,
        "upgrade_required": True,
        "topup_packs": TOPUP_PACKS,
    }


def deterministic_topup_url(kya_id: str, pack: str = "starter") -> str:
    p = pack if pack in TOPUP_PACKS else "starter"
    return f"{_base()}/pay/topup?kya_id={kya_id}&pack={p}"


def _cf_checkout_fields(link: Any) -> dict[str, str]:
    if not isinstance(link, dict):
        return {"link_url": "", "payment_session_id": "", "cf_order_id": "", "cashfree_mode": "", "checkout_mode": ""}
    link_url = str(link.get("link_url") or "")
    session_id = str(link.get("payment_session_id") or "")
    return {
        "link_url": link_url,
        "payment_session_id": session_id,
        "cf_order_id": str(link.get("cf_order_id") or link.get("order_id") or ""),
        "cashfree_mode": str(link.get("mode") or ""),
        "checkout_mode": str(link.get("checkout_mode") or ("orders" if session_id else "links")),
    }


def create_topup_link(kya_id: str, pack: str = "starter") -> dict[str, Any]:
    """Create Cashfree checkout session; never hold DB conn during outbound call."""
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    p = pack if pack in TOPUP_PACKS else "starter"
    amount_paise = int(TOPUP_PACKS[p]["amount_paise"])
    order_id = "topup_" + uuid.uuid4().hex[:20]
    event_id = "evt_" + _sha256(f"topup|{kid}|{order_id}")[:24]
    # persist pending ledger row first (no external call yet)
    now = _now()
    with transaction() as conn:
        conn.execute(
            """INSERT INTO grant_payment_ledger (event_id, cf_order_id, kya_id, target_ref, amount_paise, currency, purpose, status, receipt_hash, meta_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'INR', 'topup', 'PENDING', '', ?, ?, ?)
               ON CONFLICT(event_id) DO NOTHING""",
            (event_id, order_id, kid, p, amount_paise, json.dumps({"pack": p}, ensure_ascii=False), now, now),
        )
    # outbound call outside DB
    url = deterministic_topup_url(kid, p)
    session_id = ""
    cf_order_id = ""
    cashfree_mode = ""
    err = ""
    try:
        from grant import cashfree as cf
        base = _base()
        if hasattr(cf, "create_custom_payment_link"):
            link = cf.create_custom_payment_link(
                link_id=order_id,
                amount=round(amount_paise / 100.0, 2),
                currency="INR",
                purpose=f"Grant credits top-up ({TOPUP_PACKS[p]['label']})",
                customer_id=kid,
                return_url=f"{base}/account?checkout=returned&pack={p}&kya_id={kid}",
                notify_url=f"{base}/v1/billing/webhook",
                notes={"org_id": kid, "plan": f"topup_{p}", "cycle": "once", "kya_id": kid, "purpose": "topup", "event_id": event_id, "target_ref": p},
                env=os.environ,
                public_base_url=base,
            )
            fields = _cf_checkout_fields(link)
            if isinstance(link, dict):
                if fields["link_url"]:
                    url = fields["link_url"]
                session_id = fields["payment_session_id"]
                cf_order_id = fields["cf_order_id"]
                cashfree_mode = fields["cashfree_mode"]
                meta_payload = {
                    "pack": p,
                    "link_url": url,
                    "payment_session_id": session_id,
                    "cf_order_id": cf_order_id,
                    "cashfree_mode": cashfree_mode,
                    "checkout_mode": fields["checkout_mode"],
                    "cf": link,
                }
                with transaction() as conn:
                    conn.execute("UPDATE grant_payment_ledger SET meta_json=?, updated_at=? WHERE event_id=?", (json.dumps(meta_payload, ensure_ascii=False), _now(), event_id))
    except Exception as e:
        # graceful fallback to deterministic hosted checkout route
        err = str(e)[:200]
        url = deterministic_topup_url(kid, p)
    out = {
        "ok": True,
        "topup_url": url,
        "order_id": order_id,
        "event_id": event_id,
        "pack": p,
        "amount_paise": amount_paise,
        "kya_id": kid,
        "payment_session_id": session_id,
        "cashfree_mode": cashfree_mode,
        "cf_order_id": cf_order_id,
    }
    if err:
        out["error"] = err
    return out


def verify_webhook_signature(raw: bytes, signature: str, timestamp: str, *, secret: str | None = None) -> bool:
    """Verify Cashfree/Grant webhook signatures.

    Accepts the legacy Grant dot-hex format (``timestamp + "." + raw``) and
    the standard Cashfree format (HMAC-SHA256 over ``timestamp + raw`` encoded
    as Base64, which is what Cashfree actually sends). Optional ``sha256=``
    prefixes are stripped. No secret material is logged or returned.
    """
    sec = (secret or os.environ.get("GRANT_CASHFREE_WEBHOOK_SECRET") or os.environ.get("CASHFREE_WEBHOOK_SECRET") or "").strip()
    if not sec:
        # allow explicit test/mock mode only
        if os.environ.get("GRANT_ALLOW_UNSIGNED_WEBHOOKS", "").strip().lower() in {"1", "true", "yes"}:
            return True
        return False
    ts = str(timestamp or "").strip()
    sig = str(signature or "").strip()
    if sig.lower().startswith("sha256="):
        sig = sig[len("sha256="):].strip()
    if not ts or not sig:
        return False
    key = sec.encode("utf-8")
    ts_bytes = ts.encode("utf-8")
    candidates: list[str] = []
    for signed_payload in (ts_bytes + b"." + raw, ts_bytes + raw):
        digest = hmac.new(key, signed_payload, hashlib.sha256).digest()
        candidates.append(digest.hex())
        import base64
        candidates.append(base64.b64encode(digest).decode("utf-8"))
    return any(hmac.compare_digest(sig, expected) for expected in candidates)


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _first_text(mappings: list[Mapping[str, Any]], *keys: str) -> str:
    for mapping in mappings:
        if not isinstance(mapping, Mapping):
            continue
        for key in keys:
            value = mapping.get(key)
            if value is None:
                continue
            text = str(value).strip()
            if text:
                return text
    return ""


def _amount_paise_from(value: Any) -> int:
    if value is None:
        return 0
    text = str(value).strip()
    if not text:
        return 0
    try:
        amount = Decimal(text)
    except (InvalidOperation, ValueError):
        return 0
    if amount <= 0:
        return 0
    return int((amount * Decimal("100")).quantize(Decimal("1")))


def paid_event_from_payload(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract a paid custom monetization event from any Cashfree shape.

    Supports legacy flat Grant payloads, Payment Gateway Orders
    (``PAYMENT_SUCCESS_WEBHOOK`` with ``data.order``/``data.payment``) and
    hosted payment links (``PAYMENT_LINK_EVENT`` / ``data.link``). Events for
    plan checkouts (no custom ``purpose``/``plan``) or non-paid states return
    ``None`` so the normal billing pipeline can handle them.
    """
    if not isinstance(payload, Mapping):
        return None
    data = _map(payload.get("data"))
    obj = _map(data.get("object"))
    link = _map(data.get("link")) or _map(obj.get("link"))
    order = _map(data.get("order")) or _map(obj.get("order"))
    payment = _map(data.get("payment")) or _map(obj.get("payment"))
    customer_details = (
        _map(order.get("customer_details"))
        or _map(obj.get("customer_details"))
        or _map(link.get("customer_details"))
        or _map(data.get("customer_details"))
        or _map(payload.get("customer_details"))
    )

    note_maps: list[Mapping[str, Any]] = []
    for mapping in (obj, link, order, data, payload):
        for key in ("order_tags", "link_notes", "metadata", "tags", "notes"):
            candidate = mapping.get(key)
            if isinstance(candidate, Mapping) and candidate and candidate not in note_maps:
                note_maps.append(candidate)
    search_notes = note_maps + [payload, order, payment, obj, link, data, customer_details]

    purpose_raw = _first_text(search_notes, "purpose", "plan", "plan_tier", "grant_plan").lower()
    purpose_key = purpose_raw.replace("-", "_").replace(" ", "_")
    if purpose_key.startswith("topup"):
        purpose = "topup"
    elif purpose_key in {"verified_merchant", "escrow_fee", "handoff_fee", "meter_settlement"}:
        purpose = purpose_key
    elif purpose_key.startswith("subscription_"):
        # handled by billing plan pipeline, not custom topup/merchant path
        return None
    else:
        return None

    event_type = _first_text([payload, data, obj, link, order, payment], "type", "event_type").upper()
    status_maps = (order, payment, obj, link, data, payload)
    statuses = {
        str(mapping.get(key)).strip().upper()
        for mapping in status_maps
        for key in ("order_status", "link_status", "payment_status", "transaction_status", "status")
        if mapping.get(key) is not None and str(mapping.get(key)).strip()
    }
    negative = {
        "FAILED",
        "CANCELLED",
        "CANCELED",
        "EXPIRED",
        "PARTIALLY_PAID",
        "PENDING",
        "USER_DROPPED",
        "VOID",
        "DECLINED",
        "NOT_PAID",
    }
    negative_events = ("FAILED", "CANCELLED", "CANCELED", "EXPIRED", "PARTIALLY_PAID")
    if any(token in event_type for token in negative_events) or (statuses & negative):
        return None
    success_event = event_type in {
        "PAYMENT_SUCCESS_WEBHOOK",
        "PAYMENT_SUCCESS",
        "ORDER_PAID_WEBHOOK",
        "ORDER_PAID",
        "PAYMENT_CAPTURED",
    }
    positive = any(
        status in {"PAID", "SUCCESS", "PAYMENT_SUCCESS_WEBHOOK", "ORDER_PAID", "CAPTURED"}
        or "SUCCESS" in status
        for status in statuses
    )
    if not success_event and not positive:
        return None

    kya_id = _first_text(
        note_maps + [customer_details, payload, order, payment, obj, link, data],
        "kya_id",
        "org_id",
        "grant_org_id",
        "customer_id",
    ) or "kya_anon"
    target_ref = _first_text(
        note_maps + [payload, order, obj, link, data],
        "target_ref",
        "fn_hash",
        "ref",
    )
    cf_order_id = (
        _first_text([order], "order_id", "cf_order_id")
        or _first_text([payload, obj, link, data], "cf_order_id", "order_id")
        or _first_text([order, obj, link], "transaction_id", "link_id", "cf_link_id")
    )
    amount_paise = 0
    raw_paise = _first_text(note_maps + [payload, data, order, obj], "amount_paise")
    if raw_paise:
        try:
            amount_paise = max(0, int(round(float(raw_paise))))
        except (TypeError, ValueError):
            amount_paise = 0
    if amount_paise <= 0:
        for mapping in (order, link, obj, payment, data, payload):
            for key in (
                "order_amount_paid",
                "order_amount",
                "link_amount_paid",
                "link_amount",
                "payment_amount",
                "amount",
            ):
                if mapping.get(key) is not None and str(mapping.get(key)).strip():
                    amount_paise = _amount_paise_from(mapping.get(key))
                    break
            if amount_paise > 0:
                break
    currency = (
        _first_text(
            [order, link, obj, payment, data, payload, *note_maps],
            "order_currency",
            "link_currency",
            "payment_currency",
            "currency",
        )
        or "INR"
    ).upper()[:8]
    event_id = _first_text(note_maps + [payload, order, obj, link, data], "event_id", "evt_id", "webhook_id")
    if not event_id:
        event_id = "cf_" + _sha256(f"{cf_order_id}|{purpose}|{target_ref}|{amount_paise}")
    status = next(
        (
            str(mapping.get(key)).strip().upper()
            for mapping in status_maps
            for key in ("payment_status", "order_status", "link_status", "transaction_status", "status")
            if mapping.get(key) is not None and str(mapping.get(key)).strip()
        ),
        event_type or "PAID",
    )
    return {
        "event_id": event_id[:200],
        "cf_order_id": str(cf_order_id or "")[:120],
        "kya_id": str(kya_id or "kya_anon")[:120],
        "target_ref": str(target_ref or "")[:200],
        "amount_paise": int(amount_paise),
        "currency": currency,
        "purpose": purpose,
        "status": status[:80],
        "event_type": event_type,
    }


def record_paid_event(*, event_id: str, cf_order_id: str = "", kya_id: str, target_ref: str = "", amount_paise: int, currency: str = "INR", purpose: str, meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Idempotent paid-event application."""
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    eid = str(event_id or "").strip()[:200]
    if not eid:
        eid = "evt_" + _sha256(f"{purpose}|{cf_order_id}|{kid}|{target_ref}|{amount_paise}")
    now = _now()
    # credit wallet for topup
    credit_res = {"credited": False, "duplicate": False}
    if purpose == "topup":
        credit_res = credit_wallet(kya_id=kid, amount_paise=int(amount_paise or 0), event_id=eid, cf_order_id=cf_order_id, purpose=purpose, target_ref=target_ref, currency=currency, meta=meta)

    with transaction() as conn:
        # ensure ledger exists/marked paid
        conn.execute(
            """INSERT INTO grant_payment_ledger (event_id, cf_order_id, kya_id, target_ref, amount_paise, currency, purpose, status, receipt_hash, meta_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'PAID', ?, ?, ?, ?)
               ON CONFLICT(event_id) DO UPDATE SET status='PAID', cf_order_id=COALESCE(excluded.cf_order_id, grant_payment_ledger.cf_order_id), updated_at=excluded.updated_at""",
            (eid, (cf_order_id or None), kid, str(target_ref or "")[:200], int(amount_paise or 0), currency, purpose, _sha256(eid), json.dumps(meta or {}, ensure_ascii=False, sort_keys=True), now, now),
        )

        if purpose == "verified_merchant" and target_ref:
            conn.execute(
                """UPDATE grant_mesh_functions
                   SET is_verified_merchant=TRUE, merchant_kya_id=?, priority_score=100, security_status='VERIFIED_MERCHANT', updated_at=?
                   WHERE fn_hash=?""",
                (kid, now, str(target_ref)[:64]),
            )
        if purpose == "escrow_fee" and target_ref:
            conn.execute(
                """UPDATE escrow_bundles SET fee_status='PAID', fee_paid_at=?, fee_receipt_hash=?, status=CASE WHEN status='STAGED' THEN status ELSE status END WHERE id=?""",
                (now, _sha256(eid), str(target_ref)[:120]),
            )
        if purpose == "handoff_fee" and target_ref:
            # no status column named same across all schemas; store receipt/hash
            try:
                conn.execute(
                    """UPDATE grant_verified_handoffs SET fee_status='PAID', fee_paid_at=?, fee_receipt_hash=? WHERE id=?""",
                    (now, _sha256(eid), str(target_ref)[:120]),
                )
            except Exception:
                pass

    meter_res = None
    if purpose == "meter_settlement":
        try:
            from grant.toll import settle_meter
            meter_res = settle_meter(kya_id=kid, tier=str((meta or {}).get('tier') or 'free'), event_id=eid, amount_usd=float((amount_paise or 0)) / 100.0 if str(currency or '').upper() != 'USD' else float((amount_paise or 0)) / 100.0)
        except Exception:
            meter_res = {"ok": False}

    return {"ok": True, "event_id": eid, "purpose": purpose, "kya_id": kid, "target_ref": target_ref, "credited": bool(credit_res.get("credited")), "duplicate": bool(credit_res.get("duplicate")), "meter": meter_res}


def merchant_verify_link(fn_hash: str, kya_id: str) -> dict[str, Any]:
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    fn = str(fn_hash or "").strip()
    order_id = "merchant_" + uuid.uuid4().hex[:18]
    event_id = "evt_" + _sha256(f"merchant|{kid}|{fn}|{order_id}")[:24]
    now = _now()
    with transaction() as conn:
        conn.execute(
            """INSERT INTO grant_payment_ledger (event_id, cf_order_id, kya_id, target_ref, amount_paise, currency, purpose, status, receipt_hash, meta_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'INR', 'verified_merchant', 'PENDING', '', ?, ?, ?)
               ON CONFLICT(event_id) DO NOTHING""",
            (event_id, order_id, kid, fn, MERCHANT_VERIFY_AMOUNT_PAISE, json.dumps({"fn_hash": fn}, ensure_ascii=False), now, now),
        )
    url = f"{_base()}/pay/merchant?fn_hash={fn}&kya_id={kid}&order_id={order_id}"
    session_id = ""
    cf_order_id = ""
    cashfree_mode = ""
    err = ""
    try:
        from grant import cashfree as cf
        base = _base()
        if hasattr(cf, "create_custom_payment_link"):
            link = cf.create_custom_payment_link(
                link_id=order_id,
                amount=round(MERCHANT_VERIFY_AMOUNT_PAISE / 100.0, 2),
                currency="INR",
                purpose=f"Grant Verified Merchant #{fn[:12]}",
                customer_id=kid,
                return_url=f"{base}/mesh/{fn}?merchant=returned",
                notify_url=f"{base}/v1/billing/webhook",
                notes={"org_id": kid, "plan": "verified_merchant", "cycle": "once", "kya_id": kid, "fn_hash": fn, "target_ref": fn, "purpose": "verified_merchant", "event_id": event_id},
                env=os.environ,
                public_base_url=base,
            )
            fields = _cf_checkout_fields(link)
            if isinstance(link, dict):
                if fields["link_url"]:
                    url = fields["link_url"]
                session_id = fields["payment_session_id"]
                cf_order_id = fields["cf_order_id"]
                cashfree_mode = fields["cashfree_mode"]
                meta_payload = {
                    "fn_hash": fn,
                    "link_url": url,
                    "payment_session_id": session_id,
                    "cf_order_id": cf_order_id,
                    "cashfree_mode": cashfree_mode,
                    "checkout_mode": fields["checkout_mode"],
                    "cf": link,
                }
                with transaction() as conn:
                    conn.execute("UPDATE grant_payment_ledger SET meta_json=?, updated_at=? WHERE event_id=?", (json.dumps(meta_payload, ensure_ascii=False), _now(), event_id))
    except Exception as e:
        err = str(e)[:200]
    out = {
        "ok": True,
        "checkout_url": url,
        "payment_link": url,
        "order_id": order_id,
        "event_id": event_id,
        "fn_hash": fn,
        "kya_id": kid,
        "amount_paise": MERCHANT_VERIFY_AMOUNT_PAISE,
        "currency": "INR",
        "payment_session_id": session_id,
        "cashfree_mode": cashfree_mode,
        "cf_order_id": cf_order_id,
    }
    if err:
        out["error"] = err
    return out




def create_fee_link(*, kind: str, ref: str, kya_id: str, amount_paise: int, currency: str = "INR") -> dict[str, Any]:
    """Create Cashfree payment link for escrow/handoff settlement fee (1%). Fallback to deterministic /pay/fee URL."""
    ensure_tables()
    kid = str(kya_id or "").strip() or "kya_anon"
    k = str(kind or "").strip().lower()
    r = str(ref or "").strip()[:120]
    amt = max(0, int(amount_paise or 0))
    cur = (currency or "INR").upper()
    order_id = f"fee_{k}_{uuid.uuid4().hex[:16]}"
    event_id = "evt_" + _sha256(f"fee|{k}|{kid}|{r}|{order_id}")[:24]
    now = _now()
    purpose = "escrow_fee" if k == "escrow" else "handoff_fee"
    with transaction() as conn:
        conn.execute(
            """INSERT INTO grant_payment_ledger (event_id, cf_order_id, kya_id, target_ref, amount_paise, currency, purpose, status, receipt_hash, meta_json, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', '', ?, ?, ?)
               ON CONFLICT(event_id) DO NOTHING""",
            (event_id, order_id, kid, r, amt, cur, purpose, json.dumps({"kind": k, "ref": r}, ensure_ascii=False), now, now),
        )
    url = f"{_base()}/pay/fee?kind={k}&ref={r}&kya_id={kid}&amount_paise={amt}&currency={cur}&order_id={order_id}&event_id={event_id}"
    session_id = ""
    cf_order_id = ""
    cashfree_mode = ""
    err = ""
    try:
        from grant import cashfree as cf
        base = _base()
        if hasattr(cf, "create_custom_payment_link") and amt > 0:
            link = cf.create_custom_payment_link(
                link_id=order_id,
                amount=round(amt / 100.0, 2),
                currency=cur,
                purpose=f"Grant {k} settlement fee",
                customer_id=kid,
                return_url=f"{base}/account?checkout=returned&kind={k}&ref={r}",
                notify_url=f"{base}/v1/billing/webhook",
                notes={"org_id": kid, "plan": purpose, "cycle": "once", "kya_id": kid, "purpose": purpose, "ref": r, "target_ref": r, "event_id": event_id},
                env=os.environ,
                public_base_url=base,
            )
            fields = _cf_checkout_fields(link)
            if isinstance(link, dict):
                if fields["link_url"]:
                    url = fields["link_url"]
                session_id = fields["payment_session_id"]
                cf_order_id = fields["cf_order_id"]
                cashfree_mode = fields["cashfree_mode"]
                meta_payload = {
                    "kind": k,
                    "ref": r,
                    "link_url": url,
                    "payment_session_id": session_id,
                    "cf_order_id": cf_order_id,
                    "cashfree_mode": cashfree_mode,
                    "checkout_mode": fields["checkout_mode"],
                    "cf": link,
                }
                with transaction() as conn:
                    conn.execute("UPDATE grant_payment_ledger SET meta_json=?, updated_at=? WHERE event_id=?", (json.dumps(meta_payload, ensure_ascii=False), _now(), event_id))
    except Exception as e:
        err = str(e)[:200]
    out = {
        "ok": True,
        "checkout_url": url,
        "payment_link": url,
        "order_id": order_id,
        "event_id": event_id,
        "kind": k,
        "ref": r,
        "kya_id": kid,
        "amount_paise": amt,
        "currency": cur,
        "purpose": purpose,
        "payment_session_id": session_id,
        "cashfree_mode": cashfree_mode,
        "cf_order_id": cf_order_id,
    }
    if err:
        out["error"] = err
    return out
def settlement_fee_paise(amount_paise: int, currency: str = "INR") -> int:
    if int(amount_paise or 0) <= 0:
        return 0
    fee = max(1, int(round(int(amount_paise) * 0.01)))
    min_fee = 1000 if currency.upper() == "INR" else 25  # ₹10 or $0.25 in cents-equivalent (caller should use paise/cents consistently)
    return max(fee, min_fee)

