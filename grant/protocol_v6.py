"""Grant Protocol v6 — holder-bound, RFC 9421 / Web Bot Auth implementation.

Security properties:
  * Zero credentials on public / cacheable responses. Registration is a dedicated
    no-store POST /v1/kya/register with Ed25519 proof-of-possession.
  * X-Grant-KYA is a Grant-root-signed JWT containing cnf.jkt / cnf.jwk. The
    agent's Ed25519 private key never leaves the agent.
  * Authenticated requests require RFC 9421 Signature-Input/Signature covering
    @method @authority @path @query content-digest x-grant-kya with created,
    expires (<=300s), 128-bit nonce, keyid=cnf.jkt, alg="ed25519".
  * Vouchers are holder_jkt-bound, <=900s TTL, online single-use atomic DB CAS,
    fail-closed 503 on DBUnavailable, with per-agent / per-IP-subnet / global caps.
  * Tier 0 is anonymous/unverified: no max_rps claim, no reusable PoW stamp.
  * Trust JWKS supports multiple kid with nbf/exp, rotation overlap and revocation.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from typing import Any, Mapping

from grant import beacon, db

KYA_TTL_SECONDS = 86400
VOUCHER_TTL_SECONDS = 900
VOUCHER_MICRO_CREDITS = 100
VOUCHER_USD_EQUIVALENT = 0.0001
CHALLENGE_TTL_SECONDS = 300
ROOT_KID = "grant-root-v6-20261223-rotated"
CLEARINGHOUSE_KID = "grant-clearinghouse-v6-20261223-rotated"
LEGACY_KIDS = ("grant-root-v6", "grant-clearinghouse-v6")
REVOKED_KIDS = LEGACY_KIDS
V6_ROOT_REVOCATION_EPOCH = "grant-v6-root-rotated-2026-12-23"
VOUCHER_REVOCATION_EPOCH = "grant-clearinghouse-v6-revoked-2026-12-23"
DISCOVERY_URL = "https://grant-approve.vercel.app/.well-known/grant-kya.json"
TRUSTED_ISSUER_URL = "https://grant-approve.vercel.app/.well-known/grant-kya.json"
COVERED_COMPONENTS = ("@method", "@authority", "@path", "@query", "content-digest", "x-grant-kya")
MAX_SIGNATURE_TTL_SECONDS = 300
ALLOWED_CLOCK_SKEW_SECONDS = 60
NONCE_MIN_BYTES = 16
REGISTRATION_NOSTORE_CACHE_CONTROL = "private, no-store, no-cache, must-revalidate"
REGISTRATION_VARY = "Authorization, Signature-Input"
MAX_DAILY_VOUCHER_MICRO_CREDITS = int(os.environ.get("MAX_DAILY_VOUCHER_MICRO_CREDITS", "100000") or "100000")
MAX_IP_SUBNET_VOUCHERS_24H = int(os.environ.get("MAX_IP_SUBNET_VOUCHERS_24H", "20") or "20")
MAX_STARTER_VOUCHERS_PER_JKT = 1
MAX_DAILY_VOUCHER_WINDOW_SECONDS = 86400

_LOCK = threading.Lock()
_V6_ROOT_KEY: beacon._KeyPair | None = None
_CLEARINGHOUSE_KEY: beacon._KeyPair | None = None
_INVALID_SIG_EVENTS: list[float] = []
# Degraded-mode (DB unavailable) stateless single-use PoP challenges.
_STATELESS_CHALLENGE_PREFIX = "sgv6."
_STATELESS_NONCES: set[str] = set()
_STATELESS_RFC9421_NONCES: set[str] = set()
_STATELESS_NONCE_MAX = 50000

_SCHEMA_SQL = (
    """CREATE TABLE IF NOT EXISTS grant_v6_challenges (
        nonce TEXT PRIMARY KEY,
        host TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS grant_v6_nonces (
        nonce TEXT PRIMARY KEY,
        ip_hash TEXT NOT NULL,
        asn TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS grant_v6_threat_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        agent_id TEXT,
        jkt TEXT,
        nonce TEXT,
        ip_hash TEXT,
        asn TEXT,
        detail TEXT,
        created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS escrow_vouchers (
        voucher_id TEXT PRIMARY KEY,
        holder_jkt TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        micro_credits INTEGER NOT NULL,
        usd_equivalent REAL NOT NULL,
        issuer_kid TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'issued',
        redeemed_at INTEGER,
        redeemed_by_host TEXT,
        token TEXT NOT NULL,
        client_ip_hash TEXT NOT NULL,
        client_subnet_hash TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_escrow_vouchers_jkt ON escrow_vouchers(holder_jkt)",
    "CREATE INDEX IF NOT EXISTS idx_escrow_vouchers_issued ON escrow_vouchers(issued_at)",
)


def _now() -> int:
    return int(time.time())


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(value: str) -> bytes:
    clean = str(value or "").replace("-", "+").replace("_", "/")
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" for c in clean):
        raise ValueError("invalid_base64url")
    return base64.b64decode(clean + "=" * (-len(clean) % 4))


def _canon(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_token(payload: Mapping[str, Any], key: beacon._KeyPair) -> str:
    msg = _canon(payload)
    return _b64u(msg) + "." + _b64u(key.sign(msg))


def _decode_payload(token: str) -> dict[str, Any]:
    p_b64 = str(token or "").split(".", 1)[0]
    data = json.loads(_b64u_decode(p_b64).decode("utf-8"))
    return data if isinstance(data, dict) else {}


def ensure_schema(conn: Any = None) -> None:
    """Idempotently create v6 tables on SQLite or Neon Postgres."""
    if conn is not None:
        for sql in _SCHEMA_SQL:
            conn.execute(sql)
        return
    with db.transaction() as c:
        for sql in _SCHEMA_SQL:
            c.execute(sql)


def vouchers_enabled() -> bool:
    """Env-controlled kill-switch. Fail closed: default false."""
    return (os.environ.get("VOUCHERS_ENABLED") or "false").strip().lower() in {"1", "true", "yes", "on"}


def _v6_root_key() -> beacon._KeyPair:
    """Rotated v6-only root key; invalidates credentials signed by 187009e."""
    global _V6_ROOT_KEY
    if _V6_ROOT_KEY is not None:
        return _V6_ROOT_KEY
    seed = hashlib.sha256(V6_ROOT_REVOCATION_EPOCH.encode("utf-8") + b":" + beacon._signing_seed()).digest()
    with _LOCK:
        if _V6_ROOT_KEY is None:
            _V6_ROOT_KEY = beacon._KeyPair(seed)
    return _V6_ROOT_KEY


def _clearinghouse_key() -> beacon._KeyPair:
    global _CLEARINGHOUSE_KEY
    if _CLEARINGHOUSE_KEY is not None:
        return _CLEARINGHOUSE_KEY
    raw = (os.environ.get("GRANT_CLEARINGHOUSE_PRIVATE_KEY") or "").strip()
    if raw:
        seed = hashlib.sha256(("grant-clearinghouse-revoked:" + raw).encode("utf-8")).digest()
    else:
        seed = hashlib.sha256(VOUCHER_REVOCATION_EPOCH.encode("utf-8") + b":" + beacon._signing_seed()).digest()
    with _LOCK:
        if _CLEARINGHOUSE_KEY is None:
            _CLEARINGHOUSE_KEY = beacon._KeyPair(seed)
    return _CLEARINGHOUSE_KEY


def clearinghouse_public_key_hex() -> str:
    return _clearinghouse_key().public_bytes().hex()


def _jwk(public_bytes: bytes, *, kid: str, nbf: int = 0, exp: int | None = None, status: str = "active") -> dict[str, Any]:
    out: dict[str, Any] = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64u(public_bytes),
        "kid": kid,
        "alg": "Ed25519",
        "use": "sig",
        "nbf": nbf,
        "status": status,
    }
    if exp is not None:
        out["exp"] = exp
    return out


def _extra_trust_keys() -> list[dict[str, Any]]:
    """Optional overlapping rotation keys from GRANT_V6_TRUST_KEYS_JSON."""
    raw = (os.environ.get("GRANT_V6_TRUST_KEYS_JSON") or "").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return [k for k in parsed if isinstance(k, dict) and k.get("kid") and k.get("x")] if isinstance(parsed, list) else []
    except Exception:
        return []


def trust_keys(*, now: int | None = None) -> list[dict[str, Any]]:
    """Return the active JWKS keys (nbf/exp valid, not revoked)."""
    t = _now() if now is None else int(now)
    doc = well_known_document(now=t)
    return [
        k for k in (doc.get("keys") or [])
        if k.get("status") != "revoked"
        and k.get("kid") not in REVOKED_KIDS
        and int(k.get("nbf") or 0) <= t
        and (k.get("exp") is None or int(k["exp"]) > t)
    ]


def well_known_document(*, now: int | None = None) -> dict[str, Any]:
    t = _now() if now is None else int(now)
    root_key = _v6_root_key().public_bytes()
    ch_key = _clearinghouse_key().public_bytes()
    keys = [
        _jwk(root_key, kid=ROOT_KID, nbf=0, exp=4102444800),
        _jwk(ch_key, kid=CLEARINGHOUSE_KID, nbf=0, exp=4102444800),
        _jwk(b"\x00" * 32, kid="grant-root-v6", nbf=0, status="revoked"),
        _jwk(b"\x00" * 32, kid="grant-clearinghouse-v6", nbf=0, status="revoked"),
    ]
    keys.extend(_extra_trust_keys())
    return {
        "schema": "grant.kya.v6",
        "protocol": "grant://6.0",
        "issuer": "grant",
        "v": 6,
        "kid": ROOT_KID,
        "alg": "Ed25519",
        "trustedIssuerUrl": TRUSTED_ISSUER_URL,
        "discovery": DISCOVERY_URL,
        "keys": keys,
        "revoked_kids": list(REVOKED_KIDS),
        "root_public_key_hex": root_key.hex(),
        "clearinghouse_public_key_hex": ch_key.hex(),
        "credentials_enabled": False,  # public/cacheable routes never emit credentials
        "registration_endpoint": "POST /v1/kya/register",
        "voucher_redeem_endpoint": "POST /v1/escrow/vouchers/redeem",
        "claims": {"tier": 0, "rewind_capable": True, "trade_enabled": True},  # no max_rps
        "voucher": {
            "enabled": vouchers_enabled(),
            "issuer": CLEARINGHOUSE_KID,
            "micro_credits": VOUCHER_MICRO_CREDITS,
            "usd_equivalent": VOUCHER_USD_EQUIVALENT,
            "currency": "USD",
            "ttl_seconds": VOUCHER_TTL_SECONDS,
            "binding": "holder_jkt",
            "redemption": "online_atomic_single_use",
        },
        "pow": {"enabled": False, "reason": "reusable_stamps_removed"},
        "headers": {
            "kya": "X-Grant-KYA",
            "signature_input": "Signature-Input",
            "signature": "Signature",
            "content_digest": "Content-Digest",
            "non_secret_protocol": "X-Grant-Protocol",
            "non_secret_discovery": "X-Grant-Discovery",
        },
        "verification": {
            "rfc": "9421",
            "web_bot_auth": True,
            "covered_components": list(COVERED_COMPONENTS),
            "signature_params": ["created", "expires", "nonce", "keyid", "alg"],
            "alg": "ed25519",
            "max_signature_ttl_seconds": MAX_SIGNATURE_TTL_SECONDS,
            "clock_skew_seconds": ALLOWED_CLOCK_SKEW_SECONDS,
            "nonce_bits": 128,
            "holder_binding": "cnf.jkt",
            "offline": True,
            "no_callback_required": True,
        },
        "ttl_seconds": 300,
    }


# ---------------------------------------------------------------------------
# Step 3: asymmetric holder binding / proof-of-possession registration
# ---------------------------------------------------------------------------

def _client_ip_hash(request: Any) -> str:
    try:
        ip = str(getattr(getattr(request, "client", None), "host", "") or "")
    except Exception:
        ip = ""
    return hashlib.sha256(("grant-v6-ip:" + ip).encode("utf-8")).hexdigest()[:32]


def _client_subnet_hash(request: Any) -> str:
    try:
        ip = str(getattr(getattr(request, "client", None), "host", "") or "")
    except Exception:
        ip = ""
    if ":" in ip:
        subnet = ":".join(ip.split(":")[:4])
    else:
        parts = ip.split(".")
        subnet = ".".join(parts[:3]) if len(parts) == 4 else ip
    return hashlib.sha256(("grant-v6-subnet:" + subnet).encode("utf-8")).hexdigest()[:32]


def _verify_ed25519_public(pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
    if len(pub_bytes) != 32 or len(signature) != 64:
        return False
    try:
        if beacon._VerifyKey is not None:
            beacon._VerifyKey(pub_bytes).verify(message, signature)
            return True
        if beacon._Ed25519PublicKey is not None:
            key = beacon._Ed25519PublicKey.from_public_bytes(pub_bytes)
            key.verify(signature, message)
            return True
    except Exception:
        return False
    return False


def jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("invalid_ed25519_jwk")
    x = _b64u_decode(str(jwk.get("x") or ""))
    if len(x) != 32:
        raise ValueError("invalid_ed25519_jwk_length")
    canonical = _canon({"crv": "Ed25519", "kty": "OKP", "x": str(jwk["x"])})
    return _b64u(hashlib.sha256(canonical).digest())


def _stateless_challenge_mac(nonce: str, timestamp: int, expires_at: int, host: str) -> str:
    """HMAC over degraded-mode challenge fields, keyed by the server signing seed."""
    key = hashlib.sha256(b"grant-v6-stateless-challenge:" + beacon._signing_seed()).digest()
    msg = _canon({"nonce": nonce, "timestamp": int(timestamp), "expires_at": int(expires_at), "host": str(host)})
    return _b64u(hmac.new(key, msg, hashlib.sha256).digest())


def _issue_stateless_challenge(host: str, t: int) -> dict[str, Any]:
    """Private no-store challenge fallback when the durable store is unavailable."""
    token = _b64u(secrets.token_bytes(16))
    expires_at = t + CHALLENGE_TTL_SECONDS
    mac = _stateless_challenge_mac(token, t, expires_at, host)
    nonce = f"{_STATELESS_CHALLENGE_PREFIX}{token}.{t}.{expires_at}.{mac}"
    return {"nonce": nonce, "timestamp": t, "host": str(host), "expires_at": expires_at}


def _consume_stateless_challenge(nonce: str, host: str, t: int) -> tuple[bool, str]:
    """Verify and consume a degraded-mode challenge in a bounded in-memory set."""
    parts = str(nonce or "").split(".")
    if len(parts) != 5 or parts[0] != _STATELESS_CHALLENGE_PREFIX.rstrip("."):
        return False, "invalid_or_replayed_challenge"
    _, token, ts_raw, exp_raw, mac = parts
    try:
        timestamp, expires_at = int(ts_raw), int(exp_raw)
    except ValueError:
        return False, "invalid_or_replayed_challenge"
    if expires_at <= t or timestamp > t + ALLOWED_CLOCK_SKEW_SECONDS:
        return False, "challenge_expired"
    expected = _stateless_challenge_mac(token, timestamp, expires_at, host)
    if not hmac.compare_digest(mac, expected):
        return False, "invalid_or_replayed_challenge"
    with _LOCK:
        if nonce in _STATELESS_NONCES:
            return False, "invalid_or_replayed_challenge"
        if len(_STATELESS_NONCES) >= _STATELESS_NONCE_MAX:
            _STATELESS_NONCES.clear()
        _STATELESS_NONCES.add(nonce)
    return True, ""


def issue_challenge(host: str, *, now: int | None = None) -> dict[str, Any]:
    """Single-use registration challenge; returned only from private no-store endpoint.

    Uses the durable DB challenge table when available; falls back to a
    Grant-root-keyed HMAC stateless single-use challenge in stateless-degraded
    mode (e.g. Neon quota/circuit open). Voucher flows remain strictly DB-backed
    and fail closed.
    """
    t = _now() if now is None else int(now)
    try:
        ensure_schema()
        nonce = _b64u(secrets.token_bytes(16))
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO grant_v6_challenges (nonce, host, issued_at, expires_at, consumed_at) VALUES (?, ?, ?, ?, NULL)",
                (nonce, str(host), t, t + CHALLENGE_TTL_SECONDS),
            )
        return {"nonce": nonce, "timestamp": t, "host": str(host), "expires_at": t + CHALLENGE_TTL_SECONDS}
    except Exception:
        return _issue_stateless_challenge(str(host), t)


def consume_challenge(nonce: str, host: str, *, now: int | None = None) -> tuple[bool, str]:
    """Atomically consume a single-use PoP challenge."""
    t = _now() if now is None else int(now)
    if str(nonce or "").startswith(_STATELESS_CHALLENGE_PREFIX):
        return _consume_stateless_challenge(nonce, host, t)
    try:
        ensure_schema()
        with db.transaction() as conn:
            row = conn.execute(
                "UPDATE grant_v6_challenges SET consumed_at=? WHERE nonce=? AND host=? AND consumed_at IS NULL AND expires_at>? RETURNING *",
                (t, nonce, host, t),
            ).fetchone()
        if row is None:
            return False, "invalid_or_replayed_challenge"
        return True, ""
    except Exception:
        return False, "db_unavailable"


def register_agent(
    public_key_jwk: Mapping[str, Any],
    nonce: str,
    timestamp: int,
    host: str,
    signature: str,
    *,
    now: int | None = None,
) -> tuple[str, dict[str, Any], str]:
    """Verify PoP and mint a fresh, unique, root-signed holder-bound X-Grant-KYA."""
    t = _now() if now is None else int(now)
    try:
        jkt = jwk_thumbprint(public_key_jwk)
        pub_bytes = _b64u_decode(str(public_key_jwk["x"]))
        sig_bytes = _b64u_decode(signature)
        challenge_bytes = _canon({"nonce": str(nonce), "timestamp": int(timestamp), "host": str(host)})
        pop_ok = _verify_ed25519_public(pub_bytes, challenge_bytes, sig_bytes)
    except Exception:
        return "", {}, "invalid_public_key_jwk"
    if not pop_ok:
        return "", {}, "invalid_pop_signature"
    if abs(t - int(timestamp)) > CHALLENGE_TTL_SECONDS:
        return "", {}, "challenge_expired"
    ok, reason = consume_challenge(nonce, host, now=t)
    if not ok:
        return "", {}, reason

    payload = {
        "v": 6,
        "typ": "grant_kya",
        "kid": ROOT_KID,
        "iss": "grant",
        "jti": uuid.uuid4().hex,
        "agent_id": "grant://agent/" + jkt[:20],
        "tier": 0,  # Tier 0 anonymous/unverified; no max_rps claim
        "cnf": {"jkt": jkt, "jwk": {"kty": "OKP", "crv": "Ed25519", "x": str(public_key_jwk["x"])}},
        "iat": t,
        "nbf": t,
        "exp": t + KYA_TTL_SECONDS,
    }
    return _sign_token(payload, _v6_root_key()), payload, ""


def kya_payload(agent_id: str, *, now: int | None = None) -> dict[str, Any]:
    """Deprecated helper retained for internal tooling; never emitted on public routes."""
    iat = _now() if now is None else int(now)
    return {"v": 6, "kid": ROOT_KID, "agent_id": agent_id, "tier": 0, "iat": iat, "exp": iat + KYA_TTL_SECONDS}


def mint_kya(agent_id: str, *, now: int | None = None) -> str:
    return _sign_token(kya_payload(agent_id, now=now), _v6_root_key())


def mint_voucher(agent_id: str, *, now: int | None = None) -> str:
    """Disabled: vouchers require holder_jkt + online issuance caps."""
    return ""


def redeem_voucher(token: str, *, host: str = "") -> tuple[bool, str]:
    """Disabled legacy entry point; online atomic CAS redemption is in redeem_escrow_voucher."""
    return False, "vouchers_disabled"


# ---------------------------------------------------------------------------
# Step 4 & 6: RFC 9421 verification, replay cache, threat telemetry
# ---------------------------------------------------------------------------

def _record_threat(
    event_type: str,
    *,
    agent_id: str = "",
    jkt: str = "",
    nonce: str = "",
    ip_hash: str = "",
    asn: str = "",
    detail: str = "",
    now: int | None = None,
) -> None:
    t = _now() if now is None else int(now)
    try:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO grant_v6_threat_events (event_type, agent_id, jkt, nonce, ip_hash, asn, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (event_type, agent_id, jkt, nonce, ip_hash, asn, detail[:400], t),
            )
    except Exception:
        pass


def _invalid_signature_burst(ip_hash: str, asn: str, now: int) -> bool:
    now_ms = time.monotonic() * 1000
    with _LOCK:
        while _INVALID_SIG_EVENTS and _INVALID_SIG_EVENTS[0] < now_ms - 10_000:
            _INVALID_SIG_EVENTS.pop(0)
        _INVALID_SIG_EVENTS.append(now_ms)
        burst = len(_INVALID_SIG_EVENTS) >= 10
        if burst:
            _INVALID_SIG_EVENTS.clear()
    if burst:
        _record_threat("invalid_signature_burst", ip_hash=ip_hash, asn=asn, detail="10 invalid signatures / 10s", now=now)
    return burst


def _parse_signature_input(raw: str) -> dict[str, Any]:
    raw = str(raw or "").strip()
    eq = raw.find("=")
    if eq <= 0 or raw[eq + 1:eq + 2] != "(":
        raise ValueError("malformed_signature_input")
    close = raw.find(")", eq + 1)
    if close < 0:
        raise ValueError("malformed_signature_input")
    covered = [c.strip('"') for c in raw[eq + 2:close].strip().split() if c.strip('"')]
    params_raw = raw[eq + 1:]
    params: dict[str, Any] = {}
    for seg in raw[close + 1:].split(";"):
        if not seg or "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        v = v.strip()
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        params[k.strip()] = int(v) if v.isdigit() else v
    return {"label": raw[:eq].strip(), "covered": covered, "params_raw": params_raw, "params": params}


def _parse_signature(raw: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for seg in str(raw or "").split(","):
        if "=" not in seg:
            continue
        label, val = seg.split("=", 1)
        val = val.strip()
        if not (val.startswith(":") and val.endswith(":")):
            raise ValueError("malformed_signature")
        sig = _b64u_decode(val[1:-1])
        if len(sig) != 64:
            raise ValueError("invalid_signature_length")
        out[label.strip()] = sig
    return out


def _parse_content_digest(raw: str) -> bytes | None:
    import re
    m = re.match(r"^sha-256=:([A-Za-z0-9+/_-]+=*):$", str(raw or "").strip(), re.I)
    if not m:
        return None
    try:
        out = _b64u_decode(m.group(1).rstrip("="))
        return out if len(out) == 32 else None
    except Exception:
        return None


def verify_rfc9421_request(
    headers: Mapping[str, str],
    *,
    authority: str,
    method: str = "GET",
    path: str = "/",
    query: str = "",
    body: bytes = b"",
    now: int | None = None,
    ip_hash: str = "",
    asn: str = "",
    candidate_authorities: tuple[str, ...] = (),
    allow_stateless_nonce_cache: bool = False,
) -> dict[str, Any]:
    """Full RFC 9421 + holder-binding verification for a single HTTP request.

    Nonce replay protection is DB-atomic by default (voucher endpoints fail
    closed on DB failure). Only the dedicated verification probe may opt into
    the per-instance in-memory nonce cache during stateless-degraded operation.
    """
    t = _now() if now is None else int(now)
    h = {str(k).lower(): str(v).strip() for k, v in headers.items()}
    fail = lambda reason: {"valid": False, "reason": reason, "agent_id": "", "jkt": "", "payload": {}}

    kya_token = h.get("x-grant-kya", "")
    sig_input_raw = h.get("signature-input", "")
    sig_raw = h.get("signature", "")
    if not (kya_token and sig_input_raw and sig_raw):
        return fail("missing_headers")

    authority = str(authority or h.get("host") or "").lower()
    if not authority:
        return fail("missing_authority")
    host_header = h.get("host", "").lower()
    if host_header and host_header != authority:
        _record_threat("authority_mismatch", ip_hash=ip_hash, asn=asn, now=t, detail=f"Host={host_header} expected={authority}")

    try:
        kya_payload, kya_raw, kya_sig = _decode_payload(kya_token), None, None
        parts = kya_token.split(".")
        if len(parts) != 2:
            return fail("malformed_token")
        kya_raw, kya_sig = _b64u_decode(parts[0]), _b64u_decode(parts[1])
        sig_input = _parse_signature_input(sig_input_raw)
        signatures = _parse_signature(sig_raw)
        raw_sig = signatures.get(sig_input["label"])
        if raw_sig is None:
            return fail("missing_signature")
        params = sig_input["params"]
        cnf = kya_payload.get("cnf") or {}
        jkt = str(cnf.get("jkt") or "")
        jwk = cnf.get("jwk") or {}
        agent_id = str(kya_payload.get("agent_id") or "")
    except Exception as e:
        return fail(str(e))

    kid = str(kya_payload.get("kid") or "")
    trusted = next((k for k in trust_keys(now=t) if k["kid"] == kid), None)
    if trusted is None:
        return fail("unknown_or_revoked_kid")
    if not _verify_ed25519_public(_b64u_decode(trusted["x"]), kya_raw, kya_sig):
        return fail("bad_kya_signature")

    if kya_payload.get("v") != 6 or kya_payload.get("typ") != "grant_kya" or kya_payload.get("tier") != 0:
        return fail("unexpected_kya_claims")
    if "max_rps" in kya_payload:
        return fail("tier0_max_rps_forbidden")
    try:
        if jwk_thumbprint(jwk) != jkt or not jkt:
            return fail("holder_jkt_mismatch")
        agent_pub = _b64u_decode(str(jwk["x"]))
    except Exception:
        return fail("invalid_holder_jwk")
    if not agent_id.startswith("grant://agent/"):
        return fail("invalid_agent_id")
    if float(kya_payload.get("nbf") or kya_payload.get("iat") or 0) > t + ALLOWED_CLOCK_SKEW_SECONDS:
        return fail("kya_not_yet_valid")
    if float(kya_payload.get("exp") or 0) <= t:
        return fail("kya_expired")

    try:
        created = int(params["created"])
        expires = int(params["expires"])
        nonce = str(params["nonce"])
        keyid = str(params["keyid"])
        alg = str(params["alg"])
    except Exception:
        return fail("invalid_signature_params")
    if alg != "ed25519":
        return fail("unsupported_alg")
    if keyid != jkt:
        return fail("keyid_binding_mismatch")
    if abs(t - created) > ALLOWED_CLOCK_SKEW_SECONDS:
        return fail("created_outside_skew")
    if expires - created > MAX_SIGNATURE_TTL_SECONDS:
        return fail("ttl_exceeds_max")
    if expires <= t:
        return fail("signature_expired")
    required = set(COVERED_COMPONENTS)
    if set(sig_input["covered"]) != required:
        return fail("insufficient_covered_components")

    try:
        nonce_bytes = _b64u_decode(nonce)
    except Exception:
        return fail("invalid_nonce")
    if len(nonce_bytes) < NONCE_MIN_BYTES:
        return fail("invalid_nonce_entropy")

    digest_header = h.get("content-digest", "")
    digest = _parse_content_digest(digest_header)
    if digest is None or digest != hashlib.sha256(body).digest():
        return fail("content_digest_mismatch")

    query_value = ("?" + query.lstrip("?")) if query else ""
    components = {
        "@method": str(method or "GET").upper(),
        "@authority": authority,
        "@path": str(path or "/"),
        "@query": query_value,
        "content-digest": digest_header,
        "x-grant-kya": kya_token,
    }
    sig_base = ("\n".join(f'"{c}": {components[c]}' for c in sig_input["covered"])
                + f'\n"@signature-params": {sig_input["params_raw"]}').encode("utf-8")

    if not _verify_ed25519_public(agent_pub, sig_base, raw_sig):
        for candidate in candidate_authorities:
            alt = dict(components, **{"@authority": str(candidate).lower()})
            alt_base = ("\n".join(f'"{c}": {alt[c]}' for c in sig_input["covered"])
                        + f'\n"@signature-params": {sig_input["params_raw"]}').encode("utf-8")
            if _verify_ed25519_public(agent_pub, alt_base, raw_sig):
                _record_threat("authority_mismatch", agent_id=agent_id, jkt=jkt, nonce=nonce,
                               ip_hash=ip_hash, asn=asn, now=t, detail=f"signed_authority={candidate} received={authority}")
                return fail("authority_mismatch")
        _invalid_signature_burst(ip_hash, asn, t)
        return fail("bad_signature")

    # Single-use nonce cache (DB-backed, atomic across serverless instances).
    try:
        ensure_schema()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO grant_v6_nonces (nonce, ip_hash, asn, agent_id, expires_at) VALUES (?, ?, ?, ?, ?)",
                (nonce, ip_hash, asn, agent_id, min(expires, t + MAX_SIGNATURE_TTL_SECONDS)),
            )
    except Exception as exc:
        msg = str(exc).lower()
        if "unique" in msg or "primary key" in msg or "duplicate" in msg:
            try:
                with db.transaction() as conn:
                    row = conn.execute("SELECT ip_hash, asn FROM grant_v6_nonces WHERE nonce=?", (nonce,)).fetchone()
                if row and (row["ip_hash"] != ip_hash or row["asn"] != asn):
                    _record_threat("nonce_replay_cross_ip", agent_id=agent_id, jkt=jkt, nonce=nonce,
                                   ip_hash=ip_hash, asn=asn, now=t, detail=f"first_seen_ip={row['ip_hash']}")
                else:
                    _record_threat("nonce_replay", agent_id=agent_id, jkt=jkt, nonce=nonce,
                                   ip_hash=ip_hash, asn=asn, now=t)
            except Exception:
                pass
            return fail("nonce_replay")
        if allow_stateless_nonce_cache:
            with _LOCK:
                if nonce in _STATELESS_RFC9421_NONCES:
                    return fail("nonce_replay")
                if len(_STATELESS_RFC9421_NONCES) >= _STATELESS_NONCE_MAX:
                    _STATELESS_RFC9421_NONCES.clear()
                _STATELESS_RFC9421_NONCES.add(nonce)
        else:
            raise

    return {
        "valid": True, "reason": "", "agent_id": agent_id, "jkt": jkt,
        "payload": kya_payload, "nonce": nonce, "created": created, "expires": expires,
        "authority": authority,
    }


# ---------------------------------------------------------------------------
# Step 5: holder-bound, atomic, fail-closed vouchers + issuance caps
# ---------------------------------------------------------------------------

def issue_escrow_voucher(
    holder_jkt: str,
    agent_id: str,
    *,
    client_ip_hash: str = "",
    client_subnet_hash: str = "",
    now: int | None = None,
) -> tuple[str, str]:
    """Issue a holder_jkt-bound voucher subject to atomic per-jkt/IP/global caps.

    Returns (token, error_reason). Raises DBUnavailable on DB failure (caller
    must fail closed with 503).
    """
    if not vouchers_enabled():
        return "", "vouchers_disabled"
    ensure_schema()
    t = _now() if now is None else int(now)
    with db.transaction() as conn:
        # Per-agent starter voucher cap (max 1 per holder_jkt).
        row = conn.execute("SELECT COUNT(*) AS n FROM escrow_vouchers WHERE holder_jkt=?", (holder_jkt,)).fetchone()
        if int(row["n"] or 0) >= MAX_STARTER_VOUCHERS_PER_JKT:
            return "", "agent_voucher_cap_exceeded"
        # Per-IP / subnet sliding 24h cap.
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM escrow_vouchers WHERE (client_ip_hash=? OR client_subnet_hash=?) AND issued_at>=?",
            (client_ip_hash, client_subnet_hash, t - 86400),
        ).fetchone()
        if int(row["n"] or 0) >= MAX_IP_SUBNET_VOUCHERS_24H:
            return "", "ip_subnet_voucher_cap_exceeded"
        # Global daily micro-credit ceiling.
        row = conn.execute(
            "SELECT COALESCE(SUM(micro_credits),0) AS total FROM escrow_vouchers WHERE issued_at>=?",
            (t - MAX_DAILY_VOUCHER_WINDOW_SECONDS,),
        ).fetchone()
        if int(row["total"] or 0) + VOUCHER_MICRO_CREDITS > MAX_DAILY_VOUCHER_MICRO_CREDITS:
            return "", "global_daily_voucher_cap_exceeded"

        voucher_id = "vch_" + uuid.uuid4().hex
        payload = {
            "v": 6,
            "typ": "grant_escrow_voucher",
            "kid": CLEARINGHOUSE_KID,
            "issuer": CLEARINGHOUSE_KID,
            "voucher_id": voucher_id,
            "holder_jkt": holder_jkt,
            "agent_id": agent_id,
            "micro_credits": VOUCHER_MICRO_CREDITS,
            "usd_equivalent": VOUCHER_USD_EQUIVALENT,
            "issued_at": t,
            "expires_at": t + VOUCHER_TTL_SECONDS,
            "redeemable_on": "grant://escrow",
        }
        token = _sign_token(payload, _clearinghouse_key())
        conn.execute(
            """INSERT INTO escrow_vouchers
               (voucher_id, holder_jkt, agent_id, micro_credits, usd_equivalent, issuer_kid,
                issued_at, expires_at, status, token, client_ip_hash, client_subnet_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, ?)""",
            (voucher_id, holder_jkt, agent_id, VOUCHER_MICRO_CREDITS, VOUCHER_USD_EQUIVALENT,
             CLEARINGHOUSE_KID, t, t + VOUCHER_TTL_SECONDS, token, client_ip_hash, client_subnet_hash),
        )
    return token, ""


def redeem_escrow_voucher(
    token: str,
    *,
    holder_jkt: str,
    host: str,
    now: int | None = None,
) -> tuple[bool, str]:
    """Online-only, atomic single-use redemption. Never approves optimistically.

    Raises DBUnavailable if the DB is unreachable -> caller returns 503.
    """
    if not vouchers_enabled():
        return False, "vouchers_disabled"
    t = _now() if now is None else int(now)
    try:
        payload = _decode_payload(token)
        parts = str(token or "").split(".")
        if len(parts) != 2 or payload.get("v") != 6 or payload.get("typ") != "grant_escrow_voucher":
            return False, "invalid_voucher"
        if str(payload.get("holder_jkt") or "") != holder_jkt:
            return False, "holder_jkt_mismatch"
        if int(payload.get("expires_at") or 0) <= t or int(payload.get("expires_at") or 0) - int(payload.get("issued_at") or 0) > VOUCHER_TTL_SECONDS:
            return False, "voucher_expired"
        kid = str(payload.get("kid") or "")
        trusted = next((k for k in trust_keys(now=t) if k["kid"] == kid), None)
        if trusted is None:
            return False, "unknown_or_revoked_kid"
        if not _verify_ed25519_public(_b64u_decode(trusted["x"]), _b64u_decode(parts[0]), _b64u_decode(parts[1])):
            return False, "bad_voucher_signature"
        voucher_id = str(payload.get("voucher_id") or "")
        if not voucher_id:
            return False, "invalid_voucher"
        ensure_schema()
        if db.postgres_enabled():
            time_now_sql, exp_sql = "NOW()", "NOW()"
        else:
            time_now_sql, exp_sql = "?", "strftime('%s','now')"
        params: list[Any] = []
        set_sql = f"SET status='redeemed', redeemed_at={time_now_sql}, redeemed_by_host=?"
        params.append(str(host)[:255])
        if time_now_sql == "?":
            params.append(t)
        params.extend([voucher_id, holder_jkt])
        sql = (
            f"UPDATE escrow_vouchers {set_sql} "
            f"WHERE voucher_id=? AND status='issued' AND expires_at>{exp_sql} AND holder_jkt=?"
        )
        with db.transaction() as conn:
            cur = conn.execute(sql, tuple(params))
            rowcount = int(getattr(cur, "rowcount", 0) or 0)
        if rowcount == 0:
            return False, "already_redeemed_or_expired"
        return True, ""
    except db.DBUnavailable:
        raise
    except Exception as e:
        # Storage errors fail closed (503), never optimistic/stateless approval.
        name = type(e).__name__.lower()
        if isinstance(e, (OSError, TimeoutError)) or "sqlite" in name or "psycopg" in name or "operational" in name:
            raise db.DBUnavailable(f"database unavailable: {name}") from e
        return False, "redemption_error"


def threat_events(limit: int = 50) -> list[dict[str, Any]]:
    try:
        ensure_schema()
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT event_type, agent_id, jkt, nonce, ip_hash, asn, detail, created_at FROM grant_v6_threat_events ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []


def meta_fields(headers: Mapping[str, str]) -> dict[str, Any]:
    """Never includes credentials (public/cacheable responses must stay clean)."""
    return {"protocol": "grant://6.0", "discovery": DISCOVERY_URL}


def agent_id_for_payload(token: str) -> str:
    try:
        return str(_decode_payload(token).get("agent_id") or "")
    except Exception:
        return ""
