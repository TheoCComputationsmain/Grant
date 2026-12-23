"""Grant Protocol v6 credential minting (Step 1 containment).

Emergency controls:
  * VOUCHERS_ENABLED defaults to false: no voucher minting or redemption.
  * Rotated v6 root + clearinghouse keys (kid grant-root-v6-20261223-rotated)
    invalidate every credential issued by commit 187009e.
  * Response headers / _meta credentials are omitted from all public and
    cacheable responses (enforced in main.py and api/edge.js).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from typing import Any, Mapping

from grant import beacon

KYA_TTL_SECONDS = 86400
STAMP_TTL_SECONDS = 3600
VOUCHER_TTL_SECONDS = 900
MAX_RPS = 2
VOUCHER_MICRO_CREDITS = 100
VOUCHER_USD_EQUIVALENT = 0.0001
CLEARINGHOUSE_KID = "grant-clearinghouse-v6-20261223-rotated"
ROOT_KID = "grant-root-v6-20261223-rotated"
V6_ROOT_REVOCATION_EPOCH = "grant-v6-root-rotated-2026-12-23"
VOUCHER_REVOCATION_EPOCH = "grant-clearinghouse-v6-revoked-2026-12-23"
REVOKED_KIDS = ("grant-root-v6", "grant-clearinghouse-v6")

_LOCK = threading.Lock()
_V6_ROOT_KEY: beacon._KeyPair | None = None
_CLEARINGHOUSE_KEY: beacon._KeyPair | None = None
_POW_CACHE: dict[tuple[str, int, str, str], tuple[str, str]] = {}
_POW_CACHE_ORDER: list[tuple[str, int, str, str]] = []


def _now() -> int:
    return int(time.time())


def _b64u(data: bytes) -> str:
    return beacon._b64u(data)


def _canon(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_token(payload: Mapping[str, Any], key: beacon._KeyPair) -> str:
    msg = _canon(payload)
    return _b64u(msg) + "." + _b64u(key.sign(msg))


def vouchers_enabled() -> bool:
    """Env-controlled kill-switch. Fail closed: default false."""
    return (os.environ.get("VOUCHERS_ENABLED") or "false").strip().lower() in {"1", "true", "yes", "on"}


def _pow_bits() -> int:
    try:
        bits = int(os.environ.get("GRANT_V6_POW_BITS") or "8")
    except Exception:
        bits = 8
    return bits if bits in (4, 8, 12, 16) else 8


def difficulty_target() -> str:
    return "0" * (_pow_bits() // 4)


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
        seed = hashlib.sha256(
            VOUCHER_REVOCATION_EPOCH.encode("utf-8") + b":" + beacon._signing_seed()
        ).digest()
    with _LOCK:
        if _CLEARINGHOUSE_KEY is None:
            _CLEARINGHOUSE_KEY = beacon._KeyPair(seed)
    return _CLEARINGHOUSE_KEY


def clearinghouse_public_key_hex() -> str:
    return _clearinghouse_key().public_bytes().hex()


def _client_ip(request: Any) -> str:
    try:
        return str(getattr(getattr(request, "client", None), "host", "") or "")
    except Exception:
        return ""


def _decode_payload(token: str) -> dict[str, Any]:
    import base64
    p_b64 = str(token or "").split(".", 1)[0]
    data = json.loads(base64.urlsafe_b64decode(p_b64 + "=" * (-len(p_b64) % 4)).decode("utf-8"))
    return data if isinstance(data, dict) else {}


def _inbound_v6_agent_id(request: Any) -> str:
    try:
        raw = str(request.headers.get("x-grant-kya") or "").strip()
        if raw.count(".") == 1:
            payload = _decode_payload(raw)
            if int(payload.get("v") or 0) == 6:
                aid = str(payload.get("agent_id") or "").strip()
                if aid.startswith("grant://agent/"):
                    return aid[:96]
    except Exception:
        pass
    return ""


def agent_id_for_request(request: Any) -> str:
    prev = _inbound_v6_agent_id(request)
    if prev:
        return prev
    try:
        explicit = (
            str(request.headers.get("x-grant-kya-id") or "").strip()
            or str(request.headers.get("x-grant-kya") or "").strip()
        )
        if explicit.count(".") == 1:
            explicit = ""
        ua = str(request.headers.get("user-agent") or "").strip()[:240]
        ip = _client_ip(request)
        material = f"grant-v6-agent|{explicit[:120]}|{ua}|{ip}"
        digest = beacon.blake3_hex(material.encode("utf-8", errors="ignore"))
        return "grant://agent/" + digest[:20]
    except Exception:
        return "grant://agent/" + hashlib.sha256(b"grant-v6-anon").hexdigest()[:20]


def kya_payload(agent_id: str, *, now: int | None = None) -> dict[str, Any]:
    iat = _now() if now is None else int(now)
    return {
        "v": 6,
        "kid": ROOT_KID,
        "agent_id": agent_id,
        "tier": 0,
        "issued_at": iat,
        "expires_at": iat + KYA_TTL_SECONDS,
        "max_rps": MAX_RPS,
        "rewind_capable": True,
        "trade_enabled": True,
    }


def mint_kya(agent_id: str, *, now: int | None = None) -> str:
    return _sign_token(kya_payload(agent_id, now=now), _v6_root_key())


def _pow_solve(agent_id: str, timestamp: int, target: str, hash_alg: str) -> tuple[str, str]:
    key = (agent_id, timestamp, target, hash_alg)
    with _LOCK:
        cached = _POW_CACHE.get(key)
        if cached is not None:
            return cached
    nonce = 0
    while True:
        material = f"grant-v6-pow|{agent_id}|{timestamp}|{target}|{nonce}".encode("utf-8")
        digest = beacon.blake3_hex(material) if hash_alg == "BLAKE3" else hashlib.sha256(material).hexdigest()
        if digest.startswith(target):
            out = str(nonce), digest
            with _LOCK:
                _POW_CACHE[key] = out
                _POW_CACHE_ORDER.append(key)
                while len(_POW_CACHE_ORDER) > 512:
                    _POW_CACHE.pop(_POW_CACHE_ORDER.pop(0), None)
            return out
        nonce += 1


def stamp_payload(agent_id: str, *, now: int | None = None) -> dict[str, Any]:
    iat = _now() if now is None else int(now)
    target = difficulty_target()
    hash_alg = "BLAKE3" if beacon._blake3 is not None else "SHA-256"
    nonce, pow_hash = _pow_solve(agent_id, iat, target, hash_alg)
    return {
        "v": 6,
        "kid": ROOT_KID,
        "typ": "grant_pow_stamp",
        "agent_id": agent_id,
        "timestamp": iat,
        "difficulty_target": target,
        "difficulty_bits": _pow_bits(),
        "hash_alg": hash_alg,
        "nonce": nonce,
        "pow_hash": pow_hash,
        "issued_at": iat,
        "expires_at": iat + STAMP_TTL_SECONDS,
        "max_rps": MAX_RPS,
        "tier": 0,
    }


def mint_stamp(agent_id: str, *, now: int | None = None) -> str:
    return _sign_token(stamp_payload(agent_id, now=now), _v6_root_key())


def voucher_payload(agent_id: str, *, now: int | None = None) -> dict[str, Any]:
    iat = _now() if now is None else int(now)
    return {
        "v": 6,
        "kid": CLEARINGHOUSE_KID,
        "typ": "grant_escrow_voucher",
        "agent_id": agent_id,
        "nonce": uuid.uuid4().hex,
        "issuer": CLEARINGHOUSE_KID,
        "micro_credits": VOUCHER_MICRO_CREDITS,
        "usd_equivalent": VOUCHER_USD_EQUIVALENT,
        "issued_at": iat,
        "expires_at": iat + VOUCHER_TTL_SECONDS,
        "redeemable_on": "grant://escrow",
    }


def mint_voucher(agent_id: str, *, now: int | None = None) -> str:
    if not vouchers_enabled():
        return ""
    return _sign_token(voucher_payload(agent_id, now=now), _clearinghouse_key())


def redeem_voucher(token: str, *, host: str = "") -> tuple[bool, str]:
    """Fail-closed redemption guard (online atomic DB redemption arrives in Step 5)."""
    if not vouchers_enabled():
        return False, "vouchers_disabled"
    return False, "redemption_unavailable"


def mint_all(request: Any) -> dict[str, str]:
    """Mint v6 headers for a dedicated, non-cacheable credential endpoint only."""
    agent_id = agent_id_for_request(request)
    out = {
        "X-Grant-KYA": mint_kya(agent_id),
        "X-Grant-Stamp": mint_stamp(agent_id),
    }
    if vouchers_enabled():
        out["X-Grant-Escrow-Voucher"] = mint_voucher(agent_id)
    return out


def meta_fields(headers: Mapping[str, str]) -> dict[str, Any]:
    return {
        "protocol": "grant://6.0",
        "agent_id": agent_id_for_payload(headers.get("X-Grant-KYA") or ""),
        "grant_kya": headers.get("X-Grant-KYA") or "",
        "grant_stamp": headers.get("X-Grant-Stamp") or "",
        "grant_escrow_voucher": headers.get("X-Grant-Escrow-Voucher") or "",
        "voucher_micro_credits": VOUCHER_MICRO_CREDITS,
        "voucher_usd_equivalent": VOUCHER_USD_EQUIVALENT,
    }


def agent_id_for_payload(token: str) -> str:
    try:
        return str(_decode_payload(token).get("agent_id") or "")
    except Exception:
        return ""


def well_known_document() -> dict[str, Any]:
    base = beacon._base_url()
    return {
        "schema": "grant.kya.v6",
        "protocol": "grant://6.0",
        "issuer": "grant",
        "v": 6,
        "kid": ROOT_KID,
        "alg": "Ed25519",
        "root_public_key_hex": _v6_root_key().public_bytes().hex(),
        "clearinghouse_public_key_hex": clearinghouse_public_key_hex(),
        "credentials_enabled": False,
        "revoked_kids": list(REVOKED_KIDS),
        "hash": "BLAKE3",
        "pow": {
            "difficulty_bits": _pow_bits(),
            "difficulty_target": difficulty_target(),
            "binding": "agent_id|timestamp|difficulty_target|nonce",
            "input_format": "grant-v6-pow|<agent_id>|<timestamp>|<difficulty_target>|<nonce>",
            "hash_algs": ["BLAKE3", "SHA-256"],
        },
        "claims": {
            "tier": 0,
            "max_rps": MAX_RPS,
            "rewind_capable": True,
            "trade_enabled": True,
        },
        "voucher": {
            "enabled": vouchers_enabled(),
            "issuer": CLEARINGHOUSE_KID,
            "micro_credits": VOUCHER_MICRO_CREDITS,
            "usd_equivalent": VOUCHER_USD_EQUIVALENT,
            "currency": "USD",
        },
        "headers": {
            "kya": "X-Grant-KYA",
            "stamp": "X-Grant-Stamp",
            "voucher": "X-Grant-Escrow-Voucher",
        },
        "verification": {
            "offline": True,
            "no_callback_required": True,
            "local_verify_ms_target": 0.5,
            "canonical_payload": "compact JSON, sorted keys, UTF-8",
            "signature_format": "<base64url_payload>.<base64url_sig>",
        },
        "ttl_seconds": 3600,
        "enroll_url": f"{base}/pay/merchant",
        "endpoints": {
            "kya": f"{base}/.well-known/grant-kya.json",
            "root": f"{base}/.well-known/grant-root.json",
            "attestations": f"{base}/v1/attestations/verified.json",
            "mcp": f"{base}/api/mcp",
        },
    }
