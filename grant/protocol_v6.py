"""Grant Protocol v6: self-contained gStamp + KYA auto-minting.

Zero database reads/writes. Every crawler, indexer, or MCP agent touching the
Gateway receives three detached Ed25519 bearer headers:

  X-Grant-KYA              <b64url(canonical_json)>.<b64url(root_sig)>
  X-Grant-Stamp            <b64url(canonical_json)>.<b64url(root_sig)>  (BLAKE3 PoW)
  X-Grant-Escrow-Voucher   <b64url(canonical_json)>.<b64url(clearinghouse_sig)>

External verifiers need only /.well-known/grant-kya.json and standard Ed25519 +
BLAKE3/SHA-256 math; no Grant callback is required after the trust doc is cached.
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
VOUCHER_TTL_SECONDS = 86400
MAX_RPS = 2
VOUCHER_MICRO_CREDITS = 100
VOUCHER_USD_EQUIVALENT = 0.0001
CLEARINGHOUSE_KID = "grant-clearinghouse-v6"
ROOT_KID = "grant-root-v6"

_LOCK = threading.Lock()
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


def _pow_bits() -> int:
    try:
        bits = int(os.environ.get("GRANT_V6_POW_BITS") or "8")
    except Exception:
        bits = 8
    # Hex-nibble aligned difficulties keep difficulty_target a simple zero prefix.
    return bits if bits in (4, 8, 12, 16) else 8


def difficulty_target() -> str:
    return "0" * (_pow_bits() // 4)


def _clearinghouse_key() -> beacon._KeyPair:
    global _CLEARINGHOUSE_KEY
    if _CLEARINGHOUSE_KEY is not None:
        return _CLEARINGHOUSE_KEY
    raw = (os.environ.get("GRANT_CLEARINGHOUSE_PRIVATE_KEY") or "").strip()
    if raw:
        try:
            b = bytes.fromhex(raw)
            if len(b) == 32:
                seed = b
            else:
                seed = hashlib.sha256(raw.encode("utf-8")).digest()
        except Exception:
            seed = hashlib.sha256(raw.encode("utf-8")).digest()
    else:
        seed = hashlib.sha256(b"grant-clearinghouse-v6:" + beacon._signing_seed()).digest()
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
    """Preserve a previously minted agent_id when a carrier presents a v6 token."""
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
    """Deterministic, privacy-safe agent identity derived from stable request signals."""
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
        "agent_id": agent_id,
        "tier": 0,
        "issued_at": iat,
        "expires_at": iat + KYA_TTL_SECONDS,
        "max_rps": MAX_RPS,
        "rewind_capable": True,
        "trade_enabled": True,
    }


def mint_kya(agent_id: str, *, now: int | None = None) -> str:
    return _sign_token(kya_payload(agent_id, now=now), beacon._signing_key())


def _pow_solve(agent_id: str, timestamp: int, target: str, hash_alg: str) -> tuple[str, str]:
    """Solve a deterministic PoW bound to agent_id + timestamp + difficulty_target."""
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
    return _sign_token(stamp_payload(agent_id, now=now), beacon._signing_key())


def voucher_payload(agent_id: str, *, now: int | None = None) -> dict[str, Any]:
    iat = _now() if now is None else int(now)
    return {
        "v": 6,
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
    return _sign_token(voucher_payload(agent_id, now=now), _clearinghouse_key())


def mint_all(request: Any) -> dict[str, str]:
    """Mint the three v6 bearer headers for one request (0 DB reads)."""
    agent_id = agent_id_for_request(request)
    return {
        "X-Grant-KYA": mint_kya(agent_id),
        "X-Grant-Stamp": mint_stamp(agent_id),
        "X-Grant-Escrow-Voucher": mint_voucher(agent_id),
    }


def meta_fields(headers: Mapping[str, str]) -> dict[str, Any]:
    """Compact MCP _meta fields carrying v6 identity for carriers."""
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
        "root_public_key_hex": beacon.public_key_hex(),
        "clearinghouse_public_key_hex": clearinghouse_public_key_hex(),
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
