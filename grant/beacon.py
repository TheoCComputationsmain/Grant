from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import threading
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

import httpx

try:
    from blake3 import blake3 as _blake3
except Exception:  # pragma: no cover - fallback when wheel unavailable
    _blake3 = None

try:
    from nacl.signing import SigningKey as _SigningKey, VerifyKey as _VerifyKey
except Exception:  # pragma: no cover
    _SigningKey = None
    _VerifyKey = None

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519PrivateKey,
        Ed25519PublicKey as _Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization as _serialization
except Exception:  # pragma: no cover
    _Ed25519PrivateKey = None
    _Ed25519PublicKey = None
    _serialization = None

DEFAULT_TTL = 10
VERIFIED_TTL = 5
LOAD_TTL = 300
FREE_DAILY_RESOLUTIONS = 500
HEAVY_LOAD_RPM = 1200

_LOCK = threading.Lock()
_DAY = ""
_DAILY: dict[str, int] = {}
_MINUTE = ""
_MINUTE_COUNT = 0
_SEQ = 0
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}

_TYPE_A = 1
_TYPE_NS = 2
_TYPE_CNAME = 5
_TYPE_SOA = 6
_TYPE_TXT = 16
_TYPE_AAAA = 28
_TYPE_NAMES = {_TYPE_A: "A", _TYPE_NS: "NS", _TYPE_CNAME: "CNAME", _TYPE_SOA: "SOA", _TYPE_TXT: "TXT", _TYPE_AAAA: "AAAA"}
_NAME_TYPES = {v: k for k, v in _TYPE_NAMES.items()}
_CLASS_IN = 1

UPSTREAM_JSON = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
]


def _now() -> int:
    return int(time.time())


def _day_key() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _base_url() -> str:
    base = (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").strip().rstrip("/")
    return base or "https://grant-approve.vercel.app"


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def _is_prod_env() -> bool:
    env = (os.environ.get("VERCEL_ENV") or os.environ.get("ENV") or os.environ.get("APP_ENV") or "").strip().lower()
    return env in {"production", "prod"}


def _signing_seed() -> bytes:
    # GRANT_ROOT_PRIVATE_KEY_HEX is the canonical alias used by TheoC ClouD's native
    # runner; existing GRANT_BEACON_SIGNING_KEY / GRANT_ROOT_PRIVATE_KEY take precedence
    # so live Vercel production root identity (grant-root-v6-20261223-rotated) is unchanged.
    raw = (
        os.environ.get("GRANT_BEACON_SIGNING_KEY")
        or os.environ.get("GRANT_ROOT_PRIVATE_KEY")
        or os.environ.get("GRANT_ROOT_PRIVATE_KEY_HEX")
        or ""
    ).strip()
    if raw:
        try:
            b = bytes.fromhex(raw)
            if len(b) == 32:
                return b
        except Exception:
            pass
        return hashlib.sha256(raw.encode("utf-8")).digest()
    # Safety gate: deterministic fallback ONLY in explicit test/development.
    # Production fails loudly (no predictable seed) to prevent token forgery.
    env = (os.environ.get("VERCEL_ENV") or os.environ.get("ENV") or os.environ.get("APP_ENV") or "").strip().lower()
    if env in {"production", "prod"}:
        raise RuntimeError("GRANT_ROOT_PRIVATE_KEY (or GRANT_BEACON_SIGNING_KEY) is required in production")
    anchor = (os.environ.get("GRANT_ID_SECRET") or "grant-beacon-v5-public-root").strip()
    return hashlib.sha256(("grant-beacon-ed25519:" + anchor).encode("utf-8")).digest()


class _KeyPair:
    def __init__(self, seed: bytes):
        self.seed = seed
        if _SigningKey is not None:
            self._sk = _SigningKey(seed)
            self._vk = self._sk.verify_key
            self._mode = "nacl"
        elif _Ed25519PrivateKey is not None:
            self._sk = _Ed25519PrivateKey.from_private_bytes(seed)
            self._vk = self._sk.public_key()
            self._mode = "cryptography"
        else:
            raise RuntimeError("Ed25519 signing backend unavailable (install pynacl or cryptography)")

    def public_bytes(self) -> bytes:
        if self._mode == "nacl":
            return bytes(self._vk.encode())
        return self._vk.public_bytes(encoding=_serialization.Encoding.Raw, format=_serialization.PublicFormat.Raw)

    def sign(self, msg: bytes) -> bytes:
        if self._mode == "nacl":
            return bytes(self._sk.sign(msg).signature)
        return self._sk.sign(msg)

    def verify(self, msg: bytes, sig: bytes) -> bool:
        try:
            if self._mode == "nacl":
                _VerifyKey(self.public_bytes()).verify(msg, sig)
                return True
            self._vk.verify(sig, msg)
            return True
        except Exception:
            return False


def _signing_key() -> _KeyPair:
    return _KeyPair(_signing_seed())


def public_key_hex() -> str:
    return _signing_key().public_bytes().hex()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canon(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    if _blake3 is not None:
        return _blake3(data).hexdigest()
    # Fallback: BLAKE2b-256 (deterministic, same API shape) when blake3 wheel unavailable.
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def _normalize_name(name: str) -> str:
    n = (name or "").strip().lower().rstrip(".")
    return n or "."


def _qtype_name(qtype: int | str) -> str:
    if isinstance(qtype, int):
        return _TYPE_NAMES.get(qtype, str(qtype))
    s = str(qtype or "A").strip().upper()
    if s.isdigit():
        return _TYPE_NAMES.get(int(s), s)
    return s if s in _NAME_TYPES else "A"


def _qtype_int(qtype: int | str) -> int:
    if isinstance(qtype, int):
        return qtype
    s = str(qtype or "A").strip().upper()
    if s.isdigit():
        return int(s)
    return _NAME_TYPES.get(s, _TYPE_A)


def domain_commitment(name: str, kya_id: str, seq: int, slot: str) -> str:
    payload = f"{_normalize_name(name)}|{kya_id}|{seq}|{slot}".encode("utf-8")
    return blake3_hex(payload)


def _mint_seq_and_window(tier: str) -> tuple[int, str, int]:
    global _SEQ, _MINUTE, _MINUTE_COUNT
    now = _now()
    minute = time.strftime("%Y%m%d%H%M", time.gmtime(now))
    with _LOCK:
        if minute != _MINUTE:
            _MINUTE = minute
            _MINUTE_COUNT = 0
        _MINUTE_COUNT += 1
        _SEQ += 1
        seq = _SEQ
        minute_count = _MINUTE_COUNT
    window_s = 5 if tier in {"verified", "plus", "pro", "enterprise"} else 10
    slot = f"{(now // window_s) * window_s}/{window_s}s"
    return seq, slot, minute_count


def _resolution_count(key: str) -> int:
    global _DAY
    day = _day_key()
    with _LOCK:
        if day != _DAY:
            _DAY = day
            _DAILY.clear()
        _DAILY[key] = int(_DAILY.get(key, 0)) + 1
        return _DAILY[key]


def _is_heavy_load(minute_count: int) -> bool:
    return minute_count > HEAVY_LOAD_RPM


def _client_key(kya_id: str, ip: str) -> str:
    kid = (kya_id or "").strip()
    if kid and kid != "anon":
        return f"kya:{kid}"
    return f"ip:{(ip or 'unknown').strip() or 'unknown'}"


def _status_for(name: str, tier: str, count: int) -> tuple[str, str | None]:
    n = _normalize_name(name)
    if n in {"malware.test", "phish.test"} or n.endswith(".blocked.grant.test"):
        return "red", "blocked"
    if tier not in {"verified", "plus", "pro", "enterprise"} and count > FREE_DAILY_RESOLUTIONS:
        return "amber-capped", "cap"
    return ("green" if tier in {"verified", "plus", "pro", "enterprise"} else "amber"), None


def _cache_key(name: str, qtype: str) -> str:
    return f"{_normalize_name(name)}|{_qtype_name(qtype).upper()}"


def _cache_get(name: str, qtype: str) -> dict[str, Any] | None:
    k = _cache_key(name, qtype)
    now = time.time()
    with _LOCK:
        item = _CACHE.get(k)
        if not item:
            return None
        exp, val = item
        if exp < now:
            _CACHE.pop(k, None)
            return None
        return dict(val)


def _cache_put(name: str, qtype: str, value: dict[str, Any], ttl: int) -> None:
    k = _cache_key(name, qtype)
    with _LOCK:
        _CACHE[k] = (time.time() + max(1, int(ttl)), dict(value))
        if len(_CACHE) > 4096:
            for i, ck in enumerate(list(_CACHE.keys())):
                if i > 512:
                    break
                _CACHE.pop(ck, None)


def _revoked_ids() -> set[str]:
    raw = os.environ.get("GRANT_REVOKED_IDS", "")
    out: set[str] = set()
    for part in raw.replace(";", ",").split(","):
        v = part.strip()
        if v:
            out.add(v)
    return out


def gpass_jti(*, provider: str, order_id: str, tier: str) -> str:
    base = f"{str(provider or '').strip().lower()}:{str(order_id or '').strip()}:{str(tier or '').strip().lower()}"
    try:
        if _blake3 is not None:
            digest = _blake3(base.encode("utf-8")).digest()
        else:
            import hashlib as _hl
            digest = _hl.blake2b(base.encode("utf-8"), digest_size=32).digest()
    except Exception:
        import hashlib as _hl
        digest = _hl.sha256(base.encode("utf-8")).digest()
    return _b64u(digest[:16])


def issue_gpass(*, kya_id: str, tier: str, seq: int = 0, slot: str = "", name: str = "", status: str = "ok", order_id: str = "", provider: str = "", ttl_seconds: int = 300) -> dict[str, str]:
    now = _now()
    safe_tier = str(tier or "free").strip().lower() or "free"
    safe_provider = str(provider or "grant").strip().lower() or "grant"
    safe_order = str(order_id or "").strip()
    payload: dict[str, Any] = {
        "v": "5.0", "typ": "grant_gpass", "kid": "grant-root-v5",
        "kya_id": str(kya_id or "anon").strip() or "anon",
        "tier": safe_tier,
        "order_id": safe_order,
        "provider": safe_provider,
        "iat": now,
        "exp": now + max(60, int(ttl_seconds)),
        "jti": gpass_jti(provider=safe_provider, order_id=safe_order or f"{kya_id}:{now}:{seq}", tier=safe_tier),
    }
    # keep legacy DNS fields for backward compatibility
    if name:
        payload["domain"] = _normalize_name(name)
        payload["commitment"] = domain_commitment(name, kya_id, seq, slot)
    if slot:
        payload["slot"] = slot
    if seq:
        payload["seq"] = seq
    if status:
        payload["status"] = status
    msg = _canon(payload)
    sig = _signing_key().sign(msg)
    token = _b64u(msg) + "." + _b64u(sig)
    return {"token": token, "jti": str(payload["jti"]), "exp": str(payload["exp"]), "tier": safe_tier, "commitment": str(payload.get("commitment") or "")}


def verify_gpass(token: str, *, public_key: str | None = None, now: int | None = None) -> dict[str, Any] | None:
    try:
        raw = str(token or "").strip()
        if not raw or "." not in raw:
            return None
        p_b64, s_b64 = raw.split(".", 1)
        msg = base64.urlsafe_b64decode(p_b64 + "=" * (-len(p_b64) % 4))
        sig = base64.urlsafe_b64decode(s_b64 + "=" * (-len(s_b64) % 4))
        payload = json.loads(msg.decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        pub = (public_key or public_key_hex()).strip()
        pub_b = bytes.fromhex(pub)
        if _VerifyKey is not None:
            _VerifyKey(pub_b).verify(msg, sig)
        elif _Ed25519PublicKey is not None:
            _Ed25519PublicKey.from_public_bytes(pub_b).verify(sig, msg)
        else:
            return None
        now_i = _now() if now is None else int(now)
        exp = int(payload.get("exp") or 0)
        iat = int(payload.get("iat") or 0)
        if exp and now_i > exp:
            return None
        if iat and iat > now_i + 300:
            return None
        revoked = _revoked_ids()
        for key in (str(payload.get("jti") or "").strip(), str(payload.get("order_id") or "").strip(), str(payload.get("kya_id") or "").strip()):
            if key and key in revoked:
                return None
        # if commitment present, validate it
        if payload.get("commitment") and payload.get("domain"):
            expected = domain_commitment(str(payload.get("domain") or ""), str(payload.get("kya_id") or ""), int(payload.get("seq") or 0), str(payload.get("slot") or ""))
            if expected != str(payload.get("commitment") or ""):
                return None
        return payload
    except Exception:
        return None


def build_stamp(*, kya_id: str, tier: str, seq: int, slot: str, name: str, status: str) -> dict[str, Any]:
    now = _now()
    payload = {
        "v": "5.0", "alg": "Ed25519", "hash": "BLAKE3", "kya_id": kya_id, "tier": tier,
        "seq": seq, "slot": slot, "domain": _normalize_name(name), "status": status,
        "iat": now, "exp": now + 300, "commitment": domain_commitment(name, kya_id, seq, slot),
    }
    msg = _canon(payload)
    sig = _signing_key().sign(msg)
    return {"payload": payload, "sig": _b64u(sig), "pub": public_key_hex()}


def verify_stamp(stamp: Mapping[str, Any], *, public_key: str | None = None) -> bool:
    try:
        payload = stamp.get("payload")
        sig = stamp.get("sig")
        pub = public_key or str(stamp.get("pub") or "")
        if not isinstance(payload, dict) or not isinstance(sig, str) or not pub:
            return False
        msg = _canon(payload)
        sig_b = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        pub_b = bytes.fromhex(pub)
        if _VerifyKey is not None:
            _VerifyKey(pub_b).verify(msg, sig_b)
        elif _Ed25519PublicKey is not None:
            _Ed25519PublicKey.from_public_bytes(pub_b).verify(sig_b, msg)
        else:
            return False
        expected = domain_commitment(str(payload.get("domain") or ""), str(payload.get("kya_id") or ""), int(payload.get("seq") or 0), str(payload.get("slot") or ""))
        return expected == str(payload.get("commitment") or "")
    except Exception:
        return False


def root_key_document() -> dict[str, Any]:
    base = _base_url()
    return {
        "v": "5.0",
        "service": "grant-beacon",
        "root_key": {"alg": "Ed25519", "public_key_hex": public_key_hex(), "kid": "grant-root-v5", "use": "gStamp/gPass verification"},
        "hash": {"alg": "BLAKE3"},
        "verification": {
            "spec": "grant-gstamp-v5",
            "steps": [
                "Fetch /.well-known/grant-root.json and read root_key.public_key_hex (Ed25519).",
                "For a gStamp, canonicalize payload JSON (sorted keys, no spaces) and verify Ed25519 signature over bytes.",
                "Recompute commitment = BLAKE3(domain|kya_id|seq|slot) and require equality.",
                "Accept only unexpired stamps (iat/exp) and enforce seq/slot policy for your risk tier.",
            ],
            "local_verify_ms_target": 0.05,
            "no_callback_required": True,
        },
        "endpoints": {"doh": f"{base}/dns-query", "doh_json": f"{base}/dns-query?name=example.com&type=A", "root": f"{base}/.well-known/grant-root.json"},
    }


def _upstream_json(name: str, qtype: str) -> dict[str, Any] | None:
    cached = _cache_get(name, qtype)
    if cached is not None:
        return cached
    qname = _normalize_name(name)
    qt = _qtype_name(qtype)
    headers = {"accept": "application/dns-json"}
    for url in UPSTREAM_JSON:
        try:
            params = {"name": qname, "type": qt}
            with httpx.Client(timeout=1.5, follow_redirects=True) as client:
                r = client.get(url, params=params, headers=headers)
                if r.status_code != 200:
                    continue
                data = r.json()
                if not isinstance(data, dict):
                    continue
                ans = []
                for a in (data.get("Answer") or []):
                    if not isinstance(a, dict):
                        continue
                    ans.append({"name": str(a.get("name") or qname).rstrip("."), "type": int(a.get("type") or _qtype_int(qt)), "TTL": int(a.get("TTL") or 60), "data": str(a.get("data") or "")})
                out = {"Status": int(data.get("Status") or 0), "TC": bool(data.get("TC")), "RD": True, "RA": True, "AD": bool(data.get("AD")), "CD": bool(data.get("CD")), "Question": [{"name": qname, "type": _qtype_int(qt)}], "Answer": ans}
                ttl = min([int(a.get("TTL") or 60) for a in ans], default=60)
                _cache_put(name, qt, out, max(10, min(ttl, 300)))
                return out
        except Exception:
            continue
    return None


def _upstream_json_status(name: str, qtype: str) -> tuple[dict[str, Any] | None, str]:
    cached = _cache_get(name, qtype)
    if cached is not None:
        return cached, "hit"
    res = _upstream_json(name, qtype)  # monkeypatch-friendly wrapper
    if res is None:
        return None, "fallback"
    return res, "miss"


def _encode_name(name: str) -> bytes:
    out = b""
    n = _normalize_name(name)
    if n == ".":
        return b"\x00"
    for label in n.split("."):
        try:
            b = label.encode("idna")
        except Exception:
            b = label.encode("ascii", errors="ignore") or label.encode("utf-8", errors="ignore")
        if not b:
            continue
        if len(b) > 63:
            b = b[:63]
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    seen: set[int] = set()
    while True:
        if offset >= len(buf):
            break
        length = buf[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if ptr in seen:
                break
            seen.add(ptr)
            if not jumped:
                end = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        label = buf[offset:offset + length].decode("utf-8", errors="ignore")
        labels.append(label)
        offset += length
        if not jumped:
            end = offset
    return ".".join(labels).lower().rstrip("."), end


def parse_wire_query(buf: bytes) -> dict[str, Any]:
    if len(buf) < 12:
        raise ValueError("dns_wire_too_short")
    (qid, flags, qdcount, _ancount, _nscount, _arcount) = struct.unpack("!HHHHHH", buf[:12])
    off = 12
    name = ""
    qtype = _TYPE_A
    qclass = _CLASS_IN
    if qdcount > 0:
        name, off = _decode_name(buf, off)
        if off + 4 <= len(buf):
            qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
            off += 4
    return {"id": qid, "flags": flags, "name": _normalize_name(name), "qtype": qtype, "qclass": qclass, "offset": off}


def _encode_rdata(qtype: int, data: str) -> bytes:
    if qtype == _TYPE_A:
        try:
            parts = [int(x) for x in str(data).split(".")]
            return bytes(parts[:4]) if len(parts) == 4 else b""
        except Exception:
            return b""
    if qtype == _TYPE_AAAA:
        try:
            import ipaddress
            return ipaddress.IPv6Address(str(data)).packed
        except Exception:
            return b""
    if qtype in (_TYPE_CNAME, _TYPE_NS):
        try:
            return _encode_name(str(data))
        except Exception:
            return b""
    if qtype == _TYPE_TXT:
        b = str(data).encode("utf-8", errors="ignore")[:255]
        return bytes([len(b)]) + b
    return b""


def build_wire_response(query_buf: bytes, *, answers: list[dict[str, Any]], status_code: int = 0) -> bytes:
    try:
        q = parse_wire_query(query_buf)
    except Exception:
        return struct.pack("!HHHHHH", 0, 0x8182, 0, 0, 0, 0)
    qid = int(q["id"])
    name = str(q["name"])
    qtype = int(q["qtype"])
    qclass = int(q["qclass"])
    flags = 0x8180 | (status_code & 0xF)
    question = _encode_name(name) + struct.pack("!HH", qtype, qclass)
    body = b""
    ancount = 0
    for a in answers:
        atype = int(a.get("type") or qtype)
        rdata = _encode_rdata(atype, str(a.get("data") or ""))
        if not rdata:
            continue
        body += _encode_name(str(a.get("name") or name)) + struct.pack("!HHIH", atype, _CLASS_IN, int(a.get("TTL") or 60), len(rdata)) + rdata
        ancount += 1
    header = struct.pack("!HHHHHH", qid, flags, 1, ancount, 0, 0)
    return header + question + body


def resolve_with_beacon(hostname: str, qtype: str = "A", kya_id: str | None = None, tier: str = "free", client_ip: str | None = None, *, user_agent: str = "", path_hint: str = "/dns-query") -> dict[str, Any]:
    """Shared in-process resolver for /dns-query and /api/mcp (no DB, no self-HTTP)."""
    n = _normalize_name(hostname)
    qt = _qtype_name(qtype)
    kid = (kya_id or "anon").strip() or "anon"
    eff_tier = str(tier or "free").strip().lower() or "free"
    ip = str(client_ip or "").strip()
    key = _client_key(kid, ip)
    count = _resolution_count(key)
    seq, slot, minute_count = _mint_seq_and_window(eff_tier)
    status, reason = _status_for(n, eff_tier, count)
    ttl = DEFAULT_TTL
    if eff_tier in {"verified", "plus", "pro", "enterprise"}:
        ttl = VERIFIED_TTL
    if _is_heavy_load(minute_count):
        ttl = LOAD_TTL

    base = _base_url()
    upgrade_url = f"{base}/pay/plus?kya_id={kid}"

    if status == "red":
        stamp = build_stamp(kya_id=kid, tier=eff_tier, seq=seq, slot=slot, name=n, status="red")
        gpass = issue_gpass(kya_id=kid, tier=eff_tier, seq=seq, slot=slot, name=n, status="red")
        headers = {"X-Grant-Stamp": json.dumps(stamp, separators=(",", ":")), "X-Grant-Pass": gpass["token"], "X-Grant-Seq": str(seq), "X-Grant-Slot": slot, "X-Grant-Gate": "red", "X-Grant-Status": "blocked"}
        json_body = {"Status": 3, "Comment": "Grant Gate: blocked", "Question": [{"name": n, "type": _qtype_int(qt)}], "Answer": []}
        return {"ok": False, "gate": "red", "status": "blocked", "cache": "policy", "ttl": ttl, "seq": seq, "slot": slot, "stamp": stamp, "gpass": gpass, "headers": headers, "json": json_body, "name": n, "qtype": qt, "upgrade_url": upgrade_url}

    upstream, cache_status = _upstream_json_status(n, qt)
    answers: list[dict[str, Any]] = []
    rcode = 0
    if isinstance(upstream, dict):
        rcode = int(upstream.get("Status") or 0)
        for a in (upstream.get("Answer") or []):
            if not isinstance(a, dict):
                continue
            answers.append({"name": str(a.get("name") or n).rstrip("."), "type": int(a.get("type") or _qtype_int(qt)), "TTL": min(int(a.get("TTL") or ttl), ttl), "data": str(a.get("data") or "")})

    gate = "green" if status == "green" else "amber"
    grant_status = "ok" if status == "green" else ("capped-direct-pass" if status == "amber-capped" else "amber-baseline")
    stamp = build_stamp(kya_id=kid, tier=eff_tier, seq=seq, slot=slot, name=n, status=grant_status)
    gpass = issue_gpass(kya_id=kid, tier=eff_tier, seq=seq, slot=slot, name=n, status=grant_status)
    headers = {
        "X-Grant-Stamp": json.dumps(stamp, separators=(",", ":"), ensure_ascii=False),
        "X-Grant-Pass": gpass["token"],
        "X-Grant-Seq": str(seq),
        "X-Grant-Slot": slot,
        "X-Grant-Gate": gate,
        "X-Grant-Status": grant_status,
        "X-Grant-TTL": str(ttl),
        "X-Grant-Beacon-DoH": f"{base}/dns-query",
        "X-Grant-Root": f"{base}/.well-known/grant-root.json",
        "Cache-Control": f"max-age={ttl}",
    }
    if status == "amber-capped":
        headers["X-Grant-Upgrade-URL"] = upgrade_url
        headers["X-Grant-Daily-Count"] = str(count)
        headers["X-Grant-Daily-Limit"] = str(FREE_DAILY_RESOLUTIONS)

    json_body = {
        "Status": rcode, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False,
        "Question": [{"name": n, "type": _qtype_int(qt)}],
        "Answer": answers,
        "Comment": f"Grant Beacon v5.0.0 ({grant_status})",
        "Grant": {"gate": gate, "status": grant_status, "seq": seq, "slot": slot, "ttl": ttl, "upgrade_url": upgrade_url if status == "amber-capped" else None, "root": f"{base}/.well-known/grant-root.json"},
    }
    return {"ok": True, "gate": gate, "status": grant_status, "cache": cache_status, "ttl": ttl, "seq": seq, "slot": slot, "stamp": stamp, "gpass": gpass, "headers": headers, "json": json_body, "name": n, "qtype": qt, "upgrade_url": upgrade_url, "count": count}


def resolve(*, name: str, qtype: str = "A", kya_id: str = "anon", ip: str = "", tier: str = "free", user_agent: str = "", path_hint: str = "/dns-query") -> dict[str, Any]:
    # Backward-compatible wrapper (used by /dns-query and existing tests).
    return resolve_with_beacon(name, qtype=qtype, kya_id=kya_id, tier=tier, client_ip=ip, user_agent=user_agent, path_hint=path_hint)
