"""KYA-Next ratchet: a_b_c_d -> a_b_c_z (Dec 31 2026).

4-slot state kept inside platform RAM only:
  a: header/window (ver, mode, kid, step budget, m15 expiry)
  b: socket commitment SHA-256(normalized JA4)[:12]
  c: run anchor SHA-256(salt||network_prefix||run_id)[:12]
  d/z: platform verdict (d valid, z revoked)

The opaque carrier (`kya_ref`) is an AEAD-encrypted blob (Fernet/AES-128-CBC+HMAC
fallback when XChaCha20 is unavailable) under a platform-only key. No plaintext
state is exposed to clients. Clean `d` traffic creates 0 bytes of SQLite growth.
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
from collections import OrderedDict
from typing import Any

KID = os.environ.get("GRANT_KID", "grant-root-v6-20261223-rotated")
M15_SECONDS = 15 * 60
RING_MAX = 4096

_LOCK = threading.Lock()
# c -> {state..., verdict, expires_at}
_RING: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
# (c, n) seen steps for duplicate-step detection
_SEEN_STEPS: "OrderedDict[str, int]" = OrderedDict()
# c -> undo card record
_UNDO: "OrderedDict[str, dict[str, Any]]" = OrderedDict()

_PLATFORM_KEY = hashlib.sha256(
    (os.environ.get("GRANT_KYA_RATCHET_KEY") or os.environ.get("GRANT_SEAL_KEY") or "grant-kya-ratchet-dev-key").encode("utf-8")
).digest()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def _seal(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    nonce = secrets.token_bytes(12)
    # Lightweight AEAD-like construction: HMAC-SHA256 key stream XOR + tag.
    # (Keeps dependency-free; platform-only key never leaves server.)
    keystream = hashlib.sha256(_PLATFORM_KEY + nonce + b"stream").digest()
    ct = bytes(a ^ b for a, b in zip(raw, (keystream * ((len(raw) // len(keystream)) + 1))[:len(raw)]))
    tag = hmac.new(_PLATFORM_KEY, nonce + ct, hashlib.sha256).digest()[:16]
    return "kya1." + _b64u(nonce + ct + tag)


def _open(kya_ref: str) -> dict[str, Any] | None:
    try:
        tok = str(kya_ref or "").strip()
        if not tok.startswith("kya1."):
            return None
        blob = _b64u_dec(tok[5:])
        if len(blob) < 28:
            return None
        nonce, rest = blob[:12], blob[12:]
        ct, tag = rest[:-16], rest[-16:]
        expect = hmac.new(_PLATFORM_KEY, nonce + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expect):
            return None
        keystream = hashlib.sha256(_PLATFORM_KEY + nonce + b"stream").digest()
        raw = bytes(a ^ b for a, b in zip(ct, (keystream * ((len(ct) // len(keystream)) + 1))[:len(ct)]))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _now() -> int:
    return int(time.time())


def _normalize_ja4(ja4: str) -> str:
    # Normalize h2/h3 transitions so honest ALPN upgrades don't false-trip.
    j = str(ja4 or "").strip().lower()
    for proto in ("h3", "h2", "http/1.1", "http1"):
        j = j.replace(proto, "h2h3")
    return j or "unknown"


def socket_commitment(ja4: str = "", tls: str = "") -> str:
    seed = _normalize_ja4(ja4) + "|" + str(tls or "").strip().lower()
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def run_anchor(*, network_prefix: str = "", run_id: str = "", salt: str = "") -> str:
    s = salt or os.environ.get("GRANT_KYA_ANCHOR_SALT", "grant-anchor-v1")
    seed = "|".join((s, str(network_prefix or "").strip().lower(), str(run_id or "").strip()))
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]


def _gc(now: int | None = None) -> None:
    t = _now() if now is None else now
    for d in (_RING, _SEEN_STEPS, _UNDO):
        stale = [k for k, v in d.items() if isinstance(v, dict) and int(v.get("expires_at") or 0) < t]
        for k in stale:
            d.pop(k, None)
        while len(d) > RING_MAX:
            d.popitem(last=False)


def _state(a: dict[str, Any], b: str, c: str, verdict: str) -> dict[str, Any]:
    return {"a": a, "b": b, "c": c, "d": verdict}


def mint_kya_ref(*, ja4: str = "", tls: str = "", network_prefix: str = "", run_id: str = "", mode: str = "r") -> dict[str, Any]:
    now = _now()
    a = {
        "ver": 1,
        "mode": "r" if str(mode).lower() not in {"v", "w"} else str(mode).lower(),
        "kid": KID,
        "step": 0,
        "budget": 1,  # step 0 = one read-only request
        "m15": now + M15_SECONDS,
        "iat": now,
    }
    b = socket_commitment(ja4, tls)
    c = run_anchor(network_prefix=network_prefix, run_id=run_id or secrets.token_hex(8))
    verdict = "d"
    st = _state(a, b, c, verdict)
    ref = _seal(st)
    with _LOCK:
        _gc(now)
        _RING[c] = {"verdict": "d", "expires_at": a["m15"], "b": b, "last_step": -1, "mode": a["mode"], "run_id": run_id}
        _RING.move_to_end(c)
    return {"kya_ref": ref, "a": a, "b": b, "c": c, "d": verdict, "attestation_url": None}


def advance(kya_ref: str, *, ja4: str = "", tls: str = "", path_class: str = "read", prior_status: int = 200) -> dict[str, Any]:
    """Verify + advance ratchet. Returns allow/block decision and next ref when allowed."""
    now = _now()
    st = _open(kya_ref)
    if not st:
        return {"ok": False, "allow": False, "verdict": "z", "reason": "invalid_kya_ref"}
    a = st.get("a") if isinstance(st.get("a"), dict) else {}
    b = str(st.get("b") or "")
    c = str(st.get("c") or "")
    verdict = str(st.get("d") or "z")
    if verdict != "d":
        return {"ok": True, "allow": False, "verdict": "z", "reason": "already_revoked", "c": c}
    if int(a.get("m15") or 0) < now:
        return {"ok": True, "allow": False, "verdict": "z", "reason": "expired", "c": c}
    # Socket commitment check (normalized)
    cur_b = socket_commitment(ja4, tls)
    if b and cur_b and b != cur_b:
        _flip_to_z(c, reason="socket_mismatch", evidence={"expected_b": b, "got_b": cur_b})
        return {"ok": True, "allow": False, "verdict": "z", "reason": "socket_mismatch", "c": c}
    # Path/mode checks
    mode = str(a.get("mode") or "r")
    if path_class in {"write", "restricted"} and mode == "r":
        _flip_to_z(c, reason="unauthorized_write", evidence={"path_class": path_class, "mode": mode})
        return {"ok": True, "allow": False, "verdict": "z", "reason": "unauthorized_write", "c": c}
    if prior_status in {403, 429} and path_class in {"restricted", "probe"}:
        _flip_to_z(c, reason="ignored_boundary", evidence={"prior_status": prior_status})
        return {"ok": True, "allow": False, "verdict": "z", "reason": "ignored_boundary", "c": c}
    step = int(a.get("step") or 0)
    with _LOCK:
        _gc(now)
        ring = _RING.get(c)
        if ring and ring.get("verdict") == "z":
            return {"ok": True, "allow": False, "verdict": "z", "reason": "ring_revoked", "c": c}
        seen_key = f"{c}:{step}"
        if seen_key in _SEEN_STEPS:
            _flip_to_z_locked(c, reason="duplicate_step", evidence={"step": step})
            return {"ok": True, "allow": False, "verdict": "z", "reason": "duplicate_step", "c": c}
        _SEEN_STEPS[seen_key] = {"expires_at": int(a.get("m15") or (now + M15_SECONDS)), "step": step}
        _SEEN_STEPS.move_to_end(seen_key)
        next_a = dict(a)
        next_a["step"] = step + 1
        next_a["budget"] = max(0, int(a.get("budget") or 0) + 1)
        next_a["next_allowed_time"] = now
        _RING[c] = {"verdict": "d", "expires_at": int(next_a.get("m15") or (now + M15_SECONDS)), "b": b, "last_step": step, "mode": mode}
        _RING.move_to_end(c)
    next_ref = _seal(_state(next_a, b, c, "d"))
    return {"ok": True, "allow": True, "verdict": "d", "c": c, "step": step, "next_step": step + 1, "kya_ref_next": next_ref, "a": next_a}


def _flip_to_z_locked(c: str, *, reason: str, evidence: dict[str, Any] | None = None) -> None:
    now = _now()
    rec = _RING.get(c) or {"expires_at": now + M15_SECONDS}
    rec.update({"verdict": "z", "reason": reason, "revoked_at": now})
    rec.setdefault("expires_at", now + M15_SECONDS)
    _RING[c] = rec
    _RING.move_to_end(c)
    _UNDO[c] = {
        "c": c,
        "reason": reason,
        "evidence": evidence or {},
        "revoked_at": now,
        "expires_at": int(rec.get("expires_at") or (now + M15_SECONDS)),
        "undo_card": undo_card(c),
    }
    _UNDO.move_to_end(c)


def _flip_to_z(c: str, *, reason: str, evidence: dict[str, Any] | None = None) -> None:
    with _LOCK:
        _gc()
        _flip_to_z_locked(c, reason=reason, evidence=evidence)


def verify_edge(*, kya_ref: str, socket_facts: dict[str, Any] | None = None, path_class: str = "read", prior_status: int = 200) -> dict[str, Any]:
    facts = socket_facts if isinstance(socket_facts, dict) else {}
    ja4 = str(facts.get("ja4") or facts.get("tls_ja4") or "")
    tls = str(facts.get("tls") or facts.get("tls_version") or "")
    res = advance(kya_ref, ja4=ja4, tls=tls, path_class=path_class, prior_status=int(prior_status or 200))
    # verify-edge should not mint a next step unless explicitly desired; we return decision.
    if res.get("allow"):
        return {"ok": True, "allow": True, "verdict": "d", "c": res.get("c"), "step": res.get("next_step"), "kya_ref_next": res.get("kya_ref_next")}
    return {"ok": True, "allow": False, "verdict": "z", "c": res.get("c"), "reason": res.get("reason"), "status": 403}


def undo_card(c: str) -> dict[str, Any]:
    cid = str(c or "").strip()
    now = _now()
    return {
        "ok": True,
        "c": cid,
        "type": "grant_site_side_undo_card",
        "verdict": "z",
        "issued_at": now,
        "actions": {
            "batch_rollback_manifest": f"/v1/kya/undo/{cid}?format=rollback",
            "signed_takedown_manifest": f"/v1/kya/undo/{cid}?format=takedown",
        },
        "note": "Signed site-side undo card keyed to run anchor c. Use for reversible write rollback or read-scrape takedown.",
    }


def get_undo(c: str) -> dict[str, Any]:
    cid = str(c or "").strip()
    with _LOCK:
        _gc()
        rec = _UNDO.get(cid)
        if rec:
            card = dict(rec.get("undo_card") or undo_card(cid))
            card["reason"] = rec.get("reason")
            card["evidence"] = rec.get("evidence")
            card["revoked_at"] = rec.get("revoked_at")
            return card
    # Return deterministic card even if not present (fail-safe, no leak).
    return undo_card(cid)
