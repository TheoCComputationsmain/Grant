"""Python-side hardening coverage for Grant Protocol v6 (RFC 9421 / PoP / vouchers)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time

import pytest
from fastapi.testclient import TestClient

import main
from grant import beacon, db, protocol_v6


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _seed_key(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(seed)


def _pub_jwk(priv) -> dict:
    pub = priv.public_key().public_bytes_raw()
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(pub)}


def _jkt(jwk: dict) -> str:
    canonical = _canon({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})
    return _b64u(hashlib.sha256(canonical).digest())


def _register(api: TestClient, host: str = "testserver"):
    priv = _seed_key(os.urandom(32))
    jwk = _pub_jwk(priv)
    ch = api.post("/v1/kya/challenge", json={"host": host})
    assert ch.status_code == 200
    chal = ch.json()
    proof = _canon({"nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"]})
    sig = _b64u(priv.sign(proof))
    reg = api.post("/v1/kya/register", json={
        "public_key_jwk": jwk, "nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"], "signature": sig,
    })
    assert reg.status_code == 200
    return priv, jwk, reg.headers["x-grant-kya"], reg.json()


def _sign_request(priv, jwk, kya: str, *, method: str, authority: str, path: str, query: str = "", body: bytes = b"", created: int | None = None, expires: int | None = None, nonce: str | None = None):
    now = int(time.time())
    created = now if created is None else created
    expires = (created + 120) if expires is None else expires
    nonce = _b64u(os.urandom(16)) if nonce is None else nonce
    body_digest = "sha-256=:" + _b64u(hashlib.sha256(body).digest()) + ":"
    covered = '("@method" "@authority" "@path" "@query" "content-digest" "x-grant-kya")'
    params = f'{covered};created={created};expires={expires};nonce="{nonce}";keyid="{_jkt(jwk)}";alg="ed25519"'
    base = "\n".join([
        f'"@method": {method.upper()}',
        f'"@authority": {authority}',
        f'"@path": {path}',
        f'"@query": {"?" + query.lstrip("?") if query else ""}',
        f'"content-digest": {body_digest}',
        f'"x-grant-kya": {kya}',
        f'"@signature-params": {params}',
    ]).encode("utf-8")
    sig = _b64u(priv.sign(base))
    return {
        "X-Grant-KYA": kya,
        "Content-Digest": body_digest,
        "Signature-Input": f"sig1={params}",
        "Signature": f"sig1=:{sig}:",
        "Content-Type": "application/json",
    }


def test_pop_registration_and_private_no_store(api):
    ch = api.post("/v1/kya/challenge", json={"host": "testserver"})
    assert ch.status_code == 200
    assert ch.headers.get("cache-control") == "private, no-store, no-cache, must-revalidate"
    assert ch.headers.get("vary") == "Authorization, Signature-Input"
    chal = ch.json()
    priv = _seed_key(os.urandom(32))
    jwk = _pub_jwk(priv)
    proof = _canon({"nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"]})
    bad = api.post("/v1/kya/register", json={
        "public_key_jwk": jwk, "nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"], "signature": _b64u(b"0" * 64),
    })
    assert bad.status_code == 401
    # fresh challenge for valid registration
    ch2 = api.post("/v1/kya/challenge", json={"host": "testserver"}).json()
    proof2 = _canon({"nonce": ch2["nonce"], "timestamp": ch2["timestamp"], "host": ch2["host"]})
    reg = api.post("/v1/kya/register", json={
        "public_key_jwk": jwk, "nonce": ch2["nonce"], "timestamp": ch2["timestamp"], "host": ch2["host"], "signature": _b64u(priv.sign(proof2)),
    })
    assert reg.status_code == 200
    assert reg.headers.get("cache-control") == "private, no-store, no-cache, must-revalidate"
    assert reg.headers.get("vary") == "Authorization, Signature-Input"
    assert reg.headers.get("x-grant-kya")
    assert reg.headers.get("x-grant-protocol") == "grant://6.0"
    payload = protocol_v6._decode_payload(reg.headers["x-grant-kya"])
    assert payload["cnf"]["jkt"] == _jkt(jwk)
    assert payload["tier"] == 0
    assert "max_rps" not in payload


def test_rfc9421_rejects_wrong_host_replay_and_expiry(api, monkeypatch):
    monkeypatch.setenv("VOUCHERS_ENABLED", "true")
    priv, jwk, kya, _ = _register(api)
    body = b"{}"
    now = int(time.time())
    # wrong host
    wrong = _sign_request(priv, jwk, kya, method="POST", authority="evil.example", path="/v1/escrow/vouchers/issue", body=body, created=now, expires=now + 120)
    r = api.post("/v1/escrow/vouchers/issue", headers=wrong, content=body)
    assert r.status_code == 401
    # expired
    expired = _sign_request(priv, jwk, kya, method="POST", authority="testserver", path="/v1/escrow/vouchers/issue", body=body, created=now - 400, expires=now - 100)
    r = api.post("/v1/escrow/vouchers/issue", headers=expired, content=body)
    assert r.status_code == 401
    # valid then replay
    nonce = _b64u(os.urandom(16))
    ok = _sign_request(priv, jwk, kya, method="POST", authority="testserver", path="/v1/escrow/vouchers/issue", body=body, created=now, expires=now + 120, nonce=nonce)
    first = api.post("/v1/escrow/vouchers/issue", headers=ok, content=body)
    assert first.status_code == 200
    replay = api.post("/v1/escrow/vouchers/issue", headers=ok, content=body)
    assert replay.status_code == 401
    assert replay.json()["error"] == "nonce_replay"


def test_voucher_atomic_cas_and_caps(monkeypatch, tmp_path):
    monkeypatch.setenv("VOUCHERS_ENABLED", "true")
    monkeypatch.setattr(db, "SQLITE_PATH", tmp_path / "v6.db")
    monkeypatch.setattr(protocol_v6, "MAX_DAILY_VOUCHER_MICRO_CREDITS", 100)
    monkeypatch.setattr(protocol_v6, "MAX_IP_SUBNET_VOUCHERS_24H", 1)
    protocol_v6.ensure_schema()
    token, err = protocol_v6.issue_escrow_voucher("jkt_agent_a", "grant://agent/a", client_ip_hash="ip1", client_subnet_hash="sub1")
    assert err == "" and token
    # per-agent cap
    token2, err2 = protocol_v6.issue_escrow_voucher("jkt_agent_a", "grant://agent/a", client_ip_hash="ip2", client_subnet_hash="sub2")
    assert token2 == "" and err2 == "agent_voucher_cap_exceeded"
    # ip/subnet cap
    token3, err3 = protocol_v6.issue_escrow_voucher("jkt_agent_b", "grant://agent/b", client_ip_hash="ip1", client_subnet_hash="sub1")
    assert token3 == "" and err3 == "ip_subnet_voucher_cap_exceeded"
    # global cap (another subnet/ip but daily total exceeded)
    monkeypatch.setattr(protocol_v6, "MAX_IP_SUBNET_VOUCHERS_24H", 100)
    token4, err4 = protocol_v6.issue_escrow_voucher("jkt_agent_b", "grant://agent/b", client_ip_hash="ip2", client_subnet_hash="sub2")
    assert token4 == "" and err4 == "global_daily_voucher_cap_exceeded"

    # atomic CAS redeem
    monkeypatch.setattr(protocol_v6, "MAX_DAILY_VOUCHER_MICRO_CREDITS", 100000)
    monkeypatch.setattr(protocol_v6, "MAX_IP_SUBNET_VOUCHERS_24H", 100)
    redeem_token, err = protocol_v6.issue_escrow_voucher("jkt_agent_c", "grant://agent/c", client_ip_hash="ip9", client_subnet_hash="sub9")
    assert err == ""
    results = []

    def worker():
        try:
            ok, reason = protocol_v6.redeem_escrow_voucher(redeem_token, holder_jkt="jkt_agent_c", host="testserver")
            results.append((ok, reason))
        except Exception as e:
            results.append((False, type(e).__name__))

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads: t.start()
    for t in threads: t.join()
    assert sum(1 for ok, _ in results if ok) == 1
    assert sum(1 for ok, _ in results if not ok) == 19


def test_rfc9421_verify_probe_active(api):
    priv, jwk, kya, _ = _register(api)
    unsigned = api.post("/v1/kya/verify", content=b"{}")
    assert unsigned.status_code == 401
    assert unsigned.json()["error"] == "missing_headers"
    body = b"{}"
    hdrs = _sign_request(priv, jwk, kya, method="POST", authority="testserver", path="/v1/kya/verify", body=body)
    ok = api.post("/v1/kya/verify", headers=hdrs, content=body)
    assert ok.status_code == 200
    assert ok.json()["ok"] is True
    assert ok.headers.get("cache-control") == "private, no-store, no-cache, must-revalidate"
    replay = api.post("/v1/kya/verify", headers=hdrs, content=body)
    assert replay.status_code == 401
    assert replay.json()["error"] == "nonce_replay"


def test_stateless_degraded_challenge_and_pop_when_db_unavailable(monkeypatch):
    """DB outage must not break challenge/PoP registration; vouchers stay fail-closed."""
    def down(*args, **kwargs):
        raise db.DBUnavailable("simulated outage")

    monkeypatch.setattr(protocol_v6.db, "transaction", down)
    monkeypatch.setattr(protocol_v6, "ensure_schema", lambda *a, **k: None)
    ch = protocol_v6.issue_challenge("testserver")
    assert ch["nonce"].startswith(protocol_v6._STATELESS_CHALLENGE_PREFIX)
    priv = _seed_key(os.urandom(32))
    jwk = _pub_jwk(priv)
    proof = _canon({"nonce": ch["nonce"], "timestamp": ch["timestamp"], "host": ch["host"]})
    sig = _b64u(priv.sign(proof))
    token, payload, err = protocol_v6.register_agent(jwk, ch["nonce"], ch["timestamp"], ch["host"], sig)
    assert err == "" and token and payload["cnf"]["jkt"] == _jkt(jwk)
    # Replay rejected
    _, _, err2 = protocol_v6.register_agent(jwk, ch["nonce"], ch["timestamp"], ch["host"], sig)
    assert err2 == "invalid_or_replayed_challenge"
    # RFC 9421 verification stays active via per-instance nonce cache on the probe
    hdrs = _sign_request(priv, jwk, token, method="POST", authority="testserver", path="/v1/kya/verify", body=b"{}")
    res = protocol_v6.verify_rfc9421_request(
        hdrs, authority="testserver", method="POST", path="/v1/kya/verify", body=b"{}",
        allow_stateless_nonce_cache=True,
    )
    assert res["valid"] is True
    replay = protocol_v6.verify_rfc9421_request(
        hdrs, authority="testserver", method="POST", path="/v1/kya/verify", body=b"{}",
        allow_stateless_nonce_cache=True,
    )
    assert replay["valid"] is False and replay["reason"] == "nonce_replay"
    # Voucher paths remain strictly DB-atomic / fail closed on DB outage
    monkeypatch.setenv("VOUCHERS_ENABLED", "true")
    with pytest.raises(db.DBUnavailable):
        protocol_v6.verify_rfc9421_request(
            hdrs, authority="testserver", method="POST", path="/v1/kya/verify", body=b"{}",
        )
    with pytest.raises(db.DBUnavailable):
        protocol_v6.issue_escrow_voucher("jkt", "grant://agent/x", client_ip_hash="ip", client_subnet_hash="sub")
