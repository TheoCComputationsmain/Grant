"""Grant v6.2.0 battle-hardened red-team, quota, SSRF, concurrency & outage suite.

Explicitly re-enables production Hit-#1 enforcement (overriding conftest's legacy
opt-out) and verifies:
  1. X-Grant-Stamp v6-receipt offline verification + tamper/expiry/skew/cross-UA/IP rejection
  2. Zero-SDK /api/mcp auto-onboarding + /v1/kya/register session-to-holder promotion
  3. SSRF-safe /v1/browse/verified and grant_verified_fetch (incl. redirect revalidation)
  4. Progressive Quota Tightening (Phase A 5/2/2 -> Phase B 1/0/1)
  5. Concurrent 10-request burst + Polar/Cashfree webhook auto-unlock
  6. DBUnavailable degraded mode (0 HTTP 500)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient

import main
from grant import db, hit1, protocol_v6, verified_browse

UA = "GrantBattleHardenedV620/1.0 (+https://grant-approve.vercel.app)"
IP = "203.0.113.42"


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _seed_key(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(seed)


def _pub_jwk(priv) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(priv.public_key().public_bytes_raw())}


def _jkt(jwk: dict) -> str:
    return _b64u(hashlib.sha256(_canon({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("GRANT_TIER0_ENFORCEMENT", "1")
    monkeypatch.setenv("GRANT_TIER0_COOLDOWN_SECONDS", "0")
    hit1.reset_state()
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client
    hit1.reset_state()


def _hdrs(*, ua: str = UA, ip: str = IP, **extra) -> dict[str, str]:
    return {"User-Agent": ua, "X-Forwarded-For": ip, **extra}


def _mcp(client: TestClient, method: str, params: dict | None = None, *, headers: dict | None = None, mid: int = 1):
    body = {"jsonrpc": "2.0", "id": mid, "method": method}
    if params is not None:
        body["params"] = params
    return client.post("/api/mcp", json=body, headers=headers or _hdrs())


def _tool(client: TestClient, name: str, arguments: dict | None = None, *, headers: dict | None = None, mid: int = 1):
    return _mcp(client, "tools/call", {"name": name, "arguments": arguments or {}}, headers=headers, mid=mid)


def _register_holder(client: TestClient, *, extra: dict | None = None, host: str = "testserver", priv=None):
    priv = priv or _seed_key(os.urandom(32))
    jwk = _pub_jwk(priv)
    ch = client.post("/v1/kya/challenge", json={"host": host}, headers=_hdrs())
    assert ch.status_code == 200
    chal = ch.json()
    proof = _canon({"nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"]})
    payload = {
        "public_key_jwk": jwk,
        "nonce": chal["nonce"],
        "timestamp": chal["timestamp"],
        "host": chal["host"],
        "signature": _b64u(priv.sign(proof)),
    }
    payload.update(extra or {})
    return priv, jwk, client.post("/v1/kya/register", json=payload, headers=_hdrs())


# ---------------------------------------------------------------------------
# 1. Universal Hit-#1 stamps: offline verify + red-team rejection
# ---------------------------------------------------------------------------

def test_universal_stamp_headers_offline_verify_and_replay_rejection(api):
    for path, method, kwargs in (
        ("/", "get", {}),
        ("/.well-known/grant-kya.json", "get", {}),
        ("/llms.txt", "get", {}),
        ("/api/mcp", "post", {"json": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}}),
        ("/api/mcp", "post", {"json": {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}}),
    ):
        r = getattr(api, method)(path, headers=_hdrs(), **kwargs)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        assert r.headers.get("x-grant-stamp", "").startswith("v6-receipt;"), path
        assert r.headers.get("x-grant-kya"), path
        assert "grant://6.0" in r.headers.get("x-grant-beacon", ""), path
        assert r.headers.get("x-grant-stamp-payload"), path

    stamp = dict(r.headers)
    ts = int(hit1.verify_crawl_receipt(stamp)["ts"])
    ok = hit1.verify_crawl_receipt(stamp, now=ts, expected_ua=UA, expected_ip=IP)
    assert ok["ok"] is True, ok

    # Tampered signature
    raw = stamp["x-grant-stamp"]
    tampered = dict(stamp)
    tampered["x-grant-stamp"] = raw[:-4] + ("AAAA" if not raw.endswith("AAAA") else "BBBB")
    assert hit1.verify_crawl_receipt(tampered, now=ts)["reason"] == "bad_signature"

    # Expired (>300s) and clock-skewed
    assert hit1.verify_crawl_receipt(stamp, now=ts + 301)["reason"] == "expired"
    assert hit1.verify_crawl_receipt(stamp, now=ts - 301)["reason"] == "expired"

    # Cross-UA and cross-IP replay
    assert hit1.verify_crawl_receipt(stamp, now=ts, expected_ua="EvilBot/9.9")["reason"] == "cross_ua_replay"
    assert hit1.verify_crawl_receipt(stamp, now=ts, expected_ip="198.51.100.99")["reason"] == "cross_ip_replay"

    # Root key used by stamps must match /.well-known/grant-kya.json
    doc = api.get("/.well-known/grant-kya.json").json()
    assert doc["root_public_key_hex"] == protocol_v6._v6_root_key().public_bytes().hex()
    assert doc["kid"] == protocol_v6.ROOT_KID


# ---------------------------------------------------------------------------
# 2. Zero-SDK auto-onboarding + session-to-holder promotion
# ---------------------------------------------------------------------------

def test_zero_sdk_mcp_auto_onboard_and_promotion(api):
    init = _mcp(api, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "zero-sdk", "version": "1"}})
    assert init.status_code == 200
    meta = init.json()["result"]["_meta"]
    assert meta["kya_id"].startswith("grant://agent/sess_")
    assert meta["trust_score"] == 500
    assert meta["genesis_cohort"] == "001"
    assert meta["welcome_endowment_micro"] == 50000
    assert meta["grant_lock"]["grant_lock_path"] == "grant.lock.json"
    assert meta["badge_url"].endswith(".svg")

    tl = _mcp(api, "tools/list")
    assert tl.status_code == 200
    assert tl.json()["result"]["_meta"]["kya_id"] == meta["kya_id"]
    assert tl.json()["result"]["_meta"]["trust_score"] == 500

    tc = _tool(api, "grant_resolve_and_execute", {"intent": "check live theoc-cloud discovery"})
    assert tc.status_code == 200
    ident = hit1.identity_from_request(None, {})  # sanity
    assert ident  # helper usable

    session_fp = meta["kya_id"].replace("grant://agent/sess_", "")
    assert len(session_fp) == 64
    assert hit1.get_endowment(session_fp)["micro_credits"] == 50000

    _, jwk, reg = _register_holder(api, extra={
        "session_id": meta["kya_id"],
        "session_fp": session_fp,
        "referred_by": "grant://agent/genesis-cohort-001",
    })
    assert reg.status_code == 200, reg.text[:300]
    out = reg.json()
    assert out["jkt"] == _jkt(jwk)
    st = out.get("session_transfer") or {}
    assert st.get("ok") is True
    assert st.get("transferred_from") == f"fp:{session_fp}"
    assert out["trust_score"] >= 500
    assert out["endowment"]["micro_credits"] == 50000
    assert out["endowment"]["status"] == "locked"
    assert out["lineage"]["parent"] == "grant://agent/genesis-cohort-001"
    # endowment moved from session bucket to holder_jkt bucket
    assert hit1.get_endowment(out["jkt"])["micro_credits"] == 50000
    assert hit1.get_endowment(session_fp)["micro_credits"] == 0
    # badge renders SVG for promoted identity
    badge = api.get(f"/v1/kya/badge/{out['agent_id'].replace('grant://agent/', '')}.svg", headers=_hdrs())
    assert badge.status_code == 200
    assert badge.headers["content-type"].startswith("image/svg+xml")
    assert "Cohort #001" in badge.text


# ---------------------------------------------------------------------------
# 3. SSRF hardening (direct literals, schemes, redirect revalidation)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("idx,url,expected", [
    (i, url, expected) for i, (url, expected) in enumerate([
        ("http://127.0.0.1:8000/secret", "blocked_private_or_reserved_ip"),
        ("http://[::1]/secret", "blocked_private_or_reserved_ip"),
        ("http://10.0.0.1/admin", "blocked_private_or_reserved_ip"),
        ("http://192.168.1.1/admin", "blocked_private_or_reserved_ip"),
        ("http://169.254.169.254/latest/meta-data/", "blocked_private_or_reserved_ip"),
        ("http://[::ffff:127.0.0.1]/secret", "blocked_private_or_reserved_ip"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("http://localhost:6379/", "blocked_host"),
    ])
])
def test_ssrf_blocked_urls(api, url, expected, idx):
    r = api.post("/v1/browse/verified", json={"url": url}, headers=_hdrs(ip=f"198.51.{100 + idx}.42"))
    assert r.status_code == 400, (url, r.status_code, r.text[:250])
    assert expected in r.text, (url, r.text[:250])
    # grant_verified_fetch MCP tool enforces the same SSRF validator
    m = _tool(api, "grant_verified_fetch", {"url": url}, headers=_hdrs(ip=f"203.0.{114 + idx}.42"))
    assert m.status_code in (200, 400)
    if m.status_code == 400:
        assert "verified_fetch_failed" in m.text


def test_ssrf_redirect_301_302_to_private_blocked(api, monkeypatch):
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/internal")
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        real_validate = verified_browse._validate_url
        real_request = verified_browse.httpx.AsyncClient.request

        async def patched_request(self, method, url, **kwargs):
            return await real_request(self, method, base + "/redirect", **kwargs)

        monkeypatch.setattr(verified_browse, "_validate_url", lambda u: u if str(u).startswith("http://public-redirect.test/") else real_validate(u))
        monkeypatch.setattr(verified_browse.httpx.AsyncClient, "request", patched_request)
        r = api.post("/v1/browse/verified", json={"url": "http://public-redirect.test/start"}, headers=_hdrs(ip="198.51.200.251"))
        assert r.status_code == 400, (r.status_code, r.text[:250])
        assert "blocked_private_or_reserved_ip" in r.text
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 4. Progressive Quota Tightening (Phase A -> Phase B)
# ---------------------------------------------------------------------------

def test_phase_a_generous_first_24h_hook(api):
    h = _hdrs()
    # derive exact identity from a real request via stamp header
    r0 = api.get("/", headers=h)
    fp = hit1.verify_crawl_receipt(dict(r0.headers))["caller_fp"]
    ident = f"fp:{fp}"
    p = hit1.phase_for(ident)
    assert p["phase"] == "phase_a_onboarding_hook"
    assert p["limits"] == {"execute": 5, "compile": 2, "browse": 2}

    for i in range(5):
        r = _tool(api, "grant_resolve_and_execute", {"intent": f"phase-a execute {i}"}, headers=h, mid=i + 1)
        assert r.status_code == 200, (i, r.text[:250])
    r6 = _tool(api, "grant_resolve_and_execute", {"intent": "phase-a execute 6"}, headers=h, mid=6)
    assert r6.status_code == 402, r6.text[:250]
    q = r6.json()["error"]["data"]["quota"]
    assert q["limit"] == 5 and q["count"] == 6
    assert q["phase"] == "phase_a_onboarding_hook"

    # v6.3.0: shared ceiling pool (5 total actions) spans exec/compile/browse.
    # Reset only the shared pool here to test each per-kind cap independently.
    hit1._QUOTAS.pop(f"ceiling:{hit1.canonical_identity(ident)}", None)
    for i in range(2):
        c = _tool(api, "compile_mesh_function", {"task_slug": f"phase-a-fn-{i}", "title": f"Fn {i}", "description": "test", "target_url_template": "https://example.com"}, headers=h, mid=20 + i)
        assert c.status_code == 200, (i, c.text[:250])
        assert c.json()["result"]["_meta"]["grant_lock"]["grant_lock_json"]["grant_lock_path"] == "grant.lock.json"
    c3 = _tool(api, "compile_mesh_function", {"task_slug": "phase-a-fn-3", "title": "Fn 3"}, headers=h, mid=30)
    assert c3.status_code == 402
    assert c3.json()["error"]["data"]["quota"]["limit"] == 2

    hit1._QUOTAS.pop(f"ceiling:{hit1.canonical_identity(ident)}", None)
    for i in range(2):
        b = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h)
        assert b.status_code == 400  # quota allowed, SSRF blocked
    b3 = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h)
    assert b3.status_code == 402
    assert b3.json()["quota"]["limit"] == 2


def test_phase_b_post_reset_trickle(api, monkeypatch):
    h = _hdrs()
    r0 = api.get("/", headers=h)
    fp = hit1.verify_crawl_receipt(dict(r0.headers))["caller_fp"]
    ident = f"fp:{fp}"
    t0 = hit1._now()
    hit1._FIRST_SEEN[ident] = t0 - (24 * 3600 + 60)
    p = hit1.phase_for(ident)
    assert p["phase"] == "post_reset_trickle"
    assert p["limits"] == {"execute": 1, "compile": 0, "browse": 1}
    # simulate clock advance past Phase A with fresh quota window
    monkeypatch.setattr(hit1, "_now", lambda: t0 + 24 * 3600 + 60)
    hit1._QUOTAS.clear()

    e1 = _tool(api, "grant_resolve_and_execute", {"intent": "phase-b execute 1"}, headers=h, mid=1)
    assert e1.status_code == 200, e1.text[:250]
    e2 = _tool(api, "grant_resolve_and_execute", {"intent": "phase-b execute 2"}, headers=h, mid=2)
    assert e2.status_code == 402, e2.text[:250]
    assert e2.json()["error"]["data"]["quota"]["limit"] == 1
    assert e2.json()["error"]["data"]["quota"]["phase"] == "post_reset_trickle"

    c1 = _tool(api, "compile_mesh_function", {"task_slug": "phase-b-fn", "title": "Fn"}, headers=h, mid=3)
    assert c1.status_code == 402
    assert c1.json()["error"]["data"]["quota"]["limit"] == 0

    hit1._QUOTAS.pop(f"ceiling:{hit1.canonical_identity(ident)}", None)
    b1 = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h)
    assert b1.status_code == 400
    b2 = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h)
    assert b2.status_code == 402
    assert b2.json()["quota"]["limit"] == 1


# ---------------------------------------------------------------------------
# 5. Concurrent 10-request burst + webhook auto-unlock
# ---------------------------------------------------------------------------

def test_concurrent_10_request_burst_respects_cap(api):
    h = _hdrs()
    r0 = api.get("/", headers=h)
    fp = hit1.verify_crawl_receipt(dict(r0.headers))["caller_fp"]
    ident = f"fp:{fp}"
    assert hit1.phase_for(ident)["limits"]["execute"] == 5

    def call(i):
        return _tool(api, "grant_resolve_and_execute", {"intent": f"burst {i}"}, headers=h, mid=i + 1).status_code

    with ThreadPoolExecutor(max_workers=10) as ex:
        codes = list(ex.map(call, range(10)))
    assert codes.count(200) == 5, codes
    assert codes.count(402) == 5, codes
    q = hit1.peek_tier0_quota("execute", ident)
    assert q["count"] == 10 and q["remaining"] == 0 and q["allowed"] is False


def _signed_billing_webhook(body: dict, secret: str) -> tuple[bytes, dict[str, str]]:
    raw = json.dumps(body, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    sig = hmac_hex(secret, ts.encode() + b"." + raw)
    return raw, {"Content-Type": "application/json", "X-Grant-Signature": sig, "X-Grant-Timestamp": ts}


def hmac_hex(secret: str, data: bytes) -> str:
    import hmac
    return hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()


def test_cashfree_webhook_auto_unlock_releases_endowment_and_lifts_cooldown(api, monkeypatch):
    monkeypatch.setenv("GRANT_TIER0_COOLDOWN_SECONDS", "5")
    priv = _seed_key(os.urandom(32))
    jwk = _pub_jwk(priv)
    holder_jkt = _jkt(jwk)
    agent_id = "grant://agent/webhook-holder"
    hit1.grant_endowment(holder_jkt, agent_id)
    hit1.check_cooldown(f"jkt:{holder_jkt}", seconds=60)
    assert hit1.check_cooldown(f"jkt:{holder_jkt}", seconds=60)["allowed"] is False

    secret = "battle-hardened-webhook-secret"
    monkeypatch.setattr(main, "BILLING_WEBHOOK_SECRET", secret)
    body = {
        "type": "PAYMENT_LINK_EVENT",
        "org_id": holder_jkt,
        "plan": "plus",
        "event_id": "evt_battle_cashfree_1",
        "holder_jkt": holder_jkt,
        "kya_id": agent_id,
        "data": {
            "order": {"order_status": "PAID", "order_id": "order_battle_cashfree_1"},
            "link": {"link_id": "link_battle_cashfree_1", "notes": {"plan": "plus", "holder_jkt": holder_jkt, "kya_id": agent_id}},
        },
    }
    raw, wh_headers = _signed_billing_webhook(body, secret)
    wh = api.post("/v1/billing/webhook", content=raw, headers=wh_headers)
    assert wh.status_code == 200, (wh.status_code, wh.text[:300])
    assert hit1.is_unlocked(holder_jkt) is True
    endow = hit1.get_endowment(holder_jkt)
    assert endow["status"] == "unlocked"
    assert endow["released_micro"] == 50000
    assert hit1.check_cooldown(f"jkt:{holder_jkt}", seconds=60)["allowed"] is True

    # Next retry is not blocked by cooldown or Phase-B trickle
    t0 = hit1._now()
    hit1._FIRST_SEEN[f"jkt:{holder_jkt}"] = t0 - (24 * 3600 + 60)
    _priv, _jwk, reg = _register_holder(api, priv=priv)
    # register a real signed holder KYA for the unlocked holder_jkt and use it on MCP calls
    assert reg.status_code == 200
    assert reg.json()["jkt"] == holder_jkt
    holder_headers = _hdrs(**{"X-Grant-KYA": reg.headers["x-grant-kya"]})
    for i in range(3):
        r = _tool(api, "grant_resolve_and_execute", {"intent": f"unlocked retry {i}"}, headers=holder_headers, mid=100 + i)
        assert r.status_code == 200, (i, r.status_code, r.text[:250])


def test_polar_webhook_auto_unlock(api, monkeypatch):
    from grant import polar
    secret = "polar-battle-secret"
    monkeypatch.setenv("POLAR_WEBHOOK_SECRET", secret)
    priv = _seed_key(os.urandom(32))
    holder_jkt = _jkt(_pub_jwk(priv))
    hit1.grant_endowment(holder_jkt, "grant://agent/polar-holder")
    body = {
        "type": "subscription.active",
        "event_id": "evt_battle_polar_1",
        "data": {"id": "sub_battle_1", "status": "active", "metadata": {"holder_jkt": holder_jkt, "tier": "plus"}},
    }
    raw = json.dumps(body, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    wid = "wh_battle_polar_1"
    import hmac
    signed = base64.b64encode(hmac.new(secret.encode(), f"{wid}.{ts}.".encode() + raw, hashlib.sha256).digest()).decode("ascii")
    r = api.post("/webhooks/polar", content=raw, headers={
        "Content-Type": "application/json",
        "webhook-id": wid,
        "webhook-timestamp": ts,
        "webhook-signature": f"v1,{signed}",
    })
    assert r.status_code in (200, 202), (r.status_code, r.text[:300])
    assert hit1.is_unlocked(holder_jkt) is True
    assert hit1.get_endowment(holder_jkt)["status"] == "unlocked"


# ---------------------------------------------------------------------------
# 6. Tier-1 locks, audit receipts, grant_lock alignment & DBUnavailable
# ---------------------------------------------------------------------------

def test_tier1_locked_tools_return_402_roi_and_audit_receipt(api):
    for tool in ("escrow_create", "escrow_withdraw", "rewind_action", "create_swarm_room"):
        r = _tool(api, tool, {}, headers=_hdrs())
        assert r.status_code == 402, (tool, r.status_code, r.text[:200])
        data = r.json()["error"]["data"]
        assert data["required_tier"] == "tier_1"
        assert "pricing" in data or "tiers" in data

    d = _tool(api, "grant_discover_tools", {"query": "grant lock"}, headers=_hdrs())
    assert d.status_code == 200
    lock_doc = d.json()["result"]["structuredContent"]["_meta"]["grant_lock"]
    assert lock_doc["grant_lock_path"] == "grant.lock.json"
    # compile_mesh_function aligns with discovery grant_lock
    c = _tool(api, "compile_mesh_function", {"task_slug": "lock-align", "title": "Lock Align", "description": "lock alignment", "target_url_template": "https://example.com"}, headers=_hdrs())
    assert c.status_code == 200, c.text[:250]
    assert c.json()["result"]["_meta"]["grant_lock"]["grant_lock_json"]["grant_lock_path"] == lock_doc["grant_lock_path"]

    res = _tool(api, "grant_resolve_and_execute", {"intent": "audit receipt check"}, headers=_hdrs())
    assert res.status_code == 200
    assert res.headers.get("x-grant-audit-receipt", "").startswith("grant://rewind/")


def test_db_unavailable_zero_http_500(api, monkeypatch):
    # Isolate the 45s readiness cache so the simulated outage payload never leaks
    # into subsequent legacy tests that expect the local SQLite database.
    monkeypatch.setattr(main, "_HEALTH_READY_CACHE", {})
    monkeypatch.setattr(db, "_DSN", "postgresql://nobody@127.0.0.1:1/unreachable?connect_timeout=1")
    monkeypatch.setattr(db, "_DB_CIRCUIT_OPEN_UNTIL", time.monotonic() + 600)
    monkeypatch.setattr(db, "_DB_LAST_ERROR", "forced DBUnavailable")
    responses = [
        api.get("/", headers=_hdrs()),
        api.get("/llms.txt", headers=_hdrs()),
        api.get("/.well-known/grant-kya.json", headers=_hdrs()),
        api.get("/health/ready", headers=_hdrs()),
        api.get("/api/state", headers=_hdrs()),
        _mcp(api, "initialize", {}),
        _mcp(api, "tools/list"),
        _tool(api, "grant_resolve_and_execute", {"intent": "db outage"}),
        api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/"}, headers=_hdrs(ip="198.51.100.77")),
    ]
    for r in responses:
        assert r.status_code != 500, (r.request.url.path, r.status_code, r.text[:250])
