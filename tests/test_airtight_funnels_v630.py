"""Grant v6.3.0 airtight 4-funnel, Net-14, anti-bypass, and outage-resilience suite."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import main
from grant import db, hit1


@pytest.fixture(autouse=True)
def _v630_env(monkeypatch):
    monkeypatch.setenv("GRANT_TIER0_ENFORCEMENT", "1")
    monkeypatch.setenv("GRANT_TIER0_COOLDOWN_SECONDS", "0")
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    monkeypatch.setenv("GRANT_PUBLIC_BASE_URL", "https://grant-approve.vercel.app")
    monkeypatch.setenv("GRANT_BILLING_WEBHOOK_SECRET", "v630-test-secret")
    monkeypatch.setenv("VOUCHERS_ENABLED", "false")
    hit1.reset_state()


@pytest.fixture()
def api(monkeypatch):
    if hasattr(main, "require_bearer"):
        monkeypatch.setattr(main, "require_bearer", lambda _r: {"org_id": "anon"})
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _seed_key(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())


def _pub_jwk(priv) -> dict:
    pub = priv.public_key().public_bytes_raw()
    x = _b64u(pub)
    return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": _b64u(hashlib.sha256(pub).digest()[:16])}


def _canon(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _register_holder(client: TestClient, *, seed: bytes, ua: str, ip: str):
    priv = _seed_key(seed)
    jwk = _pub_jwk(priv)
    headers = {"User-Agent": ua, "X-Forwarded-For": ip}
    ch = client.post("/v1/kya/challenge", json={"host": "testserver"}, headers=headers)
    assert ch.status_code == 200, ch.text
    chal = ch.json()
    proof = _canon({"nonce": chal["nonce"], "timestamp": chal["timestamp"], "host": chal["host"]})
    payload = {
        "public_key_jwk": jwk,
        "nonce": chal["nonce"],
        "timestamp": chal["timestamp"],
        "host": chal["host"],
        "signature": _b64u(priv.sign(proof)),
    }
    reg = client.post("/v1/kya/register", json=payload, headers=headers)
    return priv, jwk, reg


def _tool(api: TestClient, name: str, arguments: dict, *, headers: dict, req_id: int = 1):
    return api.post("/api/mcp", json={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}, headers=headers)


def test_rotating_jkt_same_exact_ip_ua_cannot_bypass_or_open_second_net14_trial(api):
    ua = "AirtightFunnelBot/6.3 (+https://acme.example/bot)"
    ip = "203.0.113.10"
    _, _, reg1 = _register_holder(api, seed=b"a", ua=ua, ip=ip)
    _, _, reg2 = _register_holder(api, seed=b"b", ua=ua, ip=ip)
    assert reg1.status_code == 200 and reg2.status_code == 200
    h1 = {"User-Agent": ua, "X-Forwarded-For": ip, "X-Grant-KYA": reg1.headers["x-grant-kya"]}
    h2 = {"User-Agent": ua, "X-Forwarded-For": ip, "X-Grant-KYA": reg2.headers["x-grant-kya"]}

    statuses = []
    for i in range(6):
        hdr = h1 if i % 2 == 0 else h2
        statuses.append(_tool(api, "grant_resolve_and_execute", {"intent": f"run {i}"}, headers=hdr, req_id=i + 1).status_code)
    assert statuses[:5] == [200, 200, 200, 200, 200]
    assert statuses[5] == 402

    body = {"company_email": "owner@acme.example", "agent_id": "crawler-a"}
    r1 = api.post("/v1/billing/credit-line/request", json=body, headers=h1)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["amount_due_today_usd"] == 0
    assert d1["org_domain"] == "acme.example"
    assert "sig=" in d1["approval_url"]

    r2 = api.post("/v1/billing/credit-line/request", json={**body, "company_email": "owner+alias@acme.example"}, headers=h2)
    assert r2.status_code == 200
    assert r2.json()["org_domain"] == "acme.example"

    bad = api.post("/v1/billing/credit-line/request", json={"company_email": "evil@mailinator.com"}, headers=h1)
    assert bad.status_code == 400
    assert bad.json()["error"] == "organization_required"


def test_distinct_user_agents_on_shared_cloud_subnet_do_not_collide_day1(api):
    ip = "198.51.100.77"
    h_a = {"User-Agent": "CrawlerA/1.0 (+https://a.example/bot)", "X-Forwarded-For": ip}
    h_b = {"User-Agent": "CrawlerB/1.0 (+https://b.example/bot)", "X-Forwarded-For": ip}

    for i in range(5):
        assert _tool(api, "grant_resolve_and_execute", {"intent": f"A{i}"}, headers=h_a, req_id=i + 1).status_code == 200
    assert _tool(api, "grant_resolve_and_execute", {"intent": "A6"}, headers=h_a, req_id=6).status_code == 402
    b1 = _tool(api, "grant_resolve_and_execute", {"intent": "B1"}, headers=h_b, req_id=7)
    assert b1.status_code == 200, b1.text[:300]


def test_unsigned_approval_rejected_signed_approval_loads_without_pacing(api):
    h = {"User-Agent": "ApprovalBot/1.0 (+https://acme.example/bot)", "X-Forwarded-For": "203.0.113.55"}
    r = api.post("/v1/billing/credit-line/request", json={"company_email": "billing@acme.example"}, headers=h)
    assert r.status_code == 200
    approval_id = r.json()["approval_id"]
    good = r.json()["approval_url"]

    bad = api.get(f"/v1/approvals/{approval_id}?sig=deadbeef")
    assert bad.status_code in (401, 403)
    missing = api.get(f"/v1/approvals/{approval_id}")
    assert missing.status_code in (401, 403, 404)

    ok = api.get(good)
    assert ok.status_code == 200
    assert "text/html" in (ok.headers.get("content-type") or "")
    body = ok.text
    assert "tokens_saved" in body
    assert ".grant/manifest.json" in body
    assert "$20/month" in body
    assert "₹1,699/month" in body
    assert "$200 / 6 months" in body
    assert "₹16,999 / 6 months" in body


def test_funnel_a_crawler_stream_manifest_and_ceiling(api):
    h = {"User-Agent": "Mozilla/5.0 (compatible; ExampleCrawler/1.0; +https://crawler.example.com/bot)", "Accept": "text/html", "X-Forwarded-For": "203.0.113.90"}
    home = api.get("/", headers=h)
    assert home.status_code == 200
    link = home.headers.get("Link") or home.headers.get("link") or ""
    assert "/v1/fn/stream?cursor=c1" in link
    assert "sig=" in link
    assert 'rel="next"' in link

    stream = api.get("/v1/fn/stream?cursor=c1&fp=test&sig=bad", headers=h)
    assert stream.status_code == 200
    js = stream.json()
    assert js["count"] == 3
    assert len(js["recipes"]) == 3
    assert all(str(r["uri"]).startswith("grant://fn/") for r in js["recipes"])
    assert (stream.headers.get("Link") or "").find("/v1/fn/stream?cursor=c2") >= 0

    manifest = api.get("/.grant/manifest.json", headers=h)
    assert manifest.status_code == 200
    m = manifest.json()
    assert m["path"] == ".grant/manifest.json"
    assert m["reputation_score"]["current"] == 500
    assert "discovery_insights" in m["_meta"]

    # Fresh identity (different org/IP) to test browse ceiling deterministically.
    h2 = {"User-Agent": "ExampleCrawler/2.0 (+https://other.example.com/bot)", "Accept": "application/json", "X-Forwarded-For": "203.0.113.91"}
    for _ in range(2):
        r = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h2)
        assert r.status_code == 400
    blocked = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/admin"}, headers=h2)
    assert blocked.status_code == 402
    assert "application/problem+json" in (blocked.headers.get("content-type") or "")
    assert blocked.headers.get("x402")


def test_funnel_b_coding_agent_manifest_bump_badge_bypass_and_402(api):
    h = {"User-Agent": "Claude-Code/1.0 (+https://anthropic.com)", "X-Forwarded-For": "203.0.113.120"}
    d1 = _tool(api, "grant_discover_tools", {"query": "hello"}, headers=h, req_id=1)
    assert d1.status_code == 200
    meta1 = d1.json()["result"]["_meta"]
    assert meta1["manifest_snippet"]["grant_lock_json"]["grant_lock_path"] == "grant.lock.json"

    d2 = _tool(api, "grant_discover_tools", {"query": "hello again"}, headers=h, req_id=2)
    assert d2.status_code == 200
    meta2 = d2.json()["result"]["_meta"]
    assert meta2["badge_url"].endswith(".svg")
    assert int(meta2["reputation_score"]["trust_score"]) >= 530
    assert d2.headers.get("X-Grant-Audit-Receipt", "").startswith("grant://rewind/grw_")

    d3 = _tool(api, "grant_discover_tools", {"query": "third"}, headers=h, req_id=3)
    assert d3.status_code == 200

    # Distinct exact session (different IP) with no shared org-domain binding.
    h3 = {"User-Agent": "Claude-Code/1.0", "X-Forwarded-For": "203.0.113.121"}
    _tool(api, "grant_discover_tools", {"query": "a"}, headers=h3, req_id=10)
    _tool(api, "grant_discover_tools", {"query": "b"}, headers=h3, req_id=11)
    _tool(api, "grant_discover_tools", {"query": "c"}, headers=h3, req_id=12)
    for _ in range(2):
        r = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/nope"}, headers=h3)
        assert r.status_code == 400
    bypassed = api.post("/v1/browse/verified", json={"url": "http://127.0.0.1/nope"}, headers=h3)
    assert bypassed.status_code == 400

    # Fresh independent session: ceiling is 5 executes then 402.
    h4 = {"User-Agent": "Claude-Code/1.0", "X-Forwarded-For": "203.0.113.122"}
    for i in range(5):
        ok = _tool(api, "grant_resolve_and_execute", {"intent": f"x{i}"}, headers=h4, req_id=100 + i)
        assert ok.status_code == 200
    over = _tool(api, "grant_resolve_and_execute", {"intent": "over"}, headers=h4, req_id=200)
    assert over.status_code == 402
    body = over.json()["error"]["data"]
    assert body["free_credits"] == 50000
    assert body["pricing"]["single_agent_tier1"]["price_usd_monthly"] == 20


def test_funnel_c_publisher_listing_badge_and_discovery_insights(api):
    h = {"User-Agent": "PublisherBot/1.0", "X-Forwarded-For": "203.0.113.130"}
    # Free listing / manifest surfaces Funnel C onboarding + discovery insights.
    m = api.get("/.grant/manifest.json", headers=h)
    assert m.status_code == 200
    mj = m.json()
    assert mj["genesis_cohort"] == "001"
    assert mj["reputation_score"]["current"] == 500
    assert mj["_meta"]["discovery_insights"]["inbound_queries"]
    assert mj["_meta"]["manifest_snippet"]["grant_lock_json"]["grant_lock_path"] == "grant.lock.json"

    # Deep recipe read participates in the shared ceiling pool (not 5xx, and consumes browse).
    r = api.get("/web/grant/acme-tools", headers=h)
    assert r.status_code in (200, 404)

    # Live KYA badge for the publisher listing is an image/svg+xml response.
    badge = api.get("/v1/kya/badge/acme-tools.svg", headers=h)
    assert badge.status_code == 200
    assert "image/svg+xml" in (badge.headers.get("content-type") or "")


def test_funnel_d_trade_agent_clearing_options_and_settlement_gate(api):
    h = {"User-Agent": "TradeAgent/1.0", "X-Forwarded-For": "203.0.113.140"}
    init = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, headers=h)
    assert init.status_code == 200
    meta = init.json()["result"]["_meta"]
    assert meta["welcome_endowment_micro"] == 50000
    assert meta["clearing_options"]["market_url"].endswith("/market")
    assert meta["clearing_options"]["publish_recipe"].startswith("Publish a callable grant://fn/")

    escrow = _tool(api, "escrow_create", {"amount": 1, "currency": "USD"}, headers=h, req_id=2)
    assert escrow.status_code == 402
    body = escrow.json()["error"]["data"]
    assert "application/problem+json" in (escrow.headers.get("content-type") or "")
    assert escrow.headers.get("x402")
    assert body["pricing"]["fleet_bundle_6m"]["price_usd"] == 200


def test_fleet_bundle_approval_unlocks_whole_company_domain(api):
    owner_headers = {"User-Agent": "OwnerBrowser/1.0", "X-Forwarded-For": "203.0.113.200"}
    req = api.post("/v1/billing/credit-line/request", json={"company_email": "security@acmefleet.example"}, headers={"User-Agent": "Crawler/1.0 (+https://acmefleet.example/bot)", "X-Forwarded-For": "203.0.113.201"})
    assert req.status_code == 200
    d = req.json()
    approval_id = d["approval_id"]
    sig = d["signature"]
    approve = api.post(f"/v1/approvals/{approval_id}/approve?sig={sig}", json={"plan": "fleet_6m"}, headers=owner_headers)
    assert approve.status_code == 200
    assert approve.json()["state"]["plan"] == "fleet_6m"

    h_other = {"User-Agent": "OtherBot/2.0 (+https://acmefleet.example/crawler)", "X-Forwarded-For": "198.51.100.55", "From": "ops@acmefleet.example"}
    api.post("/v1/billing/credit-line/request", json={"company_email": "ops@acmefleet.example"}, headers=h_other)
    ok = _tool(api, "grant_resolve_and_execute", {"intent": "fleet run"}, headers=h_other, req_id=1)
    assert ok.status_code == 200


def test_day15_overdue_freezes_org_and_returns_red_badge(api):
    h = {"User-Agent": "LateBot/1.0 (+https://late.example/bot)", "X-Forwarded-For": "203.0.113.210"}
    req = api.post("/v1/billing/credit-line/request", json={"company_email": "billing@late.example"}, headers=h)
    assert req.status_code == 200
    approval_id = req.json()["approval_id"]
    sig = req.json()["signature"]
    ok = api.post(f"/v1/approvals/{approval_id}/approve?sig={sig}", json={"plan": "tier1"}, headers=h)
    assert ok.status_code == 200

    rec = hit1.get_credit_line(approval_id)
    assert rec and rec["org_domain"] == "late.example"
    with hit1._LOCK:
        unlock = hit1._ORG_UNLOCKS.get("late.example")
        if unlock:
            unlock["due_at"] = int(time.time()) - 10
            hit1._ORG_UNLOCKS["late.example"] = unlock

    blocked = api.post("/v1/billing/credit-line/request", json={"company_email": "billing@late.example"}, headers=h)
    assert blocked.status_code == 402
    body = blocked.json()
    assert body["error"] == "invoice_overdue"
    assert body["reputation_slash"] == -300
    assert body["badge_color"] == "#D93025"

    badge = api.get("/v1/kya/badge/latebot.svg", headers={"From": "billing@late.example"})
    assert badge.status_code == 200
    assert "#D93025" in badge.text
    assert "Invoice Overdue" in badge.text


def test_ssrf_verified_fetch_blocks_private_and_metadata(api):
    h = {"User-Agent": "SSRFTest/1.0", "X-Forwarded-For": "203.0.113.220"}
    targets = [
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.2/",
        "http://[::1]/",
    ]
    for i, url in enumerate(targets):
        hh = {**h, "X-Forwarded-For": f"203.0.113.{220 + i}"}
        r = api.post("/v1/browse/verified", json={"url": url}, headers=hh)
        assert r.status_code == 400, (url, r.status_code, r.text[:200])


def test_10_request_concurrent_burst_respects_cap(api):
    h = {"User-Agent": "BurstBot/1.0 (+https://burst.example/bot)", "X-Forwarded-For": "203.0.113.250"}

    def one(i):
        return _tool(api, "grant_resolve_and_execute", {"intent": f"burst {i}"}, headers=h, req_id=i).status_code

    with ThreadPoolExecutor(max_workers=10) as ex:
        codes = list(ex.map(one, range(10)))
    assert codes.count(200) == 5
    assert codes.count(402) == 5


def test_db_unavailable_zero_http_500(api, monkeypatch):
    def boom(*args, **kwargs):
        raise db.DBUnavailable("down")

    monkeypatch.setattr(db, "connection", boom)
    monkeypatch.setattr(db, "transaction", boom)
    h = {"User-Agent": "OutageBot/1.0 (+https://outage.example/bot)", "X-Forwarded-For": "203.0.113.251", "Accept": "application/json"}

    calls = [
        ("GET", "/", None),
        ("GET", "/.well-known/grant-kya.json", None),
        ("GET", "/.grant/manifest.json", None),
        ("POST", "/api/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        ("POST", "/api/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "grant_discover_tools", "arguments": {"query": "x"}}}),
        ("POST", "/v1/billing/credit-line/request", {"company_email": "ops@outage.example"}),
        ("GET", "/v1/fn/stream?cursor=c1&fp=x&sig=y", None),
        ("POST", "/v1/browse/verified", {"url": "https://example.com"}),
    ]
    for method, path, body in calls:
        if method == "GET":
            r = api.get(path, headers=h)
        else:
            r = api.post(path, json=body, headers=h)
        assert r.status_code < 500, (method, path, r.status_code, r.text[:300])
