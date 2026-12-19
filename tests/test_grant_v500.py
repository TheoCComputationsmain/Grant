"""Grant v5.0.0 (Grant Beacon) verification suite."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import time

import pytest
from fastapi.testclient import TestClient

import main
from grant import beacon, toll


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


# ---------------------------------------------------------------------------
# DoH / RFC 8484
# ---------------------------------------------------------------------------

def _wire_query(name: str, qtype: int = 1) -> bytes:
    labels = b"".join(bytes([len(x)]) + x.encode("idna") for x in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)


def test_doh_json_shape_and_headers(api):
    r = api.get("/dns-query", params={"name": "example.com", "type": "A"}, headers={"x-grant-kya": "kya_v5_json"})
    assert r.status_code == 200
    data = r.json()
    assert data["Status"] in (0, 2, 3)
    assert data["Question"][0]["name"] == "example.com"
    assert r.headers.get("x-grant-status") in {"ok", "amber-baseline", "capped-direct-pass"}
    assert r.headers.get("x-grant-gate") in {"amber", "green"}
    assert r.headers.get("x-grant-seq")
    assert r.headers.get("x-grant-slot")
    assert "dns-query" in r.headers.get("x-grant-beacon-doh", "")


def test_doh_wire_format_post(api):
    q = _wire_query("example.com")
    r = api.post("/dns-query", content=q, headers={"content-type": "application/dns-message"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/dns-message")
    assert len(r.content) >= 12
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", r.content[:12])
    assert qid == 0x1234
    assert flags & 0x8000
    assert qd == 1


def test_doh_base64url_get_wire(api):
    q = _wire_query("example.com")
    dns = base64.urlsafe_b64encode(q).rstrip(b"=").decode()
    r = api.get("/dns-query", params={"dns": dns}, headers={"accept": "application/dns-message"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/dns-message")


def test_doh_json_post(api):
    r = api.post("/dns-query", json={"name": "example.com", "type": "A"})
    assert r.status_code == 200
    assert r.json()["Question"][0]["name"] == "example.com"


def test_doh_fail_open_when_upstream_unreachable(monkeypatch):
    def down(*args, **kwargs):
        return None
    monkeypatch.setattr(beacon, "_upstream_json", down)
    res = beacon.resolve(name="failopen.test", kya_id="kya_failopen", tier="free")
    assert res["ok"] is True
    assert res["json"]["Status"] == 0
    assert res["json"]["Answer"] == []


def test_doh_dynamic_ttls_and_red_gate(api):
    free = beacon.resolve(name="example.com", kya_id="kya_ttl_free", tier="free")
    verified = beacon.resolve(name="example.com", kya_id="kya_ttl_ver", tier="verified")
    assert free["ttl"] == beacon.DEFAULT_TTL
    assert verified["ttl"] == beacon.VERIFIED_TTL
    red = api.get("/dns-query", params={"name": "malware.test", "type": "A"})
    assert red.status_code == 200
    assert red.headers.get("x-grant-gate") == "red"
    assert red.json()["Status"] == 3


def test_capped_direct_pass_after_free_limit(api):
    beacon._DAILY["kya:kya_cap_test"] = beacon.FREE_DAILY_RESOLUTIONS + 1
    r = api.get("/dns-query", params={"name": "example.com", "type": "A"}, headers={"x-grant-kya": "kya_cap_test"})
    assert r.headers.get("x-grant-status") == "capped-direct-pass"
    assert r.headers.get("x-grant-upgrade-url")


# ---------------------------------------------------------------------------
# gStamp / root key
# ---------------------------------------------------------------------------

def test_root_key_document_and_local_verification(api):
    r = api.get("/.well-known/grant-root.json")
    assert r.status_code == 200
    doc = r.json()
    pub = doc["root_key"]["public_key_hex"]
    assert doc["root_key"]["alg"] == "Ed25519"
    assert len(pub) == 64
    stamp = beacon.build_stamp(kya_id="kya_verify", tier="free", seq=1, slot="s", name="example.com", status="ok")
    assert beacon.verify_stamp(stamp, public_key=pub) is True
    stamp["payload"]["seq"] = 2
    assert beacon.verify_stamp(stamp, public_key=pub) is False


def test_gpass_token_is_signed(api):
    r = api.get("/api/mcp", headers={"x-grant-kya": "kya_gpass"})
    assert r.status_code == 200
    token = r.headers.get("x-grant-pass")
    assert token and token.count(".") == 1
    assert r.headers.get("x-grant-seq")
    assert r.headers.get("x-grant-slot")


def test_mesh_traffic_is_elevated_with_gate_headers(api):
    r = api.get("/mesh", headers={"x-grant-kya": "kya_mesh_v5"})
    assert r.status_code == 200
    assert r.headers.get("x-grant-gate") in {"green", "amber", "red"}
    assert r.headers.get("x-grant-status")
    assert r.headers.get("x-grant-seq")
    assert r.headers.get("x-grant-slot")
    assert r.headers.get("x-grant-pass")
    assert r.headers.get("x-grant-stamp")
    assert "dns-query" in r.headers.get("x-grant-beacon-doh", "")


def test_mcp_beacon_tool_listing_and_call(api):
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    r = api.post("/api/mcp", json=payload)
    names = [t["name"] for t in r.json()["result"]["tools"]]
    assert "grant_beacon_dns" in names
    assert r.headers.get("x-grant-beacon-doh")
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "grant_beacon_dns", "arguments": {"name": "example.com"}}}
    cr = api.post("/api/mcp", json=call)
    assert cr.status_code == 200
    out = cr.json()["result"]["structuredContent"]
    assert out["name"] == "example.com"
    assert out["root"].endswith("/.well-known/grant-root.json")


# ---------------------------------------------------------------------------
# Checkout: GET vs POST, webhook activation, meter settlement
# ---------------------------------------------------------------------------

def test_get_pay_pages_never_create_orders(api, monkeypatch):
    import grant.cashfree as cf
    calls = []
    def fake_order(**kwargs):
        calls.append(kwargs)
        return {"payment_session_id": "ps_v5_test"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    for plan in ("plus", "pro", "enterprise"):
        r = api.get(f"/pay/{plan}")
        assert r.status_code == 200
        assert "Proceed to Secure Payment" in r.text
    assert len(calls) == 0


def test_post_create_order_uses_usd(api, monkeypatch):
    import grant.cashfree as cf
    seen = {}
    def fake_order(**kwargs):
        seen.update(kwargs)
        return {"payment_session_id": "ps_v5_created"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    r = api.post("/pay/create-order", json={"plan": "plus", "kya_id": "kya_buy", "email": "buyer@example.com"})
    assert r.status_code == 200
    assert seen["currency"] == "USD"
    assert seen["amount"] == 50.0
    assert seen["customer_email"] == "buyer@example.com"
    assert seen["notes"]["purpose"] == "subscription_plus"
    assert seen["order_id"].startswith("sub_plus_")


def test_meter_settlement_order_is_ten_usd(api, monkeypatch):
    import grant.cashfree as cf
    seen = {}
    def fake_order(**kwargs):
        seen.update(kwargs)
        return {"payment_session_id": "ps_meter"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    r = api.post("/pay/create-order", json={"plan": "meter_settlement", "kya_id": "kya_meter"})
    assert r.status_code == 200
    assert seen["currency"] == "USD"
    assert seen["amount"] == 10.0
    assert seen["notes"]["purpose"] == "meter_settlement"


def test_payment_required_receipt_and_idempotent_settlement():
    # Force an almost-full unpaid buffer via direct tool call with monkeypatched constants.
    original = toll.BUFFER_USD_MICROS
    try:
        toll.BUFFER_USD_MICROS = toll.RESOLUTION_USD_MICROS
        old_quota = toll.FREE_DAILY_RESOLUTIONS
        toll.FREE_DAILY_RESOLUTIONS = 0
        kid = "kya_402_" + str(int(time.time() * 1000))
        first = toll.record_passage(kya_id=kid, tier="free", kind="dns_resolution", units=1)
        second = toll.record_passage(kya_id=kid, tier="free", kind="dns_resolution", units=1)
        assert first["status"] == "accrued"
        assert second["status"] == "payment_required"
        assert second["settlement_usd"] == 10.00
        a = toll.settle_meter(kya_id=kid, tier="free", event_id="evt_402_test", amount_usd=10.0)
        b = toll.settle_meter(kya_id=kid, tier="free", event_id="evt_402_test", amount_usd=10.0)
        assert a["duplicate"] is False
        assert b["duplicate"] is True
        assert a["unlocked_next_passages"] == toll.BUFFER_PASSAGES
    finally:
        toll.BUFFER_USD_MICROS = original
        toll.FREE_DAILY_RESOLUTIONS = old_quota


def test_legacy_redirects(api):
    for path, target in (("/pay/topup", "/pay/plus"), ("/pay/merchant", "/pay/pro")):
        r = api.get(path, follow_redirects=False)
        assert r.status_code == 302
        assert target in r.headers["location"]


# ---------------------------------------------------------------------------
# SES outreach + SEO discovery
# ---------------------------------------------------------------------------

def test_outreach_dry_run_and_30_day_dedupe(monkeypatch):
    from grant import outreach
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("GRANT_SES_FROM", raising=False)
    outreach._LAST_SEEN.clear()
    r1 = outreach.maybe_trigger_outreach(user_agent="GlimindBot/1.0 (+https://glimind.com)", ip="1.2.3.4", path="/", count_hint=10)
    r2 = outreach.maybe_trigger_outreach(user_agent="GlimindBot/1.0 (+https://glimind.com)", ip="1.2.3.4", path="/", count_hint=10)
    assert r1.get("ok") is True or r1.get("dry_run") is True
    assert r2.get("duplicate") is True or r2.get("rate_limited") is True or r2.get("ignored") is True


def test_seo_endpoints(api):
    r = api.get("/llms.txt")
    assert r.status_code == 200 and "Grant" in r.text
    assert api.get("/llms-full.txt").status_code == 200
    robots = api.get("/robots.txt")
    assert robots.status_code == 200
    for bot in ("Googlebot", "OAI-SearchBot", "ClaudeBot", "PerplexityBot", "GPTBot"):
        assert bot in robots.text or "Allow: /" in robots.text
    sitemap = api.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert "<loc>" in sitemap.text and "/mesh" in sitemap.text


def test_homepage_has_json_ld_software_application(api):
    r = api.get("/")
    assert r.status_code == 200
    assert "SoftwareApplication" in r.text
