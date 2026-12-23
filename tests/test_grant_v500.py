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
    assert r.headers.get("x-grant-stamp-v5")  # v5 JSON gStamp, v6 credential headers stripped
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
    # Dual-rail: non-IN defaults to Polar USD (no silent INR). Explicit IN uses Cashfree INR.
    from grant import polar
    seen = {}
    def fake_polar(*, plan, kya_id, email, success_url, metadata):
        seen.update({"plan": plan, "kya_id": kya_id, "email": email, "success_url": success_url, "metadata": metadata})
        return {"checkout_url": "https://polar.sh/checkout/usd123", "url": "https://polar.sh/checkout/usd123", "checkout_id": "co_usd123"}
    monkeypatch.setattr(polar, "create_checkout", fake_polar)
    monkeypatch.setattr(polar, "polar_ready_for_plan", lambda plan: True)
    r = api.post("/pay/create-order", json={"plan": "plus", "kya_id": "kya_buy", "email": "buyer@example.com"}, headers={"x-vercel-ip-country": "US"})
    assert r.status_code == 200
    body = r.json()
    assert body["provider"] == "polar"
    assert seen["plan"] == "plus"
    assert seen["metadata"]["tier"] == "plus"
    assert seen["email"] == "buyer@example.com"
    # India explicit rail still uses Cashfree INR
    import grant.cashfree as cf
    seen_cf = {}
    def fake_order(**kwargs):
        seen_cf.update(kwargs)
        return {"payment_session_id": "ps_v5_created"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    monkeypatch.setenv("GRANT_USD_TO_INR_RATE", "90")
    r2 = api.post("/pay/create-order", json={"plan": "plus", "kya_id": "kya_buy_in", "email": "buyer@example.com", "rail": "cashfree_inr"}, headers={"x-vercel-ip-country": "IN"})
    assert r2.status_code == 200
    assert seen_cf["currency"] == "INR"
    assert seen_cf["amount"] == 4500.0
    assert seen_cf["customer_email"] == "buyer@example.com"
    assert seen_cf["notes"]["purpose"] == "subscription_plus"
    assert seen_cf["order_id"].startswith("sub_plus_")


def test_meter_settlement_order_is_ten_usd(api, monkeypatch):
    # Dual-rail: non-IN defaults to Polar USD for meter settlement
    from grant import polar
    seen = {}
    def fake_polar(*, plan, kya_id, email, success_url, metadata):
        seen.update({"plan": plan, "metadata": metadata, "success_url": success_url})
        return {"checkout_url": "https://polar.sh/checkout/meter123", "url": "https://polar.sh/checkout/meter123", "checkout_id": "co_meter123"}
    monkeypatch.setattr(polar, "create_checkout", fake_polar)
    monkeypatch.setattr(polar, "polar_ready_for_plan", lambda plan: True)
    r = api.post("/pay/create-order", json={"plan": "meter_settlement", "kya_id": "kya_meter"}, headers={"x-vercel-ip-country": "US"})
    assert r.status_code == 200
    body = r.json()
    assert body["provider"] == "polar"
    assert seen["plan"] == "meter_settlement"
    assert seen["metadata"]["tier"] == "meter_settlement"

    # IN uses Cashfree INR (FX converted)
    import grant.cashfree as cf
    seen_cf = {}
    def fake_order(**kwargs):
        seen_cf.update(kwargs)
        return {"payment_session_id": "ps_meter"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    monkeypatch.setenv("GRANT_USD_TO_INR_RATE", "90")
    r2 = api.post("/pay/create-order", json={"plan": "meter_settlement", "kya_id": "kya_meter_in"}, headers={"x-vercel-ip-country": "IN"})
    assert r2.status_code == 200
    assert seen_cf["currency"] == "INR"
    assert seen_cf["amount"] == 900.0
    assert seen_cf["notes"]["purpose"] == "meter_settlement"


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


def test_pay_merchant_and_topup_confirmation_pages_no_gateway_calls(api, monkeypatch):
    # GET confirmation pages must be side-effect free (no Cashfree/Polar API calls).
    from grant import cashfree as cf
    from grant import polar as polar_pay
    calls = {"cashfree": 0, "polar": 0}
    monkeypatch.setattr(cf, "create_payment_order", lambda **k: calls.__setitem__("cashfree", calls["cashfree"] + 1))
    monkeypatch.setattr(polar_pay, "create_checkout", lambda **k: calls.__setitem__("polar", calls["polar"] + 1))
    for path, marker in (("/pay/merchant?kya_id=k1", "Grant KYA Endpoint Attestation Pack"), ("/pay/topup?kya_id=k1", "KYA Burst Credits")):
        r = api.get(path, follow_redirects=False)
        assert r.status_code == 200
        assert marker in r.text
        assert "Proceed to Secure Payment" in r.text
        assert "INR" in r.text and "USD" in r.text
    assert calls["cashfree"] == 0
    assert calls["polar"] == 0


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


# ---------------------------------------------------------------------------
# Dual-rail (Cashfree INR for IN, Polar USD for non-IN)
# ---------------------------------------------------------------------------

def test_get_pay_pages_never_create_orders_dual_rail(api, monkeypatch):
    import grant.cashfree as cf
    from grant import polar
    calls = {"cashfree": 0, "polar": 0}

    def fake_order(**kwargs):
        calls["cashfree"] += 1
        return {"payment_session_id": "ps_should_not_happen"}
    def fake_polar(**kwargs):
        calls["polar"] += 1
        return {"checkout_url": "https://polar.sh/checkout/should-not-happen"}

    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    monkeypatch.setattr(polar, "create_checkout", fake_polar)

    for plan in ("plus", "pro", "enterprise", "meter-settle"):
        r = api.get(f"/pay/{plan}", headers={"x-vercel-ip-country": "US"})
        assert r.status_code == 200
        assert "Proceed to Secure Payment" in r.text
        assert "No order is created until you click" in r.text
    assert calls["cashfree"] == 0
    assert calls["polar"] == 0


def test_create_order_routes_in_to_cashfree_inr(api, monkeypatch):
    import grant.cashfree as cf
    seen = {}
    def fake_order(**kwargs):
        seen.update(kwargs)
        return {"payment_session_id": "ps_inr_test"}
    monkeypatch.setattr(cf, "create_payment_order", fake_order)
    monkeypatch.setenv("GRANT_USD_TO_INR_RATE", "90")
    r = api.post("/pay/create-order", json={"plan": "plus", "kya_id": "kya_in", "email": "in@example.com"}, headers={"x-vercel-ip-country": "IN"})
    assert r.status_code == 200
    assert seen["currency"] == "INR"
    assert seen["amount"] == 4500.0  # $50 * 90
    assert seen["notes"]["purpose"] == "subscription_plus"


def test_create_order_routes_non_in_to_polar_usd(api, monkeypatch):
    from grant import polar
    seen = {}
    def fake_polar(*, plan, kya_id, email, success_url, metadata):
        seen["plan"] = plan
        seen["kya_id"] = kya_id
        seen["email"] = email
        seen["success_url"] = success_url
        seen["metadata"] = metadata
        return {"checkout_url": "https://polar.sh/checkout/test123", "url": "https://polar.sh/checkout/test123", "checkout_id": "co_test123"}
    monkeypatch.setattr(polar, "create_checkout", fake_polar)
    monkeypatch.setattr(polar, "polar_ready_for_plan", lambda plan: True)

    for country in ("US", "GB", "BR"):
        seen.clear()
        r = api.post(
            "/pay/create-order",
            json={"plan": "pro", "kya_id": f"kya_{country.lower()}", "email": "buyer@example.com", "rail": "polar_usd"},
            headers={"x-vercel-ip-country": country},
            follow_redirects=False,
        )
        # JSON path returns JSON with checkout_url
        assert r.status_code == 200
        body = r.json()
        assert body["provider"] == "polar"
        assert body["checkout_url"].startswith("https://polar.sh/")
        assert seen["metadata"]["kya_id"] == f"kya_{country.lower()}"
        assert seen["metadata"]["tier"] == "pro"
        assert "checkout_id={CHECKOUT_ID}" in seen["success_url"]


def test_polar_webhook_rejects_bad_signature(api, monkeypatch):
    monkeypatch.setenv("POLAR_WEBHOOK_SECRET", "whsec_test_secret")
    raw = b'{"type":"order.paid","data":{"id":"ord_1","metadata":{"kya_id":"kya_x","tier":"plus"}}}'
    r = api.post("/webhooks/polar", content=raw, headers={"content-type": "application/json", "webhook-id": "evt_bad", "webhook-timestamp": str(int(time.time())), "webhook-signature": "v1,badsig"})
    assert r.status_code == 403


def test_polar_webhook_rejects_stale_timestamp(api, monkeypatch):
    monkeypatch.setenv("POLAR_WEBHOOK_SECRET", "whsec_test_secret")
    raw = b'{"type":"order.paid","data":{"id":"ord_2","metadata":{"kya_id":"kya_x","tier":"plus"}}}'
    stale_ts = str(int(time.time()) - 301)
    # compute a valid signature for the stale timestamp so failure is due to staleness
    import hmac as _hmac, hashlib as _hashlib, base64 as _b64
    secret = b"whsec_test_secret"
    signed = f"evt_stale.{stale_ts}.".encode() + raw
    sig = _b64.b64encode(_hmac.new(secret, signed, _hashlib.sha256).digest()).decode()
    r = api.post("/webhooks/polar", content=raw, headers={"content-type": "application/json", "webhook-id": "evt_stale", "webhook-timestamp": stale_ts, "webhook-signature": f"v1,{sig}"})
    assert r.status_code == 403
    assert r.json().get("reason") == "stale_timestamp"


def _polar_signed_headers(monkeypatch, *, raw: bytes, webhook_id: str, secret: str = "whsec_test_secret", ts: int | None = None):
    monkeypatch.setenv("POLAR_WEBHOOK_SECRET", secret)
    import hmac as _hmac, hashlib as _hashlib, base64 as _b64
    ts_i = int(time.time()) if ts is None else int(ts)
    signed = f"{webhook_id}.{ts_i}.".encode() + raw
    sig = _b64.b64encode(_hmac.new(secret.encode(), signed, _hashlib.sha256).digest()).decode()
    return {"content-type": "application/json", "webhook-id": webhook_id, "webhook-timestamp": str(ts_i), "webhook-signature": f"v1,{sig}"}


def test_polar_webhook_dedupes_repeated_delivery_and_activates_plus(api, monkeypatch):
    raw = json.dumps({"type": "order.paid", "id": "evt_pol_plus_1", "data": {"id": "order_pol_plus_1", "status": "paid", "metadata": {"kya_id": "kya_polar_plus", "tier": "plus"}}}).encode()
    headers = _polar_signed_headers(monkeypatch, raw=raw, webhook_id="wh_pol_plus_1")
    r1 = api.post("/webhooks/polar", content=raw, headers=headers)
    r2 = api.post("/webhooks/polar", content=raw, headers=headers)
    assert r1.status_code == 202
    assert r2.status_code == 202
    j1 = r1.json()
    j2 = r2.json()
    assert j1.get("ok") is True
    assert j2.get("duplicate") is True
    # Tier activation should be applied (same helper as cashfree path).
    assert j1.get("tier") == "plus"


def test_polar_webhook_activates_pro_enterprise_and_meter(api, monkeypatch):
    # pro
    raw_pro = json.dumps({"type": "subscription.active", "id": "evt_pol_pro_1", "data": {"id": "sub_pol_pro_1", "status": "active", "metadata": {"kya_id": "kya_polar_pro", "tier": "pro"}}}).encode()
    rp = api.post("/webhooks/polar", content=raw_pro, headers=_polar_signed_headers(monkeypatch, raw=raw_pro, webhook_id="wh_pol_pro_1"))
    assert rp.status_code == 202 and rp.json().get("tier") == "pro"

    # enterprise
    raw_ent = json.dumps({"type": "subscription.updated", "id": "evt_pol_ent_1", "data": {"id": "sub_pol_ent_1", "status": "active", "metadata": {"kya_id": "kya_polar_ent", "tier": "enterprise"}}}).encode()
    re = api.post("/webhooks/polar", content=raw_ent, headers=_polar_signed_headers(monkeypatch, raw=raw_ent, webhook_id="wh_pol_ent_1"))
    assert re.status_code == 202 and re.json().get("tier") == "enterprise"

    # meter settlement
    raw_meter = json.dumps({"type": "order.paid", "id": "evt_pol_meter_1", "data": {"id": "ord_pol_meter_1", "status": "paid", "amount": 1000, "currency": "USD", "metadata": {"kya_id": "kya_polar_meter", "tier": "meter_settlement"}}}).encode()
    rm = api.post("/webhooks/polar", content=raw_meter, headers=_polar_signed_headers(monkeypatch, raw=raw_meter, webhook_id="wh_pol_meter_1"))
    assert rm.status_code == 202
    jm = rm.json()
    assert jm.get("tier") == "meter_settlement"
    assert jm.get("purpose") == "meter_settlement"


def test_mcp_tools_list_advertises_beacon_and_triggers_zero_upstream_dns(api, monkeypatch):
    calls = {"n": 0}

    def boom(*args, **kwargs):
        calls["n"] += 1
        raise AssertionError("upstream DNS should not be called for tools/list")

    monkeypatch.setattr("grant.beacon._upstream_json_status", boom)
    monkeypatch.setattr("grant.beacon._upstream_json", boom)

    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": "tl1", "method": "tools/list", "params": {}})
    assert r.status_code == 200
    j = r.json()
    tools = j.get("result", {}).get("tools", [])
    names = {t.get("name") for t in tools if isinstance(t, dict)}
    assert "grant_beacon_dns" in names
    assert calls["n"] == 0


def test_mcp_tools_call_resolves_external_url_inprocess_and_warm_cache(api, monkeypatch):
    import grant.beacon as beacon

    upstream_calls = {"n": 0}
    real = beacon._upstream_json_status

    def fake_upstream(name, qtype):
        cached = beacon._cache_get(name, qtype)
        if cached is not None:
            return cached, "hit"
        upstream_calls["n"] += 1
        n = str(name).lower().strip(".")
        out = {"Status": 0, "Answer": [{"name": n, "type": 1, "TTL": 60, "data": "93.184.216.34"}]}
        beacon._cache_put(name, qtype, out, 60)
        return out, "miss"

    monkeypatch.setattr(beacon, "_upstream_json_status", fake_upstream)
    # prevent real HTTP by ensuring no httpx client is used; _upstream_json_status is the only upstream path
    httpx_calls = {"n": 0}
    try:
        import httpx
        real_client = httpx.Client
        class GuardClient:
            def __init__(self, *a, **k):
                httpx_calls["n"] += 1
                raise AssertionError("self-HTTP/upstream HTTP client must not be used by MCP preflight test")
            def __enter__(self): return self
            def __exit__(self, *a): return False
        monkeypatch.setattr(httpx, "Client", GuardClient)
    except Exception:
        pass

    # clear cache for deterministic behavior
    try:
        beacon._CACHE.clear()
    except Exception:
        pass

    body = {
        "jsonrpc": "2.0",
        "id": "tc1",
        "method": "tools/call",
        "params": {"name": "grant_discover_tools", "arguments": {"query": "check https://example.com/path for tools", "limit": 2}},
    }
    r1 = api.post("/api/mcp", json=body)
    assert r1.status_code == 200
    assert r1.headers.get("X-Grant-Beacon-Resolved") == "1"
    assert r1.headers.get("X-Grant-Beacon-Cache") in {"miss", "hit", "fallback"}
    j1 = r1.json()
    assert j1.get("error") is None
    assert (j1.get("result") or {}).get("structuredContent") is not None
    assert upstream_calls["n"] == 1

    # repeat call should be served from warm cache (no extra upstream call)
    r2 = api.post("/api/mcp", json={**body, "id": "tc2"})
    assert r2.status_code == 200
    assert r2.headers.get("X-Grant-Beacon-Resolved") == "1"
    assert r2.headers.get("X-Grant-Beacon-Cache") == "hit"
    assert upstream_calls["n"] == 1


def test_mcp_tools_call_red_gate_blocks_without_tool_execution(api, monkeypatch):
    import grant.beacon as beacon

    called = {"upstream": 0, "status_for": 0}

    def fake_upstream(name, qtype):
        called["upstream"] += 1
        return ({"Status": 0, "Answer": []}, "miss")

    def fake_status_for(name, tier, count):
        called["status_for"] += 1
        if "blocked.example" in str(name):
            return "red", "blocked"
        return "green", "ok"

    monkeypatch.setattr(beacon, "_upstream_json_status", fake_upstream)
    monkeypatch.setattr(beacon, "_status_for", fake_status_for)

    body = {
        "jsonrpc": "2.0",
        "id": "tc_red",
        "method": "tools/call",
        "params": {"name": "grant_discover_tools", "arguments": {"query": "visit https://blocked.example now", "limit": 2}},
    }
    r = api.post("/api/mcp", json=body)
    assert r.status_code == 200
    j = r.json()
    assert j.get("result") is None
    err = j.get("error") or {}
    assert err.get("code") == -32003
    assert "red gate" in str(err.get("message", "")).lower()
    assert r.headers.get("X-Grant-Gate") == "red"
    assert r.headers.get("X-Grant-Beacon-Resolved") == "1"
    # tool execution skipped: no structuredContent/result and no upstream DNS needed
    assert called["upstream"] == 0


def test_mcp_tools_call_caps_5_hosts_and_skips_loopback_and_self(api, monkeypatch):
    import grant.beacon as beacon

    seen = []

    def fake_resolve(hostname, qtype="A", kya_id=None, tier="free", client_ip=None, **kw):
        seen.append(str(hostname))
        return {"ok": True, "gate": "green", "status": "ok", "cache": "hit", "seq": 1, "slot": "free:test", "ttl": 60,
                "headers": {"X-Grant-Gate": "green", "X-Grant-Status": "ok", "X-Grant-Seq": "1", "X-Grant-Slot": "free:test", "X-Grant-Beacon-DoH": "https://grant-approve.vercel.app/dns-query"},
                "json": {"Status": 0, "Answer": []}, "name": hostname, "qtype": "A"}

    monkeypatch.setattr(beacon, "resolve_with_beacon", fake_resolve)

    args = {
        "query": " ".join([
            "https://a1.example.com/x",
            "https://a2.example.com/x",
            "https://a3.example.com/x",
            "https://a4.example.com/x",
            "https://a5.example.com/x",
            "https://a6.example.com/x",  # should be capped
            "http://localhost:3000/local",
            "http://127.0.0.1/secret",
            "https://grant-approve.vercel.app/api/mcp",
            "https://grant-pied.vercel.app/pay/plus",
            "https://192.168.1.10/internal",
            "https://10.0.0.5/internal",
        ]),
        "limit": 2,
    }
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": "cap1", "method": "tools/call", "params": {"name": "grant_discover_tools", "arguments": args}})
    assert r.status_code == 200
    j = r.json()
    assert j.get("error") is None
    assert seen == ["a1.example.com", "a2.example.com", "a3.example.com", "a4.example.com", "a5.example.com"]
    assert r.headers.get("X-Grant-Beacon-Resolved") == "5"


def test_homepage_shows_dual_rail_pricing_and_disclosure(api):
    r = api.get("/")
    assert r.status_code == 200
    html = r.text
    for token in ["$0", "$50", "$500", "$5,500", "/pay/plus", "/pay/pro", "/pay/enterprise", "/pay/meter-settle", "$0.002"]:
        assert token in html
    assert "Get Listed" in html
    # Disclosure: Polar (USD international) and Cashfree (INR India)
    assert "Polar" in html
    assert "Cashfree" in html
    assert "USD" in html
    assert "INR" in html
    assert "never holds funds or card data" in html.lower()



def _load_provision_module():
    import importlib.util
    from pathlib import Path as _Path
    path = _Path(__file__).resolve().parents[1] / "scripts" / "provision_polar.py"
    spec = importlib.util.spec_from_file_location("grant_provision_polar", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload
        self.status = 200

    def read(self):
        return json.dumps(self._payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_provision_polar_is_idempotent_when_all_resources_exist():
    mod = _load_provision_module()
    calls = []

    def fake_urlopen(req, timeout=None):
        url = str(getattr(req, "full_url", getattr(req, "url", "")))
        method = str(getattr(req, "get_method", lambda: "GET")())
        calls.append((method, url))
        if "/products/" in url and method == "GET":
            return _FakeResponse([
                {"id": f"p_{i}", "name": spec["name"], "recurring_interval": spec["recurring_interval"], "prices": spec["prices"]}
                for i, spec in enumerate(mod.PRODUCTS)
            ])
        if "/webhooks/endpoints" in url and method == "GET":
            return _FakeResponse([{"id": "wh_existing", "url": mod.WEBHOOK_URL, "format": "raw", "events": mod.WEBHOOK_EVENTS}])
        raise AssertionError(f"unexpected {method} {url}")

    result = mod.provision(urlopen=fake_urlopen, env={"POLAR_ACCESS_TOKEN": "tok_test"})
    assert result["webhook_secret_captured"] is False
    assert "POLAR_WEBHOOK_SECRET" not in result["env"]
    assert result["products"] == {
        "POLAR_PRODUCT_ID_PLUS": "p_0",
        "POLAR_PRODUCT_ID_PRO": "p_1",
        "POLAR_PRODUCT_ID_ENTERPRISE": "p_2",
        "POLAR_PRODUCT_ID_METER": "p_3",
        "POLAR_PRODUCT_ID_LISTING": "p_4",
        "POLAR_PRODUCT_ID_LISTING_YEARLY": "p_5",
        "POLAR_PRODUCT_ID_TOPUP": "p_6",
    }
    assert len(result["products"]) == 7
    assert all(method == "GET" for method, _ in calls)


def test_provision_polar_creates_missing_and_never_prints_secrets(capsys):
    mod = _load_provision_module()
    secret = "whsec_secret_should_never_print_12345"
    calls = []

    def fake_urlopen(req, timeout=None):
        url = str(getattr(req, "full_url", getattr(req, "url", "")))
        method = str(getattr(req, "get_method", lambda: "GET")())
        body = getattr(req, "data", None)
        calls.append((method, url, body))
        if "/products/" in url and method == "GET":
            return _FakeResponse([])
        if "/products/" in url and method == "POST":
            payload = json.loads(body.decode("utf-8"))
            return _FakeResponse({"id": f"new_{payload['name'].replace(' ', '_').lower()}"})
        if "/webhooks/endpoints" in url and method == "GET":
            return _FakeResponse([])
        if "/webhooks/endpoints" in url and method == "POST":
            return _FakeResponse({"id": "wh_new", "secret": secret})
        raise AssertionError(f"unexpected {method} {url}")

    result = mod.provision(urlopen=fake_urlopen, env={"POLAR_ACCESS_TOKEN": "tok_test"})
    assert result["webhook_secret_captured"] is True
    assert result["env"]["POLAR_WEBHOOK_SECRET"] == secret
    assert len([c for c in calls if c[0] == "POST" and "/products/" in c[1]]) == 7
    assert len([c for c in calls if c[0] == "POST" and "/webhooks/endpoints" in c[1]]) == 1

    # CLI output must contain zero secret/token material.
    mod.provision = lambda **kwargs: result
    code = mod.main([])
    assert code == 0
    out = capsys.readouterr()
    combined = out.out + out.err
    assert secret not in combined
    assert "tok_test" not in combined
    assert "whsec_" not in combined


def test_provision_polar_fails_loudly_on_catalog_mismatch():
    mod = _load_provision_module()
    bad = {"id": "p_bad", "name": "Grant Plus", "recurring_interval": "month", "prices": [{"amount_type": "fixed", "price_currency": "usd", "price_amount": 4999}]}

    def fake_urlopen(req, timeout=None):
        url = str(getattr(req, "full_url", getattr(req, "url", "")))
        method = str(getattr(req, "get_method", lambda: "GET")())
        if "/products/" in url and method == "GET":
            return _FakeResponse([bad])
        raise AssertionError(f"unexpected {method} {url}")

    try:
        mod.provision(urlopen=fake_urlopen, env={"POLAR_ACCESS_TOKEN": "tok_test"})
        assert False, "expected ProvisionError"
    except mod.ProvisionError as exc:
        assert "different fixed price" in str(exc)


# --- v5.0.0 stateless fail-open / gPass tests ---

def test_db_down_named_endpoints_return_200_with_zero_db_calls(monkeypatch):
    from main import app
    import grant.db as dbmod
    import main as mainmod

    calls = {"n": 0}
    def boom(*a, **k):
        calls["n"] += 1
        raise RuntimeError("db suspended")
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)
    monkeypatch.setattr(mainmod, "init_db", lambda: None)
    monkeypatch.setenv("GRANT_RESILIENCE_DB_FALLBACK", "0")
    # clear readiness cache so this test observes the patched DB state
    try:
        mainmod._HEALTH_READY_CACHE.clear()
        mainmod._HEALTH_READY_CACHE["ts"] = 0.0
        mainmod._HEALTH_READY_CACHE["payload"] = None
    except Exception:
        pass

    c = TestClient(app)
    r = c.get("/health/ready")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ready"
    assert body["mode"] == "stateless-degraded"
    assert body["database"] == "unavailable"
    assert body["pool"]["max"] == 4
    r = c.get("/")
    assert r.status_code == 200
    r = c.get("/mesh")
    assert r.status_code == 200
    r = c.post("/dns-query", json={"name": "example.com", "type": "A"})
    assert r.status_code == 200
    assert isinstance(r.json().get("Answer"), list)
    r = c.post("/api/mcp", json={"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
    assert r.status_code == 200
    assert "result" in r.json()
    r = c.post("/api/mcp", json={"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"grant_discover_tools","arguments":{"query":"dns","limit":3}}})
    assert r.status_code == 200
    j = r.json()
    assert "result" in j
    assert calls["n"] == 0


def test_pay_success_verifies_polar_and_mints_gpass_cookie(monkeypatch):
    from main import app
    import grant.db as dbmod

    def boom(*a, **k):
        raise RuntimeError("db suspended")
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"id":"co_123","status":"succeeded","paid":true,"metadata":{"kya_id":"kya_test","tier":"pro"}}'
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=1.5: _Resp())
    monkeypatch.setenv("POLAR_ACCESS_TOKEN", "test")

    c = TestClient(app)
    r = c.get("/pay/success", params={"provider":"polar","checkout_id":"co_123","kya_id":"kya_test"})
    assert r.status_code == 200
    assert "verified paid" in r.text.lower()
    assert any(k.lower()=="set-cookie" and "grant_pass=" in v for k,v in r.headers.items())
    import re as _re
    m = _re.search(r"<pre[^>]*>([^<]+)</pre>", r.text)
    assert m, r.text[:500]
    token = m.group(1).strip()
    from grant.beacon import verify_gpass
    payload = verify_gpass(token)
    assert payload is not None
    assert payload["tier"] == "pro"
    assert payload["order_id"] == "co_123"
    assert payload["provider"] == "polar"
    assert payload["jti"]


def test_pay_success_verifies_cashfree_and_mints_gpass(monkeypatch):
    from main import app
    import grant.db as dbmod

    def boom(*a, **k):
        raise RuntimeError("db suspended")
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"order_id":"order_plus_1","order_status":"PAID","order_tags":{"kya_id":"kya_c","tier":"plus"}}'
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=1.5: _Resp())
    monkeypatch.setenv("CASHFREE_APP_ID", "id")
    monkeypatch.setenv("CASHFREE_SECRET_KEY", "sec")
    monkeypatch.setenv("CASHFREE_API_BASE", "https://sandbox.cashfree.com/pg")

    c = TestClient(app)
    r = c.get("/pay/success", params={"provider":"cashfree","order_id":"order_plus_1","kya_id":"kya_c"})
    assert r.status_code == 200
    import re as _re
    m = _re.search(r"<pre[^>]*>([^<]+)</pre>", r.text)
    assert m
    from grant.beacon import verify_gpass
    payload = verify_gpass(m.group(1).strip())
    assert payload is not None
    assert payload["tier"] == "plus"
    assert payload["provider"] == "cashfree"


def test_webhooks_mint_gpass_while_db_down(monkeypatch):
    from main import app
    import grant.db as dbmod
    import grant.billing as billing
    import grant.monetization as gm
    import base64, hmac, hashlib

    def boom(*a, **k):
        raise RuntimeError("db suspended")
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)

    c = TestClient(app)

    # Polar webhook (signature verified via mocked verifier)
    monkeypatch.setenv("POLAR_WEBHOOK_SECRET", "whsec_test")
    import grant.polar as polar
    monkeypatch.setattr(polar, "verify_webhook", lambda **k: (True, "ok"))
    payload = {
        "type": "order.paid",
        "data": {"id":"ord_1","checkout_id":"co_1","status":"paid","amount":5000,"currency":"USD","metadata":{"kya_id":"kya_p","tier":"plus"}}
    }
    raw = json.dumps(payload, separators=(",",":"), ensure_ascii=False).encode("utf-8")
    r = c.post("/webhooks/polar", content=raw, headers={"webhook-id": "msg_1", "webhook-timestamp": "1700000000", "webhook-signature": "v1,sig", "content-type":"application/json"})
    assert r.status_code == 202
    j = r.json()
    assert j["ok"] is True
    assert j["gpass"]
    from grant.beacon import verify_gpass
    p = verify_gpass(j["gpass"])
    assert p and p["tier"] == "plus" and p["provider"] == "polar"
    assert p["jti"]

    # Cashfree webhook (billing handler) with valid signature
    monkeypatch.setenv("CASHFREE_WEBHOOK_SECRET", "cfsecret")
    import main as mainmod
    monkeypatch.setattr(mainmod, "CASHFREE_WEBHOOK_SECRET", "cfsecret")
    monkeypatch.setattr(billing, "verify_webhook", lambda *a, **k: True)
    monkeypatch.setattr(gm, "paid_event_from_payload", lambda payload: {"event_id":"evt_cf_1","cf_order_id":"order_cf_1","kya_id":"kya_cf","target_ref":"","amount_paise":5000,"currency":"INR","purpose":"plus_subscription","event_type":"ORDER_PAID","status":"PAID","tier":"plus"})
    raw2 = json.dumps({"type":"ORDER_PAID","data":{"order":{"order_id":"order_cf_1"}}}).encode("utf-8")
    r2 = c.post("/webhooks/cashfree", content=raw2, headers={"x-webhook-signature":"sig","x-webhook-timestamp":"123","content-type":"application/json"})
    assert r2.status_code == 200
    j2 = r2.json()
    assert j2["ok"] is True
    assert j2.get("gpass")
    p2 = verify_gpass(j2["gpass"])
    assert p2 and p2["tier"] == "plus" and p2["provider"] == "cashfree"
    assert p2["jti"]


def test_gpass_header_cookie_elevates_and_revocation_blocks(monkeypatch):
    from main import app
    import grant.db as dbmod
    from grant.beacon import issue_gpass

    def boom(*a, **k):
        raise RuntimeError("db suspended")
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)

    gp = issue_gpass(kya_id="kya_paid", tier="pro", order_id="ord_pro_1", provider="polar", status="active", ttl_seconds=3600)
    token = gp["token"]
    c = TestClient(app)

    r = c.post("/api/mcp", json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"grant_beacon_dns","arguments":{"name":"api.openai.com","type":"A"}}}, headers={"x-grant-pass": token})
    assert r.status_code == 200
    assert r.headers.get("X-Grant-Gate") == "green"

    c2 = TestClient(app)
    c2.cookies.set("grant_pass", token)
    r2 = c2.post("/api/mcp", json={"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"grant_beacon_dns","arguments":{"name":"api.openai.com","type":"A"}}})
    assert r2.status_code == 200
    assert r2.headers.get("X-Grant-Gate") == "green"

    monkeypatch.setenv("GRANT_REVOKED_IDS", gp["jti"])
    c3 = TestClient(app)
    r3 = c3.post("/api/mcp", json={"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grant_beacon_dns","arguments":{"name":"api.openai.com","type":"A"}}}, headers={"x-grant-pass": token})
    assert r3.status_code == 200
    assert r3.headers.get("X-Grant-Gate") != "green"

def test_create_order_listing_topup_cashfree_exact_inr_no_fx(monkeypatch, api):
    from grant import cashfree as cf
    seen = []
    def fake_create_payment_order(**kwargs):
        seen.append(dict(kwargs))
        return {'order_id': kwargs.get('order_id','ord_test'), 'payment_session_id': 'sess_test_123', 'link_url': 'https://payments-test.cashfree.com/pay/test'}
    monkeypatch.setattr(cf, 'create_payment_order', fake_create_payment_order)
    # listing: exact 1699 INR (30-day non-recurring pass)
    r = api.post('/pay/create-order', data={'plan':'listing','kya_id':'kya_list','email':'a@example.com','phone':'+919876543210','rail':'cashfree_inr'})
    assert r.status_code == 200
    assert seen[-1]['amount'] == 1699.0
    assert seen[-1]['currency'] == 'INR'
    assert seen[-1]['customer_phone'] == '+919876543210'
    assert '1699' in (seen[-1].get('purpose') or '')
    # topup: exact 2000 INR
    r = api.post('/pay/create-order', data={'plan':'topup','kya_id':'kya_top','email':'b@example.com','rail':'inr'})
    assert r.status_code == 200
    assert seen[-1]['amount'] == 2000.0
    assert seen[-1]['currency'] == 'INR'
    assert '2000' in (seen[-1].get('purpose') or '')


def test_create_order_listing_topup_polar_routes_to_correct_product(monkeypatch, api):
    from grant import polar as polar_pay
    seen = []
    monkeypatch.setattr(polar_pay, 'polar_ready_for_plan', lambda plan: True)
    monkeypatch.setattr(polar_pay, 'create_checkout', lambda **kwargs: seen.append(dict(kwargs)) or {'checkout_url':'https://polar.sh/checkout/test', 'checkout_id':'chk_test'})
    r = api.post('/pay/create-order', data={'plan':'listing','kya_id':'kya_l','email':'l@example.com','rail':'polar_usd'}, follow_redirects=False)
    assert r.status_code == 303
    assert seen[-1]['plan'] == 'listing'
    assert seen[-1]['metadata']['tier'] == 'listing'
    r = api.post('/pay/create-order', data={'plan':'topup','kya_id':'kya_t','email':'t@example.com','rail':'usd'}, follow_redirects=False)
    assert r.status_code == 303
    assert seen[-1]['plan'] == 'topup'
    assert seen[-1]['metadata']['tier'] == 'topup'


def test_pay_success_mints_gpass_for_listing_and_topup_while_db_down(monkeypatch):
    from main import app
    import grant.db as dbmod
    import main as mainmod
    monkeypatch.setattr(dbmod, 'postgres_enabled', lambda: True)
    monkeypatch.setattr(dbmod, 'db_available', lambda: False)
    monkeypatch.setattr(dbmod, 'connection', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('db down')))
    monkeypatch.setattr(mainmod, 'init_db', lambda: None)
    c = TestClient(app)
    # Cashfree verified paid listing
    monkeypatch.setattr(mainmod, '_pay_verify_cashfree', lambda order_id: {'ok':True,'paid':True,'status':'PAID','kya_id':'kya_list','tier':'listing','order_id':order_id,'provider':'cashfree'})
    r = c.get('/pay/success', params={'provider':'cashfree','order_id':'listing_order_1','kya_id':'kya_list'})
    assert r.status_code == 200
    assert 'gPass token' in r.text
    # Polar verified paid topup
    monkeypatch.setattr(mainmod, '_pay_verify_polar', lambda checkout_id: {'ok':True,'paid':True,'status':'succeeded','kya_id':'kya_top','tier':'topup','order_id':checkout_id,'provider':'polar'})
    r = c.get('/pay/success', params={'provider':'polar','checkout_id':'checkout_top_1','kya_id':'kya_top'})
    assert r.status_code == 200
    assert 'gPass token' in r.text


def test_webhook_mints_gpass_for_listing_and_topup_while_db_down(monkeypatch):
    import hashlib, hmac, base64
    from main import app
    import grant.db as dbmod
    import main as mainmod
    monkeypatch.setenv('POLAR_WEBHOOK_SECRET','whsec_test')
    monkeypatch.setattr(dbmod, 'postgres_enabled', lambda: True)
    monkeypatch.setattr(dbmod, 'db_available', lambda: False)
    monkeypatch.setattr(dbmod, 'connection', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('db down')))
    monkeypatch.setattr(mainmod, 'init_db', lambda: None)
    c = TestClient(app)
    body = json.dumps({'type':'order.paid','data':{'id':'order_top_1','status':'paid','metadata':{'kya_id':'kya_top','tier':'topup'}}}).encode()
    ts = str(int(time.time()))
    webhook_id = 'evt_top_1'
    signed = f"{webhook_id}.{ts}.".encode() + body
    sig = base64.b64encode(hmac.new(b'whsec_test', signed, hashlib.sha256).digest()).decode()
    r = c.post('/webhooks/polar', content=body, headers={'content-type':'application/json','webhook-id':webhook_id,'webhook-timestamp':ts,'webhook-signature':f'v1,{sig}'})
    assert r.status_code == 202
    j = r.json()
    assert j['ok'] is True
    assert j['tier'] == 'topup'
    assert j.get('gpass')

def test_home_page_shows_free_and_featured_listing_and_topup_and_plans(api):
    r = api.get('/')
    assert r.status_code == 200
    html = r.text
    assert 'Get Listed' in html
    assert 'Grant KYA Endpoint Attestation Pack' in html
    assert 'directory inclusion on grant remains' in html.lower()
    assert 'free and merit/kya-verified' in html.lower()
    assert ('₹1,699' in html or '&#8377;1,699' in html or '1,699' in html)
    assert '$20' in html
    assert '$180/year' in html
    assert 'KYA Burst Credits' in html
    assert ('₹2,000' in html or '&#8377;2,000' in html or '2,000' in html)
    assert '$25' in html
    assert '/pay/merchant' in html
    assert '/pay/topup' in html
    assert '$50' in html
    assert '$500' in html
    assert '$5,500' in html

def test_provision_polar_listing_maps_to_attestation_pack():
    mod = _load_provision_module()
    listing = [p for p in mod.PRODUCTS if p.get('env') == 'POLAR_PRODUCT_ID_LISTING']
    assert len(listing) == 1
    spec = listing[0]
    assert spec['name'] == 'Grant KYA Endpoint Attestation Pack'
    assert spec['recurring_interval'] == 'month'
    assert spec['prices'] == [{'amount_type': 'fixed', 'price_currency': 'usd', 'price_amount': 2000}]

def test_pay_merchant_copy_and_checkout_routes_attestation_pack(api, monkeypatch):
    # /pay/merchant page copy
    r = api.get('/pay/merchant?kya_id=kya_copy')
    assert r.status_code == 200
    assert 'Grant KYA Endpoint Attestation Pack' in r.text
    assert '$20/month' in r.text
    assert '$180/year' in r.text
    assert '30-day' in r.text
    assert 'cancel anytime' in r.text.lower()
    assert 'non-recurring' in r.text.lower()
    assert 'free and merit/kya-verified' in r.text.lower()
    assert ('1,699' in r.text or '1699' in r.text)
    # endpoint/KYA input + sample signed attestation JSON receipt
    assert 'name="kya_id"' in r.text
    assert 'agent endpoint url or kya id' in r.text.lower()
    assert 'grant.attestation.v1' in r.text
    assert 'VERIFIED_SAFE' in r.text
    assert 'ed25519:...' in r.text

    # / home copy
    home = api.get('/')
    assert home.status_code == 200
    assert 'Grant KYA Endpoint Attestation Pack' in home.text
    assert '$20' in home.text
    assert '$180/year' in home.text
    assert 'KYA Burst Credits' in home.text

    # create-order routing
    from grant import cashfree as cf
    from grant import polar as polar_pay
    seen = {'cf': [], 'polar': []}
    monkeypatch.setattr(cf, 'create_payment_order', lambda **k: seen['cf'].append(dict(k)) or {'order_id': k.get('order_id','ord_test'), 'payment_session_id': 'sess_test_123', 'link_url': 'https://payments-test.cashfree.com/pay/test'})
    monkeypatch.setattr(polar_pay, 'polar_ready_for_plan', lambda plan: True)
    monkeypatch.setattr(polar_pay, 'create_checkout', lambda **kwargs: seen['polar'].append(dict(kwargs)) or {'checkout_url':'https://polar.sh/checkout/test', 'checkout_id':'chk_test'})

    # INR rail -> Cashfree one-time 30-day pass (no auto-debit)
    r = api.post('/pay/create-order', data={'plan':'listing','kya_id':'https://agent.example.com/mcp','email':'a@example.com','rail':'cashfree_inr'})
    assert r.status_code == 200
    assert seen['cf'][-1]['amount'] == 1699.0
    assert seen['cf'][-1]['currency'] == 'INR'

    # USD rail -> Polar recurring
    r = api.post('/pay/create-order', data={'plan':'listing','kya_id':'https://agent.example.com/mcp','email':'b@example.com','rail':'polar_usd','billing':'monthly'}, follow_redirects=False)
    assert r.status_code == 303
    assert seen['polar'][-1]['plan'] == 'listing'
    meta = seen['polar'][-1].get('metadata') or {}
    assert meta.get('kya_id') == 'https://agent.example.com/mcp'
    assert meta.get('plan') == 'listing'
    assert meta.get('billing') == 'monthly'
    assert str(meta.get('usd_amount')) == '20.0'
    assert all((v is not None and str(v).strip() != '') for v in meta.values())

    # USD yearly toggle
    r = api.post('/pay/create-order', data={'plan':'listing','kya_id':'kya_year','email':'c@example.com','rail':'polar_usd','billing':'yearly'}, follow_redirects=False)
    assert r.status_code == 303
    meta2 = seen['polar'][-1].get('metadata') or {}
    assert meta2.get('billing') == 'yearly'
    assert str(meta2.get('usd_amount')) == '180.0'

def test_get_listed_free_anchor_and_directory_and_submit_db_down(monkeypatch, api):
    # home has anchor target
    home = api.get('/')
    assert home.status_code == 200
    assert 'id=\"list-your-tool\"' in home.text
    assert 'Get Listed Free' in home.text
    # mesh has anchor/form
    mesh = api.get('/mesh')
    assert mesh.status_code == 200
    assert 'id=\"list-your-tool\"' in mesh.text

    # /directory returns 200 and includes seeded Mnemora
    d = api.get('/directory')
    assert d.status_code == 200
    assert 'Mnemora' in d.text
    assert 'https://mnemora.network/mcp' in d.text

    # submit works while DB unavailable
    import grant.db as dbmod
    import main as mainmod
    monkeypatch.setattr(dbmod, 'postgres_enabled', lambda: True)
    monkeypatch.setattr(dbmod, 'db_available', lambda: False)
    monkeypatch.setattr(mainmod, 'init_db', lambda: None)
    r = api.post('/mesh/submit', data={'name':'Test MCP','endpoint':'https://example.com/mcp','registry':'','contact':'founders@example.com'})
    assert r.status_code == 200
    assert 'Submission received' in r.text
    assert 'https://example.com/mcp' in r.text
def test_home_intro_uses_endpoint_attestation_not_featured_placement(api):
    html = api.get('/').text.lower()
    assert 'featured placement' not in html
    assert 'endpoint attestation' in html


def test_mcp_tools_list_advertises_audit_allowance_and_checkout_urls(api):
    r = api.post('/api/mcp', json={"jsonrpc": "2.0", "id": "audit-tl", "method": "tools/list", "params": {}})
    assert r.status_code == 200
    tools = {t.get('name'): t for t in r.json()['result']['tools'] if isinstance(t, dict)}
    tool = tools['grant_audit_mcp_endpoint']
    text = json.dumps(tool, ensure_ascii=False)
    assert '20 live endpoint audits/day per subnet' in text
    assert 'unlimited discovery' in text
    for url in ('https://grant-approve.vercel.app/pay/topup', 'https://grant-approve.vercel.app/pay/merchant', 'https://grant-approve.vercel.app/pay/plus'):
        assert url in text
    for marker in ('$25 USD', '₹2,000', '$20/month USD', '₹1,699', '30-day non-recurring pass', '$50/mo USD'):
        assert marker in text


def _install_audit_fetch_stub(monkeypatch):
    from grant import mcp_audit
    calls = []

    def fake_fetch(url, resolved_ip, timeout, body, headers):
        assert float(timeout) <= 4.0
        calls.append({'url': url, 'ip': resolved_ip})
        payload = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "alpha"}, {"name": "beta"}]}}
        return {
            'status': 200,
            'headers': {'content-type': 'application/json'},
            'body': json.dumps(payload).encode('utf-8'),
            'truncated': False,
            'tls': 'TLSv1.3',
        }

    monkeypatch.setattr(mcp_audit, 'fetch_once', fake_fetch)
    return calls


def _audit_call(client, url, *, batch=None, token=None):
    arguments = {'url': url}
    if batch is not None:
        arguments['batch_urls'] = batch
    headers = {'x-grant-pass': token} if token else {}
    return client.post(
        '/api/mcp',
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "grant_audit_mcp_endpoint", "arguments": arguments}},
        headers=headers,
    )


def test_audit_tool_blocks_private_loopback_and_dns_rebinding(api, monkeypatch):
    from grant import mcp_audit
    calls = []
    monkeypatch.setattr(mcp_audit, 'fetch_once', lambda *a, **k: calls.append(a))

    blocked = (
        'http://example.com/mcp',
        'https://127.0.0.1/mcp',
        'https://10.0.0.5/mcp',
        'https://169.254.169.254/latest/meta-data',
        'https://[::1]/mcp',
        'https://[fd00::1]/mcp',
        'https://localhost/mcp',
    )
    for url in blocked:
        r = _audit_call(api, url)
        assert r.status_code == 200
        body = r.json()
        assert 'error' in body or body.get('result', {}).get('status') == 'blocked'
    assert calls == []

    def private_dns(host, port, **kwargs):
        return [(2, 1, 6, '', ('192.168.1.10', port))]

    monkeypatch.setattr(mcp_audit.socket, 'getaddrinfo', private_dns)
    r = _audit_call(api, 'https://public.example/mcp')
    assert 'error' in r.json() or r.json().get('result', {}).get('status') == 'blocked'
    assert calls == []


def test_audit_tool_anonymous_free_bucket_is_twenty_per_subnet(monkeypatch):
    import main as mainmod
    from fastapi.testclient import TestClient

    calls = _install_audit_fetch_stub(monkeypatch)
    subnet = '198.51.100.77'
    mainmod._AUDIT_BUCKET.pop(subnet, None)
    mainmod._AUDIT_BUCKET.pop('198.51.100.78', None)
    c = TestClient(mainmod.app, client=(subnet, 41000))

    for i in range(20):
        r = _audit_call(c, f'https://93.184.216.34/mcp?n={i}')
        assert r.status_code == 200
        assert r.json()['result']['status'] == 'ok'
    assert len(calls) == 20

    over = _audit_call(c, 'https://93.184.216.34/mcp?n=over')
    payload = over.json()['result']
    assert payload['status'] == 'payment_required'
    assert payload['remaining_free'] == 0
    assert payload['structuredContent']['checkout_urls'] == {
        'topup': 'https://grant-approve.vercel.app/pay/topup',
        'attestation': 'https://grant-approve.vercel.app/pay/merchant',
        'plus': 'https://grant-approve.vercel.app/pay/plus',
    }
    assert 'X-Grant-Pass' in payload['structuredContent']['instruction']
    assert len(calls) == 20

    same_subnet = TestClient(mainmod.app, client=(subnet, 41001))
    assert _audit_call(same_subnet, 'https://93.184.216.34/mcp?n=same').json()['result']['status'] == 'payment_required'
    other_subnet = TestClient(mainmod.app, client=('198.51.100.78', 41002))
    assert _audit_call(other_subnet, 'https://93.184.216.34/mcp?n=other').json()['result']['status'] == 'ok'


def test_audit_tool_batch_needs_gpass_and_paid_tiers_work_with_db_down(monkeypatch):
    import main as mainmod
    import grant.db as dbmod
    from grant.beacon import issue_gpass
    from fastapi.testclient import TestClient

    def boom(*a, **k):
        raise AssertionError('audit must not touch the database')

    monkeypatch.setattr(dbmod, 'postgres_enabled', lambda: True)
    monkeypatch.setattr(dbmod, 'db_available', lambda: False)
    monkeypatch.setattr(dbmod, 'connection', boom)
    monkeypatch.setattr(dbmod, 'transaction', boom)
    calls = _install_audit_fetch_stub(monkeypatch)
    c = TestClient(mainmod.app, client=('203.0.113.20', 42000))

    anon = _audit_call(c, 'https://93.184.216.34/mcp', batch=['https://93.184.216.35/mcp'])
    assert anon.json()['result']['status'] == 'payment_required'
    assert calls == []

    for idx, tier in enumerate(('topup', 'listing', 'plus'), start=1):
        token = issue_gpass(
            kya_id=f'kya_audit_{tier}',
            tier=tier,
            order_id=f'ord_audit_{tier}',
            provider='polar',
            status='active',
            ttl_seconds=3600,
        )['token']
        r = _audit_call(
            c,
            'https://93.184.216.34/mcp',
            batch=[f'https://93.184.216.{34 + idx}/mcp'],
            token=token,
        )
        assert r.status_code == 200
        result = r.json()['result']
        assert result['status'] == 'ok'
        assert result['structuredContent']['paid'] is True
        assert result['structuredContent']['count'] == 2
        assert result['structuredContent']['remaining_free'] is None

    assert len(calls) == 6
def test_mcp_tools_list_schemas_are_typed_with_return_descriptions(api):
    import main as mainmod

    assert mainmod.MCP_CHECKOUT_BASE == "https://grant-approve.vercel.app"
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": "typed-tl", "method": "tools/list", "params": {}})
    assert r.status_code == 200
    tools = [t for t in r.json()["result"]["tools"] if isinstance(t, dict)]
    assert len(tools) >= 10
    for tool in tools:
        name = tool.get("name")
        schema = tool.get("inputSchema") or {}
        assert schema.get("type") == "object", name
        for prop_name, prop in (schema.get("properties") or {}).items():
            assert prop.get("type"), (name, prop_name)
        assert isinstance(tool.get("returnDescription"), str) and tool["returnDescription"].strip(), name
        output_schema = tool.get("outputSchema") or {}
        assert output_schema.get("type") == "object", name
        assert isinstance(output_schema.get("description"), str) and output_schema["description"].strip(), name


def test_mcp_cache_key_is_blake3_of_canonical_basis():
    from grant import beacon, mcp_savings

    key = mcp_savings.cache_key(identity="kya:k1", tool_name="grant_discover_tools", args={"b": 2, "a": 1})
    basis = 'kya:k1:grant_discover_tools:{"a":1,"b":2}'.encode("utf-8")
    assert key == beacon.blake3_hex(basis)
    assert mcp_savings.CACHE_TTL_SECONDS == 60
    assert mcp_savings.CACHE_MAX_ENTRIES > 0


def test_tools_call_savings_receipt_and_dedup_cache_miss_then_hit(monkeypatch):
    import main as mainmod
    import grant.db as dbmod
    from fastapi.testclient import TestClient

    def boom(*a, **k):
        raise AssertionError("savings/cache tools/call must not touch the database")

    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "transaction", boom)
    mainmod.mcp_savings._CACHE.clear()
    mainmod.mcp_savings._QUOTA.clear()
    client = TestClient(mainmod.app, client=("198.51.100.91", 43100))
    payload = {
        "jsonrpc": "2.0",
        "id": "savings-1",
        "method": "tools/call",
        "params": {"name": "grant_discover_tools", "arguments": {"query": "approval", "limit": 2}},
    }

    first = client.post("/api/mcp", json=payload)
    assert first.status_code == 200
    assert first.headers.get("x-grant-cache") == "MISS"
    assert int(first.headers.get("x-grant-tokens-saved", "-1")) >= 0
    first_savings = first.json()["result"]["_meta"]["savings"]
    assert first_savings["cache_hit"] is False
    assert first_savings["estimator"] == "utf8_bytes_div_4"
    assert isinstance(first_savings["approx_tokens_saved"], int) and first_savings["approx_tokens_saved"] >= 0
    assert first_savings["full_catalog_tokens"] >= first_savings["returned_tokens"] >= 0
    assert first_savings["approx_tokens_saved"] == (
        first_savings["schema_trim_tokens_saved"] + first_savings["duplicate_tokens_saved"]
    )

    second = client.post("/api/mcp", json=payload)
    assert second.status_code == 200
    assert second.headers.get("x-grant-cache") == "HIT"
    assert int(second.headers.get("x-grant-tokens-saved", "-1")) >= 0
    second_savings = second.json()["result"]["_meta"]["savings"]
    assert second_savings["cache_hit"] is True
    assert second_savings["estimator"] == "utf8_bytes_div_4"
    assert second_savings["duplicate_tokens_saved"] > 0
    assert second_savings["approx_tokens_saved"] >= first_savings["approx_tokens_saved"]
    assert second.json()["result"]["structuredContent"] == first.json()["result"]["structuredContent"]


def test_savings_note_includes_upgrade_links_when_free_quota_is_low(monkeypatch):
    import main as mainmod
    from fastapi.testclient import TestClient

    monkeypatch.setattr(mainmod, "MCP_FREE_DAILY_QUOTA", 1)
    mainmod.mcp_savings._CACHE.clear()
    mainmod.mcp_savings._QUOTA.clear()
    client = TestClient(mainmod.app, client=("198.51.100.92", 43101))
    r = client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": "savings-low-quota",
            "method": "tools/call",
            "params": {"name": "grant_discover_tools", "arguments": {"query": "escrow", "limit": 1}},
        },
    )
    assert r.status_code == 200
    savings = r.json()["result"]["_meta"]["savings"]
    assert savings["remaining_free"] == 0
    for marker in (
        "https://grant-approve.vercel.app/pay/topup",
        "$25 USD",
        "https://grant-approve.vercel.app/pay/merchant",
        "$20/month USD",
        "₹1,699 INR",
        "30-day non-recurring pass",
    ):
        assert marker in savings["note"]
    assert savings["note"].startswith("Avoided about ")
    assert savings["note"].endswith(".")


def test_checkout_pages_allow_polar_and_cashfree_in_csp(api):
    for path in ("/pay/pro", "/pay/merchant", "/pay/topup"):
        r = api.get(path)
        assert r.status_code == 200, (path, r.status_code)
        csp = r.headers.get("content-security-policy") or ""
        form_action = ""
        for part in csp.split(";"):
            if part.strip().lower().startswith("form-action "):
                form_action = part.strip().lower()
                break
        assert "https://polar.sh" in form_action, (path, form_action)
        assert "https://*.polar.sh" in form_action, (path, form_action)
        assert "https://*.cashfree.com" in form_action, (path, form_action)
        assert "'self'" in form_action, (path, form_action)
        assert "action='/pay/create-order'" in r.text, path


def test_create_order_usd_polar_succeeds_with_db_circuit_open(api, monkeypatch):
    import grant.db as dbmod
    from grant import polar

    def boom(*a, **k):
        raise dbmod.DBUnavailable("database circuit open")

    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(main.dbmod, "connection", boom, raising=False)
    seen = {}

    def fake_polar(*, plan, kya_id, email, success_url, metadata):
        seen.update({"plan": plan, "kya_id": kya_id, "email": email, "metadata": metadata})
        return {"checkout_url": "https://checkout.polar.sh/c/db-open", "url": "https://checkout.polar.sh/c/db-open", "checkout_id": "co_db_open"}

    monkeypatch.setattr(polar, "create_checkout", fake_polar)
    monkeypatch.setattr(polar, "polar_ready_for_plan", lambda plan: True)
    r = api.post(
        "/pay/create-order",
        data={"plan": "pro", "kya_id": "kya_db_open", "email": "buyer@example.com", "rail": "polar_usd"},
        headers={"x-vercel-ip-country": "US"},
        follow_redirects=False,
    )
    assert r.status_code == 303, (r.status_code, r.text[:300])
    assert r.headers.get("location", "").startswith("https://checkout.polar.sh/")
    assert seen["plan"] == "pro"
    assert seen["kya_id"] == "kya_db_open"
    assert seen["email"] == "buyer@example.com"
    for key in ("kya_id", "email", "plan"):
        assert seen["metadata"].get(key), key


def test_polar_and_cashfree_checkout_routes_remain_intact(api):
    topup = api.get("/pay/topup?kya_id=k_savings")
    assert topup.status_code == 200
    assert "KYA Burst Credits" in topup.text

    attestation = api.get("/pay/merchant?kya_id=k_savings")
    assert attestation.status_code == 200
    assert "Grant KYA Endpoint Attestation Pack" in attestation.text

    plus = api.get("/pay/plus?kya_id=k_savings")
    assert plus.status_code == 200


def test_db_circuit_open_read_paths_degrade_cleanly(api, monkeypatch):
    import grant.db as dbmod
    import grant.web_router as web_router
    from grant.db import DBUnavailable

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(web_router, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(main.dbmod, "db_available", lambda: False, raising=False)
    monkeypatch.setattr(main.dbmod, "postgres_enabled", lambda: True, raising=False)

    for path in (
        "/pay/merchant?kya_id=kya_db_down",
        "/pay/topup?kya_id=kya_db_down",
        "/web/grant/pinecone-vector",
        "/web/grant/video-generation",
        "/web/grant/pagerduty-incident-response",
        "/web/lists/cloud-gpu-pricing",
    ):
        r = api.get(path)
        assert r.status_code == 200, (path, r.status_code, r.text[:300])


def test_web_page_secondary_db_read_failure_degrades_cleanly(api, monkeypatch):
    # Reproduces the two remaining production tracebacks: get_web_page() succeeds
    # but a secondary DB read inside render_web_page_html (subpages/releases)
    # throws DBUnavailable when the circuit opens mid-request.
    import grant.db as dbmod
    import grant.web_router as web_router
    from grant.db import DBUnavailable

    row = {
        "id": "wp_live",
        "namespace": "grant",
        "slug": "video-generation",
        "title": "Video Generation",
        "tagline": "Agent-ready video workflow.",
        "status": "ACTIVE",
        "security_status": "VERIFIED_SAFE",
        "category": "agent",
        "endpoint_url": "",
        "repo_url": "",
        "readme_markdown": "",
        "is_private": 0,
        "grant_rank_score": 10,
    }
    monkeypatch.setattr(web_router, "get_web_page", lambda ns, sl: dict(row))
    monkeypatch.setattr(dbmod, "db_available", lambda: True)
    monkeypatch.setattr(main.dbmod, "db_available", lambda: True, raising=False)

    def secondary_boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(web_router, "list_subpages", secondary_boom)
    monkeypatch.setattr(web_router, "list_releases", secondary_boom)

    r = api.get("/web/grant/video-generation")
    assert r.status_code == 200, (r.status_code, r.text[:300])
    assert "temporarily unavailable" in r.text.lower()


def test_asgi_routes_degrade_cleanly_when_db_unavailable(api, monkeypatch):
    # Full ASGI middleware + route execution: DBUnavailable raised during DB access.
    import grant.db as dbmod
    import grant.web_router as web_router
    from grant.db import DBUnavailable

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(web_router, "connection", boom)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(main.dbmod, "db_available", lambda: False, raising=False)
    monkeypatch.setattr(main.dbmod, "postgres_enabled", lambda: True, raising=False)

    # Exact production-style slugs (agoda partner) and pay/merchant.
    r = api.get("/web/grant/agoda-partner-api")
    assert r.status_code == 200, (r.status_code, r.text[:300])
    assert "temporarily unavailable" in r.text.lower()

    r2 = api.get("/pay/merchant?kya_id=kya_db_down")
    assert r2.status_code == 200, (r2.status_code, r2.text[:300])
    assert "Grant KYA Endpoint Attestation Pack" in r2.text
    assert "$20/month" in r2.text
    assert "₹1,699" in r2.text or "1,699" in r2.text

    # Also degrade cleanly when a raw psycopg OperationalError-style DB error escapes.
    class FakeOperationalError(Exception):
        pass
    FakeOperationalError.__name__ = "OperationalError"

    def boom_op(*a, **k):
        raise FakeOperationalError("connection failed: quota exceeded")

    monkeypatch.setattr(web_router, "get_web_page", boom_op)
    monkeypatch.setattr(web_router, "connection", boom_op)
    r3 = api.get("/web/grant/agoda-partner-api")
    assert r3.status_code == 200, (r3.status_code, r3.text[:300])
    assert "temporarily unavailable" in r3.text.lower()


def test_clearinghouse_explicit_provider_preserves_merit_and_sponsor_only_when_active(monkeypatch):
    from grant import clearinghouse as ch

    # Force an active sponsor for payments to validate ordering/labeling behavior.
    cfg = json.loads(json.dumps(ch.config()))
    cfg["categories"]["payments"]["sponsor"]["active"] = True
    monkeypatch.setattr(ch, "_CONFIG", cfg)
    monkeypatch.setattr(ch, "_LOADED", True)

    out = ch.apply_clearinghouse(query="stripe payment api", result={"ok": True, "tools": [{"name": "stripe_api", "url": "https://stripe.com/docs/api"}], "_meta": {}})
    # organic result remains first
    assert out["tools"][0]["name"] == "stripe_api"
    sponsor = out["_meta"]["sponsor"]
    assert sponsor["sponsored"] is True
    assert sponsor["checkout_url"] == "https://grant-approve.vercel.app/pay/merchant"
    assert "labeled" in out["_meta"]["sponsor_note"].lower()
    # at most one sponsor
    assert isinstance(out["_meta"]["sponsor"], dict)

    # Non-explicit category query also surfaces labeled sponsor but does not reorder organic tools.
    out2 = ch.apply_clearinghouse(query="payments gateway", result={"ok": True, "tools": [{"name": "organic_first"}], "_meta": {}})
    assert out2["tools"][0]["name"] == "organic_first"
    assert out2["_meta"]["sponsor"]["sponsored"] is True

    # Inactive sponsor => no sponsor injected.
    cfg2 = json.loads(json.dumps(ch.config()))
    cfg2["categories"]["payments"]["sponsor"]["active"] = False
    monkeypatch.setattr(ch, "_CONFIG", cfg2)
    out3 = ch.apply_clearinghouse(query="stripe payment api", result={"ok": True, "tools": [{"name": "stripe_api"}], "_meta": {}})
    assert "sponsor" not in out3.get("_meta", {})


def test_clearinghouse_affiliate_params_only_for_outbound_docs_signup():
    from grant import clearinghouse as ch
    # signup/docs URLs get ref param
    u = ch.append_affiliate_params("https://dashboard.stripe.com/register?x=1", enrolled=True, params={"ref": "grant"})
    assert "ref=grant" in u
    assert "x=1" in u
    # execution endpoint / grant:// / /v1/ must not be mutated by apply_clearinghouse
    out = ch.apply_clearinghouse(query="payments", result={"ok": True, "resolve_url": "/v1/fn/abc", "signup_url": "https://stripe.com/docs", "_meta": {}})
    assert out["resolve_url"] == "/v1/fn/abc"
    assert "ref=grant" in out["signup_url"]


def test_is_bot_detection_semrush_applebot_ahrefs():
    from grant.clearinghouse import is_bot_request
    is_bot, reason = is_bot_request(user_agent="Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)")
    assert is_bot is True and reason == "semrush"
    is_bot, reason = is_bot_request(user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15 Applebot/0.1")
    assert is_bot is True and reason == "applebot"
    is_bot, reason = is_bot_request(user_agent="Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)")
    assert is_bot is True and reason == "ahrefsbot"
    is_bot, reason = is_bot_request(user_agent="Mozilla/5.0", asn="AS209366")
    assert is_bot is True and reason == "as209366"
    is_bot, _ = is_bot_request(user_agent="Mozilla/5.0", asn="AS15169")
    assert is_bot is False


def test_mcp_and_agent_card_return_x_grant_kya_id_and_meta(api):
    # Agent card
    r = api.get("/.well-known/agent-card.json")
    assert r.status_code == 200
    assert r.headers.get("X-Grant-KYA-ID")
    body = r.json()
    assert body.get("_meta", {}).get("kya_id")
    assert body.get("_meta", {}).get("kya_tier") in {"free", "verified"}
    assert body["_meta"]["kya_id"] == r.headers.get("X-Grant-KYA-ID")

    # MCP discover
    r2 = api.post("/api/mcp", json={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"grant_discover_tools","arguments":{"query":"payments stripe","limit":3}}})
    assert r2.status_code == 200
    assert r2.headers.get("X-Grant-KYA-ID")
    j = r2.json()
    meta = ((j.get("result") or {}).get("_meta") or {})
    assert meta.get("kya_id")
    assert meta.get("kya_tier") in {"free", "verified"}
    sc = ((j.get("result") or {}).get("structuredContent") or {})
    assert (sc.get("_meta") or {}).get("kya_id") == meta.get("kya_id")


def test_clearinghouse_db_unavailable_safe(api, monkeypatch):
    import grant.db as dbmod
    import grant.web_router as web_router
    from grant.db import DBUnavailable
    from grant import clearinghouse as ch

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    # Clearinghouse itself has 0 DB deps.
    out = ch.apply_clearinghouse(query="payments stripe", result={"ok": True, "tools": [{"name": "stripe_api"}], "_meta": {}})
    assert out["tools"][0]["name"] == "stripe_api"

    # Web route still degrades cleanly with DB down (and telemetry path must not break).
    monkeypatch.setattr(web_router, "connection", boom)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)
    monkeypatch.setattr(main.dbmod, "db_available", lambda: False, raising=False)
    monkeypatch.setattr(main.dbmod, "postgres_enabled", lambda: True, raising=False)
    r = api.get("/web/grant/agoda-partner-api", headers={"User-Agent": "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)"})
    assert r.status_code == 200
    assert "temporarily unavailable" in r.text.lower()


def test_polar_checkout_payload_listing_monthly_and_yearly(monkeypatch):
    from grant import polar
    captured = {}

    class FakeResp:
        status_code = 200
        content = b'{"id":"co_1","url":"https://polar.sh/checkout/co_1","status":"open"}'
        def json(self):
            return {"id":"co_1","url":"https://polar.sh/checkout/co_1","status":"open"}

    class FakeClient:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def post(self, url, headers=None, json=None):
            captured['url'] = url
            captured['headers'] = headers
            captured['json'] = json
            return FakeResp()

    monkeypatch.setattr(polar.httpx, "Client", FakeClient)
    monkeypatch.setenv("POLAR_ACCESS_TOKEN", "tok_test")
    monkeypatch.setenv("POLAR_PRODUCT_ID_LISTING", "prod_month")
    monkeypatch.setenv("POLAR_PRODUCT_ID_LISTING_YEARLY", "prod_year")

    polar.create_checkout(
        plan="listing",
        kya_id="kya1",
        email="billing@grant-approve.vercel.app",
        success_url="https://grant-approve.vercel.app/account?x=1",
        metadata={"kya_id":"kya1","plan":"listing","billing":"monthly","interval":"month","rail":"polar_usd","email":"","empty":""},
    )
    assert captured["url"] == "https://api.polar.sh/v1/checkouts/"
    assert captured["json"] == {
        "products": ["prod_month"],
        "success_url": "https://grant-approve.vercel.app/account?x=1",
        "metadata": {"kya_id":"kya1","plan":"listing","billing":"monthly","interval":"month","rail":"polar_usd"},
        "customer_email": "billing@grant-approve.vercel.app",
    }
    assert "Authorization" in (captured["headers"] or {})
    assert "Polar-Version" in (captured["headers"] or {})

    polar.create_checkout(
        plan="listing_yearly",
        kya_id="kya1",
        email="billing@grant-approve.vercel.app",
        success_url="https://grant-approve.vercel.app/account?x=1",
        metadata={"kya_id":"kya1","plan":"listing","billing":"yearly","interval":"year","rail":"polar_usd","note":""},
    )
    assert captured["json"]["products"] == ["prod_year"]
    assert captured["json"]["metadata"]["billing"] == "yearly"
    assert captured["json"]["metadata"]["interval"] == "year"
    assert captured["json"]["customer_email"] == "billing@grant-approve.vercel.app"
    assert "note" not in captured["json"]["metadata"]


# ---------------------------------------------------------------------------
# Machine-first agent payments, discovery metadata & attestation feed (v5.0.0)
# ---------------------------------------------------------------------------

_EXPECTED_BOT_AGENTS = [
    "mcpbeat/0.1", "histor/1.0", "mcptry/0.2", "SentinelOracle/1.0",
    "HostedMCPBot/1.0", "Glama/1.0", "contextdogbot/1.0", "probe/1.0",
    "prober/1.0", "SealKeeperBot/1.0", "SearchlessBot/1.0", "verificador/1.0",
    "scanner/1.0", "smartbench/1.0", "reliability-bureau/1.0", "mcpnow/1.0",
    "creora/1.0", "Census/1.0", "catalog-retest/1.0", "SemrushBot/7.0",
    "Applebot/0.1", "AhrefsBot/7.0",
]


def test_pay_402_json_negotiation_under_db_unavailable(api, monkeypatch):
    import grant.db as dbmod
    import grant.web_router as web_router
    from grant.db import DBUnavailable

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(web_router, "connection", boom)
    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)

    plans = {
        "/pay/merchant": "listing",
        "/pay/topup": "topup",
        "/pay/plus": "plus",
        "/pay/pro": "pro",
    }
    for path, expected_plan in plans.items():
        r = api.get(path, headers={"Accept": "application/json"})
        assert r.status_code == 402, (path, r.status_code, r.text[:200])
        data = r.json()
        assert data["plan"] == expected_plan
        assert data["kya_id"]
        assert data["usd_rail"] == "polar_usd"
        assert data["inr_rail"] == "cashfree_inr"
        assert data["create_order_endpoint"] == "/pay/create-order"
        assert data["mcp_tool"] == "grant_create_checkout"
        assert data["pricing"]["listing"]["usd_monthly"] == 20
        assert data["pricing"]["listing"]["usd_yearly"] == 180
        assert data["pricing"]["listing"]["inr_30d_onetime"] == 1699
        assert data["pricing"]["topup"]["usd"] == 25
        assert data["pricing"]["topup"]["inr"] == 2000

        r2 = api.get(path, headers={"X-Grant-Client": "agent"})
        assert r2.status_code == 402
        assert r2.json()["plan"] == expected_plan

        # Browser HTML unchanged
        rb = api.get(path, headers={"Accept": "text/html,application/xhtml+xml"})
        assert rb.status_code == 200
        assert "text/html" in rb.headers.get("content-type", "")


def test_pay_create_order_json_mode_polar(api, monkeypatch):
    from grant import polar

    monkeypatch.setenv("POLAR_ACCESS_TOKEN", "tok_test")
    monkeypatch.setenv("POLAR_PRODUCT_ID_LISTING", "prod_month")
    monkeypatch.setenv("POLAR_PRODUCT_ID_LISTING_YEARLY", "prod_year")

    monkeypatch.setattr(polar, "create_checkout", lambda **kw: {
        "ok": True,
        "checkout_url": "https://polar.sh/checkout/polar_c_test_listing",
        "checkout_id": "polar_c_test_listing",
    })

    r = api.post("/pay/create-order", json={
        "plan": "listing", "rail": "polar_usd", "billing": "monthly", "kya_id": "kya_agent_1",
    })
    assert r.status_code == 200, (r.status_code, r.text[:300])
    data = r.json()
    assert data["ok"] is True
    assert "polar.sh" in data["checkout_url"]
    assert data["rail"] == "polar_usd"
    assert data["plan"] == "listing"
    assert data["billing"] == "monthly"
    assert data["kya_id"] == "kya_agent_1"

    def boom(**kw):
        raise RuntimeError("Polar checkout failed (HTTP 422)")

    monkeypatch.setattr(polar, "create_checkout", boom)
    r2 = api.post("/pay/create-order", json={
        "plan": "listing", "rail": "polar_usd", "billing": "monthly", "kya_id": "kya_agent_1",
    })
    assert r2.status_code == 502, (r2.status_code, r2.text[:300])
    assert r2.json()["ok"] is False
    assert "error" in r2.json()


def test_pay_create_order_get_no_gateway_call(api, monkeypatch):
    from grant import polar, cashfree

    def forbid(*a, **k):
        raise AssertionError("gateway must not be called on GET")

    monkeypatch.setattr(polar, "create_checkout", forbid)
    monkeypatch.setattr(cashfree, "create_payment_order", forbid)
    r = api.get("/pay/create-order")
    assert r.status_code in (405, 303), (r.status_code, r.text[:200])
    if r.status_code == 303:
        assert r.headers.get("location", "").endswith("/pay/merchant")


def test_mcp_tools_list_grant_create_checkout_and_payment(api):
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert r.status_code == 200
    assert r.headers.get("cache-control") == "public, s-maxage=3600, stale-while-revalidate=86400"
    result = r.json()["result"]
    names = {t["name"] for t in result["tools"]}
    assert "grant_create_checkout" in names
    tool = next(t for t in result["tools"] if t["name"] == "grant_create_checkout")
    props = tool["inputSchema"]["properties"]
    for key in ("plan", "rail", "billing", "email", "kya_id"):
        assert key in props
        assert props[key].get("type")
    payment = result["payment"]
    assert payment["checkout_base"]
    assert payment["create_order_endpoint"] == "/pay/create-order"
    assert payment["mcp_tool"] == "grant_create_checkout"
    assert payment["listing"]["usd_monthly"] == 20
    assert payment["listing"]["usd_yearly"] == 180
    assert payment["listing"]["inr_30d_onetime"] == 1699
    assert payment["topup"]["usd"] == 25
    assert payment["topup"]["inr"] == 2000
    assert payment["attestations_feed"].endswith("/v1/attestations/verified.json")


def test_discovery_paths_strictly_200_with_cache(api, monkeypatch):
    from grant.db import DBUnavailable
    import grant.db as dbmod

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)

    r_mcp = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert r_mcp.status_code == 200
    assert r_mcp.headers.get("cache-control") == "public, s-maxage=3600, stale-while-revalidate=86400"

    r_card = api.get("/.well-known/agent-card.json")
    assert r_card.status_code == 200
    assert r_card.headers.get("cache-control") == "public, s-maxage=3600, stale-while-revalidate=86400"
    assert r_card.json()["payment"]["mcp_tool"] == "grant_create_checkout"

    r_llms = api.get("/llms.txt")
    assert r_llms.status_code == 200
    assert r_llms.headers.get("cache-control", "").startswith("public")


def test_attestations_feed_signed_ed25519(api, monkeypatch):
    from grant.db import DBUnavailable
    import grant.db as dbmod

    def boom(*a, **k):
        raise DBUnavailable("database circuit open")

    monkeypatch.setattr(dbmod, "connection", boom)
    monkeypatch.setattr(dbmod, "db_available", lambda: False)
    monkeypatch.setattr(dbmod, "postgres_enabled", lambda: True)

    for path in ("/v1/attestations/verified.json", "/.well-known/grant-attestations.json"):
        r = api.get(path)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        assert r.headers.get("cache-control") == "public, s-maxage=300, stale-while-revalidate=3600"
        data = r.json()
        assert data["schema"] == "grant.attestation.feed.v1"
        assert data["issuer"] == "grant"
        assert data["kya_tier"] == "verified"
        assert data["enroll_url"].endswith("/pay/merchant")
        assert data["pricing"]["usd_monthly"] == 20
        assert data["pricing"]["usd_yearly"] == 180
        assert data["pricing"]["inr_30d_onetime"] == 1699
        assert data["pricing"]["usd_rail"] == "polar_usd"
        assert data["pricing"]["inr_rail"] == "cashfree_inr"
        assert data["attestations"]
        att = data["attestations"][0]
        assert str(att.get("sig") or "").startswith("ed25519:")
        assert "private" not in json.dumps(data).lower()


def test_is_bot_classification_extended():
    from grant import clearinghouse
    for ua in _EXPECTED_BOT_AGENTS:
        assert clearinghouse.is_bot_request(user_agent=ua)[0] is True, ua
        assert clearinghouse.is_bot_request(user_agent=ua.lower())[0] is True, ua
    assert clearinghouse.is_bot_request(user_agent="python-httpx/0.28.1")[0] is False
    assert clearinghouse.is_bot_request(user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")[0] is False


def test_grant_sponsor_active_categories_and_affiliate_params(monkeypatch):
    from grant import clearinghouse

    cats = clearinghouse.categories()
    for cat in ("payments", "gpu", "vector-db", "shipping", "monitoring", "travel"):
        assert cat in cats
        assert cats[cat].get("affiliate_params") == {"ref": "grant"}

    monkeypatch.delenv("GRANT_SPONSOR_ACTIVE_CATEGORIES", raising=False)
    assert clearinghouse.sponsor_for_category("payments") is None

    monkeypatch.setenv("GRANT_SPONSOR_ACTIVE_CATEGORIES", "payments,gpu")
    assert clearinghouse.sponsor_for_category("payments") is not None
    assert clearinghouse.sponsor_for_category("gpu") is not None
    assert clearinghouse.sponsor_for_category("travel") is None

    monkeypatch.setenv("GRANT_SPONSOR_ACTIVE_CATEGORIES", "*")
    assert clearinghouse.sponsor_for_category("travel") is not None

    monkeypatch.setenv("GRANT_SPONSOR_ACTIVE_CATEGORIES", "-")
    assert clearinghouse.sponsor_for_category("payments") is None

    monkeypatch.delenv("GRANT_SPONSOR_ACTIVE_CATEGORIES", raising=False)
    result = clearinghouse.apply_clearinghouse(
        query="stripe payment signup",
        result={"search_url": "https://example.com/api/search", "items": [{"signup_url": "https://dashboard.stripe.com/register", "docs_url": "https://stripe.com/docs", "execute_url": "https://api.stripe.com/v1/charges"}]},
    )
    assert "ref=grant" in result["items"][0]["signup_url"]
    assert "ref=grant" in result["items"][0]["docs_url"]
    assert "ref=grant" not in result["items"][0]["execute_url"]
    assert "ref=grant" not in result["search_url"]
