import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    monkeypatch.delenv("GRANT_FREE_DAILY_BURST", raising=False)
    monkeypatch.delenv("GRANT_FREE_DAILY_EXEC_CAP", raising=False)
    monkeypatch.setenv("GRANT_ALLOW_UNSIGNED_WEBHOOKS", "false")
    import grant.browser_engine as be

    def fake_fetch_external(url, timeout_s=6.0, max_bytes=None, max_redirects=4):
        body = json.dumps({"Heading": "Test", "AbstractText": f"Result for {url}", "AbstractURL": url, "RelatedTopics": []}).encode("utf-8")
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": body, "final_url": url, "content_type": "application/json"}

    monkeypatch.setattr(be, "_fetch_external", fake_fetch_external)
    real_validate = be.validate_external_url

    def fake_validate(url):
        u = str(url or "")
        if "127.0.0.1" in u or "localhost" in u or "169.254.169.254" in u or u.startswith("file://"):
            return real_validate(u)
        if u.startswith("https://") or u.startswith("http://"):
            return u
        return real_validate(u)

    monkeypatch.setattr(be, "validate_external_url", fake_validate)
    from main import app
    return TestClient(app)


def test_curated_lists_1200_plus_and_sitemap_cache(api: TestClient):
    import time
    from grant.web_router import get_curated_lists
    t0 = time.perf_counter()
    lists = get_curated_lists()
    load_ms = (time.perf_counter() - t0) * 1000
    assert len(lists) >= 1200
    assert load_ms < 1500
    slugs = [x["slug"] for x in lists]
    assert len(slugs) == len(set(slugs))
    titles = [str(x.get("title") or "").strip().lower() for x in lists]
    assert len(titles) == len(set(titles))
    for needed in [
        "upi-payment-apis", "flight-booking-apis", "hotel-booking-apis", "crypto-price-oracles",
        "stock-market-data-apis", "sec-filings-parsers", "cloud-gpu-pricing", "shipping-tracking-apis",
        "domain-availability-apis", "dns-lookup-tools", "zero-token-web-extractors",
    ]:
        assert needed in set(slugs)
    required_verticals = {
        "Indian Fintech/UPI/GST/ONDC/Banking",
        "Global Travel/Flights/Rail/Hotels",
        "E-commerce/Shopify/Stripe/Razorpay",
        "AI/LLM/MCP/RAG Infrastructure",
        "Cloud/DevOps/Kubernetes/AWS/Vercel",
        "Web3/Crypto/DeFi Oracles",
        "Healthcare/FHIR/Biotech Data",
        "Logistics/Supply-Chain Tracking",
        "Legal/Compliance/SEC Parsers",
        "Agriculture/Weather/Energy Data",
    }
    assert required_verticals.issubset({str(x.get("vertical") or "") for x in lists})

    t1 = time.perf_counter()
    r = api.get("/web/lists")
    dt_ms = (time.perf_counter() - t1) * 1000
    assert r.status_code == 200
    assert dt_ms < 2000
    cc = r.headers.get("Cache-Control") or ""
    assert "s-maxage=86400" in cc
    assert "stale-while-revalidate=3600" in cc
    body = r.text
    assert "Curated Agent Directory Lists" in body
    assert "Indian Fintech/UPI/GST/ONDC/Banking" in body
    assert "Filter by keyword" in body

    r2 = api.get(f"/web/lists/{lists[0]['slug']}")
    assert r2.status_code == 200
    assert "s-maxage=86400" in (r2.headers.get("Cache-Control") or "")

    sm = api.get("/sitemap.xml")
    assert sm.status_code == 200
    sm_cc = sm.headers.get("Cache-Control") or ""
    assert "s-maxage=86400" in sm_cc
    sm_body = sm.text
    assert "/web/lists" in sm_body
    # all curated list slugs must be present
    for slug in slugs:
        assert f"/web/lists/{slug}" in sm_body
    for slug in ["upi-payment-apis", "flight-booking-apis", "cloud-gpu-pricing", "zero-token-web-extractors"]:
        assert f"/web/lists/{slug}" in sm_body


def test_free_burst_cap_default_50_and_429_topup_route(api: TestClient, monkeypatch):
    monkeypatch.delenv("GRANT_FREE_DAILY_BURST", raising=False)
    monkeypatch.delenv("GRANT_FREE_DAILY_EXEC_CAP", raising=False)
    import grant.monetization as gm
    assert gm._free_daily_burst() == 50

    # cap=2 means 2 allowed, 3rd should 429 (index call below also consumes quota for same KYA)
    monkeypatch.setenv("GRANT_FREE_DAILY_EXEC_CAP", "2")
    comp = api.post("/v1/fn/compile", json={"task_slug": "quote-lookup", "title": "Quote", "description": "d", "target_url": "https://example.com/q", "action_type": "extract", "params_schema": {}})
    assert comp.status_code == 200
    fn = comp.json()["fn_hash"]
    # get a stable KYA token (same identity across requests)
    r0 = api.get("/v1/fn")
    assert r0.status_code == 200
    token = r0.headers.get("x-grant-kya-token")
    assert token
    h = {"X-Grant-KYA-Token": token}
    # r0 consumed 1st call; these are 2nd and 3rd
    r1 = api.get(f"/v1/fn/{fn}?execute_live=1", headers=h)
    r2 = api.get(f"/v1/fn/{fn}?execute_live=1", headers=h)
    assert r1.status_code == 200
    assert r2.status_code == 429
    j = r2.json()
    assert j["error"] == "RATE_LIMIT_EXCEEDED"
    assert "/pay/topup" in ((j.get("_grant_route") or {}).get("topup_url") or "")


def test_cashfree_topup_and_merchant_wiring_uses_custom_link(api: TestClient, monkeypatch):
    import grant.cashfree as cf
    calls = []

    def fake_custom(**kwargs):
        calls.append(kwargs)
        return {"link_url": "https://payments.cashfree.com/links/test123", "link_id": kwargs.get("link_id", "x"), "cf_link_id": "cf1", "request_id": "r1", "mode": "sandbox"}

    monkeypatch.setattr(cf, "create_custom_payment_link", fake_custom)

    # direct monetization wiring (same client used by /pay/topup and _enforce_mesh_quota)
    import grant.monetization as gm
    top = gm.create_topup_link("kya_pay1", "starter")
    assert top["ok"] is True
    assert "cashfree.com" in top["topup_url"]
    assert any((c.get("notes") or {}).get("purpose") == "topup" for c in calls)

    comp = api.post("/v1/fn/compile", json={"task_slug": "verify-me", "title": "Verify Me", "description": "d", "target_url": "https://example.com/v", "action_type": "extract", "params_schema": {}})
    fn = comp.json()["fn_hash"]
    m = api.post(f"/v1/fn/{fn}/verify-merchant", headers={"X-Grant-KYA": "kya_merch1"})
    assert m.status_code == 200
    mj = m.json()
    assert mj["ok"] is True
    assert "cashfree.com" in (mj.get("payment_link") or mj.get("checkout_url") or "")
    assert any((c.get("notes") or {}).get("purpose") == "verified_merchant" for c in calls)

    pr = api.get("/pay/topup", params={"kya_id": "kya_pay1", "pack": "starter"}, follow_redirects=False)
    assert pr.status_code in (302, 303, 307)
    loc = pr.headers.get("location") or ""
    assert "/pay/plus" in loc
    assert "kya_pay1" in loc

    pm = api.get("/pay/merchant", params={"fn_hash": fn, "kya_id": "kya_merch1"}, follow_redirects=False)
    assert pm.status_code in (302, 303, 307)
    assert "/pay/pro" in (pm.headers.get("location") or "")
    assert "kya_merch1" in (pm.headers.get("location") or "")


def test_mesh_shows_verified_merchant_cta(api: TestClient):
    comp = api.post("/v1/fn/compile", json={"task_slug": "mesh-cta", "title": "Mesh CTA", "description": "d", "target_url": "https://example.com/m", "action_type": "extract", "params_schema": {}})
    assert comp.status_code == 200
    fn = comp.json()["fn_hash"]
    r = api.get("/mesh")
    assert r.status_code == 200
    body = r.text
    assert "Get Listed #1" in body
    assert "4,999" not in body
    assert "2,000" not in body
    assert "$60" not in body
    assert "$25" not in body
    assert f"/pay/merchant?fn_hash={fn}" in body


def test_sitemap_includes_web_agent_card_manifest_and_cache(api: TestClient):
    # seed official hub (idempotent) so there is at least one public VERIFIED_SAFE page
    from grant.web_router import seed_official_agent_web_hub
    seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")
    sm = api.get("/sitemap.xml")
    assert sm.status_code == 200
    body = sm.text
    assert "/web/grant/protocol/agent-card.json" in body

    r = api.get("/web/grant/protocol/agent-card.json")
    assert r.status_code == 200
    cc = r.headers.get("Cache-Control") or ""
    assert "s-maxage=86400" in cc
    j = r.json()
    assert j.get("schema") == "grant.agent-card.v1"
