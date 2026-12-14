import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    # prevent real outbound fetches during tests
    import grant.mesh_engine as me
    import grant.browser_engine as be

    def fake_fetch(url, **kwargs):
        body = json.dumps({"Heading": "Test", "AbstractText": f"Result for {url}", "AbstractURL": url, "RelatedTopics": []}).encode("utf-8")
        return {"status": 200, "headers": {"content-type": "application/json"}, "body": body, "final_url": url, "content_type": "application/json"}

    def fake_fetch_external(url, timeout_s=6.0, max_bytes=None, max_redirects=4):
        return fake_fetch(url)

    monkeypatch.setattr(be, "_fetch_external", fake_fetch_external)
    # keep validate_external_url real-ish for SSRF tests? we want SSRF blocking to work.
    # but validate_external_url does DNS; for public hosts it may fail in test env. Patch to allow https public example.com/duckduckgo.
    real_validate = be.validate_external_url
    def fake_validate(url):
        u = str(url or "")
        if "127.0.0.1" in u or "localhost" in u or "169.254.169.254" in u or u.startswith("file://"):
            return real_validate(u)
        # allow normal https urls in tests without DNS
        if u.startswith("https://") or u.startswith("http://"):
            return u
        return real_validate(u)
    monkeypatch.setattr(be, "validate_external_url", fake_validate)

    import main
    return TestClient(main.app, raise_server_exceptions=False)


def test_intent_bridge_cold_start_then_cached(api, monkeypatch):
    # make browser_search deterministic/no-network
    import grant.browser_engine as be
    monkeypatch.setattr(be, "browser_search", lambda query, category="", limit=10: {"ok": True, "type": "browser_search", "url": "grant://search?q=x", "markdown": "No results.", "results": [], "numbered_links": []})
    # query unlikely to match seeded local recipes
    r = api.get("/v1/q", params={"q": "unusual quantum gardening widgets", "format": "json"})
    assert r.status_code == 200
    body = r.json()
    assert body.get("ok") is True
    assert body.get("mesh_result") or body.get("results")
    mesh = body.get("mesh_result") or {}
    assert mesh.get("grant_uri", "").startswith("grant://fn/")
    assert mesh.get("fn_hash")
    # KYA passport issued
    assert r.headers.get("x-grant-kya-token")
    assert body.get("kya_passport", {}).get("kya_id")

    # second call should resolve (local mesh lookup / cached recipe path)
    r2 = api.get("/v1/fn", params={"q": "unusual quantum gardening widgets"})
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2.get("ok") is True
    assert b2.get("count", 0) >= 1
    items = b2.get("items") or []
    assert any("quantum-gardening-widgets" in str(i.get("task_slug")) or i.get("fn_hash") == mesh.get("fn_hash") for i in items)


def test_transparent_https_fast_lane_target(api):
    r = api.get("/v1/fn", params={"target": "https://example.com/docs"})
    assert r.status_code == 200
    body = r.json()
    assert body.get("ok") is True
    assert body.get("grant_uri", "").startswith("grant://fn/")
    assert body.get("security_status") in {"AUTO_DISTILLED", "VERIFIED_SAFE"}
    assert body.get("execution", {}).get("mode") == "live"
    assert r.headers.get("x-grant-mesh")

    # cached resolution
    fn_hash = body["fn_hash"]
    r2 = api.get(f"/v1/fn/{fn_hash}")
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2.get("fn_hash") == fn_hash
    assert "s-maxage=86400" in (r2.headers.get("cache-control") or "")


def test_auto_kya_issued_and_heal_with_free_kya(api):
    # unauthenticated request gets KYA
    r = api.get("/v1/fn")
    assert r.status_code == 200
    token = r.headers.get("x-grant-kya-token")
    kya_id = r.headers.get("x-grant-kya-id")
    assert token
    assert kya_id
    body = r.json()
    assert body.get("kya_passport", {}).get("kya_id") == kya_id

    # use free KYA to report/heal a function
    from grant.mesh_engine import compile_mesh_function
    import uuid
    uid = uuid.uuid4().hex[:8]
    compiled = compile_mesh_function(
        task_slug=f"kya-heal-v410-{uid}",
        title="KYA Heal",
        description="test heal with free kya",
        target_url_template=f"https://example.com/kya-heal-{uid}",
        recipe_dict={"method": "GET", "extract_rules": ["title"], "output_schema": {"title": "string"}, "zero_token_mode": True, "n": 1},
        kya_id="owner_other",
    )
    fn_hash = compiled["fn_hash"]
    repaired = {"method": "GET", "extract_rules": ["title", "h1"], "output_schema": {"title": "string"}, "zero_token_mode": True, "n": 2}
    h = api.post(f"/v1/fn/{fn_hash}/heal", json={"broken_reason": "drift", "repaired_recipe_json": repaired, "reporter_kya_id": kya_id, "proof_receipt_hash": "proof_kya_1"})
    assert h.status_code == 200
    hb = h.json()
    assert hb.get("status") == "PENDING"
    assert hb.get("ok") is True


def test_ssrf_4kb_hop_depth_and_upstream_timeout_resilience(api, monkeypatch):
    # SSRF blocked
    bad = api.post("/v1/fn/compile", json={"task_slug":"bad","title":"bad","description":"bad","target_url_template":"http://127.0.0.1/admin","recipe_json":{"method":"GET"}})
    assert bad.status_code == 400
    assert "ssrf" in bad.text.lower() or "invalid" in bad.text.lower() or "blocked" in bad.text.lower()

    # 4KB cap
    big = {"method":"GET","padding":"x"*5000}
    bigr = api.post("/v1/fn/compile", json={"task_slug":"big","title":"big","description":"big","target_url_template":"https://example.com/big","recipe_json":big})
    assert bigr.status_code == 400

    # hop depth cutoff
    r = api.get("/v1/fn", headers={"X-Grant-Hop-Count": "13"})
    assert r.status_code == 400
    assert r.json().get("error") == "hop_limit_exceeded"

    # upstream timeout resilience: make fetch throw, bridge should still return structured result
    import grant.browser_engine as be
    monkeypatch.setattr(be, "browser_search", lambda query, category="", limit=10: {"ok": True, "type": "browser_search", "url": "grant://search?q=x", "markdown": "No results.", "results": [], "numbered_links": []})
    def boom(*a, **k):
        raise TimeoutError("timeout")
    monkeypatch.setattr(be, "_fetch_external", boom)
    r2 = api.get("/v1/q", params={"q": "timeout resilience test intent", "format": "json"})
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2.get("ok") is True
    # should still have mesh_result or results (no 500)
    assert (b2.get("mesh_result") or b2.get("results") or b2.get("numbered_links")) is not None
