import os
import tempfile
import uuid
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v470_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v470-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v470-ops-test-token")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def test_homepage_is_mesh_first_and_nav_is_clean(api):
    r = api.get("/")
    assert r.status_code == 200
    body = r.text
    assert "Grant — The Autonomous" in body
    assert "Execution Mesh" in body
    assert "Explore Live Mesh" in body
    assert "Get Listed #1" in body
    # clean nav
    for label in ("Live Mesh", "Directories", "MCP / API"):
        assert label in body
    assert ("Get Listed · Premium KYA" in body or "Get Listed &middot; Premium KYA" in body)
    for gone in ("Meet Mira", "Grant Web", "My workspace", "Sign in", ">Activity<", "How it works"):
        # nav should not expose these; allow footer-less pages to be strict on nav labels
        assert gone not in body.split("</nav>")[0].split("<nav")[-1]


def test_mesh_page_is_burgundy_beige_and_has_listing_cta(api):
    r = api.get("/mesh")
    assert r.status_code == 200
    body = r.text
    assert "#F7F3EB" in body
    assert "#7B1E3A" in body
    assert "Grant" in body
    assert "Execution Mesh" in body
    assert "Get Listed #1" in body
    # no dark/matrix-green theme
    assert "#0b0f14" not in body.lower()
    assert "#00ff" not in body.lower()


def test_mesh_json_has_grant_banner_and_header(api):
    r = api.get("/v1/fn?limit=1")
    assert r.status_code == 200
    assert "X-Grant-Banner" in r.headers
    body = r.json()
    assert "_grant_banner" in body
    b = body["_grant_banner"]
    assert b["protocol"] == "grant://1.0"
    assert "1,000,000" in b["free_tier"]
    assert b["mcp_endpoint"].endswith("/api/mcp")
    assert "referral_url" in b and "ref=" in b["referral_url"]


def test_pay_merchant_fallback_is_styled_and_not_unavailable(api, monkeypatch):
    # force cashfree unavailable path
    import grant.monetization as monetization

    monkeypatch.setattr(monetization, "merchant_verify_link", lambda fn_hash, kya_id: {
        "ok": False,
        "checkout_url": "",
        "payment_link": "",
        "fn_hash": fn_hash,
        "kya_id": kya_id,
        "amount_paise": 499900,
    })
    r = api.get("/pay/merchant?fn_hash=abc123&kya_id=kya_test")
    assert r.status_code == 200
    body = r.text
    assert "Proceed to Cashfree Checkout" in body
    assert "Checkout link is unavailable" not in body
    assert "#F7F3EB" in body
    assert "#7B1E3A" in body
    assert "grant://fn/abc123" in body


def test_pay_merchant_redirects_when_cashfree_link_available(api, monkeypatch):
    import grant.monetization as monetization

    monkeypatch.setattr(monetization, "merchant_verify_link", lambda fn_hash, kya_id: {
        "ok": True,
        "checkout_url": "https://payments.cashfree.com/links/test123",
        "payment_link": "https://payments.cashfree.com/links/test123",
        "fn_hash": fn_hash,
        "kya_id": kya_id,
        "amount_paise": 499900,
    })
    r = api.get("/pay/merchant?fn_hash=abc123&kya_id=kya_test", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "https://payments.cashfree.com/links/test123"
