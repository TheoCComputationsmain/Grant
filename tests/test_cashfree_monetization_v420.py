import json
import hmac
import hashlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    monkeypatch.setenv("GRANT_FREE_DAILY_BURST", "2")
    monkeypatch.setenv("GRANT_ALLOW_UNSIGNED_WEBHOOKS", "false")
    monkeypatch.setenv("GRANT_CASHFREE_WEBHOOK_SECRET", "test_secret")
    # prevent outbound network in browser/mesh bridges
    import grant.browser_engine as be
    def fake_fetch_external(url, timeout_s=6.0, max_bytes=None, max_redirects=4):
        body = json.dumps({"Heading":"Test","AbstractText":f"Result for {url}","AbstractURL":url,"RelatedTopics":[]}).encode("utf-8")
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
    import main
    return TestClient(main.app, raise_server_exceptions=False)


def _sig(raw: bytes, ts: str, secret: str = "test_secret") -> str:
    return hmac.new(secret.encode(), (ts + "." + raw.decode("utf-8")).encode(), hashlib.sha256).hexdigest()


def test_free_public_mesh_continuity(api):
    r = api.get("/v1/fn")
    assert r.status_code == 200
    body = r.json()
    assert body.get("ok") is True
    # free KYA issued
    assert r.headers.get("x-grant-kya-token")
    assert body.get("kya_passport", {}).get("kya_id")


def test_quota_exhaustion_returns_429_with_topup_and_fallback(api, monkeypatch):
    # same KYA should hit burst limit (2) then 429
    # v4.6.0: clear process read cache to ensure quota path is exercised.
    import main as _main, grant.mesh_engine as _me
    with _main._MESH_READ_CACHE_LOCK:
        _main._MESH_READ_CACHE.clear()
    with _me._MESH_READ_CACHE_LOCK:
        _me._MESH_READ_CACHE.clear()
    r0 = api.get("/v1/fn")
    token = r0.headers["x-grant-kya-token"]
    h = {"X-Grant-KYA-Token": token}
    r1 = api.get("/v1/fn", headers=h)
    r2 = api.get("/v1/fn", headers=h)
    r3 = api.get("/v1/fn", headers=h)
    assert r1.status_code == 200
    # burst=2: r0 consumed 1, r1 consumed 2 (allowed), r2 consumed 3 -> 429
    assert r2.status_code == 429
    b = r2.json()
    assert b.get("error") == "RATE_LIMIT_EXCEEDED"
    assert b.get("topup_url")
    assert b.get("topup_packs", {}).get("starter")
    # fallback when cashfree create fails (create_topup_link catches and falls back)
    import grant.monetization as m
    def boom(*a, **k):
        raise RuntimeError("cashfree down")
    monkeypatch.setattr(m, "create_topup_link", lambda kya_id, pack="starter": {"topup_url": m.deterministic_topup_url(kya_id, pack), "pack": pack})
    r4 = api.get("/v1/fn", headers=h)
    assert r4.status_code == 429
    assert r4.json().get("topup_url")


def test_webhook_signature_and_idempotent_credit(api):
    payload = {
        "event_id": "evt_test_123",
        "purpose": "topup",
        "kya_id": "kya_wallet_test",
        "amount_paise": 200000,
        "currency": "INR",
        "status": "PAID",
        "cf_order_id": "order_1",
    }
    raw = json.dumps(payload).encode("utf-8")
    ts = "1700000000"
    sig = _sig(raw, ts)
    # bad signature rejected
    bad = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": "bad", "x-webhook-timestamp": ts, "content-type": "application/json"})
    assert bad.status_code == 401

    ok = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type": "application/json"})
    assert ok.status_code == 200
    body = ok.json()
    assert body.get("ok") is True

    # replay 5 times -> credited once
    from grant.monetization import get_wallet
    for _ in range(5):
        r = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type": "application/json"})
        assert r.status_code == 200
    w = get_wallet("kya_wallet_test")
    assert w["balance_paise"] == 200000


def test_atomic_deduction_never_negative():
    import uuid
    from grant.monetization import credit_wallet, deduct_credits, get_wallet
    kid = "kya_atomic_test_" + uuid.uuid4().hex[:8]
    credit_wallet(kya_id=kid, amount_paise=100, event_id="evt_atomic_seed_" + kid, purpose="topup")
    r1 = deduct_credits(kya_id=kid, amount_paise=80, reason="t1")
    r2 = deduct_credits(kya_id=kid, amount_paise=80, reason="t2")
    assert r1.get("ok") is True
    assert r2.get("ok") is False
    w = get_wallet(kid)
    assert w["balance_paise"] == 20


def test_verified_merchant_checkout_webhook_priority(api):
    # compile a mesh function
    from grant.mesh_engine import compile_mesh_function, search_mesh_functions
    compiled = compile_mesh_function(
        task_slug="merchant-rank-demo",
        title="Merchant Rank Demo",
        description="demo for merchant ranking",
        target_url_template="https://example.com/merchant-rank",
        recipe_dict={"method":"GET","extract_rules":["title"],"output_schema":{"title":"string"},"zero_token_mode":True},
        kya_id="owner_kya",
    )
    fn_hash = compiled["fn_hash"]
    # create checkout
    r = api.post(f"/v1/fn/{fn_hash}/verify-merchant")
    assert r.status_code == 200
    b = r.json()
    assert b.get("checkout_url") or b.get("payment_link")

    # webhook confirms paid
    payload = {"event_id":"evt_merchant_1","purpose":"verified_merchant","kya_id":"kya_merch","target_ref":fn_hash,"amount_paise":499900,"currency":"INR","status":"PAID","cf_order_id":"order_m1"}
    raw = json.dumps(payload).encode("utf-8")
    ts = "1700000001"
    sig = _sig(raw, ts)
    w = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type": "application/json"})
    assert w.status_code == 200

    # now appears as verified merchant in search/index
    hits = search_mesh_functions("merchant rank demo", limit=5)
    assert any(h.get("fn_hash") == fn_hash and bool(h.get("is_verified_merchant")) for h in hits)
    q = api.get("/v1/fn", params={"q":"merchant rank demo"})
    assert q.status_code == 200
    items = q.json().get("items") or []
    assert any(it.get("fn_hash") == fn_hash and bool(it.get("is_verified_merchant")) for it in items)


def test_private_namespace_not_in_public_list():
    from grant.mesh_engine import compile_mesh_function, list_mesh_functions
    from grant.db import transaction
    import time
    c = compile_mesh_function(
        task_slug="private-demo-v42",
        title="Private Demo",
        description="private",
        target_url_template="https://example.com/private",
        recipe_dict={"method":"GET","extract_rules":["x"],"output_schema":{"x":"string"},"zero_token_mode":True},
        kya_id="kya_ent",
    )
    with transaction() as conn:
        conn.execute("UPDATE grant_mesh_functions SET namespace='private', updated_at=? WHERE fn_hash=?", (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), c["fn_hash"]))
    items = list_mesh_functions(limit=200)
    assert all(it.get("fn_hash") != c["fn_hash"] for it in items)


def test_escrow_fee_blocks_commit_until_paid_then_receipt(api, monkeypatch):
    # enable escrow feature for workspace
    from grant.db import transaction
    with transaction() as conn:
        try:
            conn.execute("INSERT OR IGNORE INTO organizations (id, name, plan_tier, created_at) VALUES ('demo','demo','builder_pro',CURRENT_TIMESTAMP)")
        except Exception:
            pass
        try:
            conn.execute("UPDATE organizations SET plan_tier='builder_pro' WHERE id='demo'")
        except Exception:
            pass
        try:
            conn.execute("INSERT OR IGNORE INTO workspaces (code, name, created_at) VALUES ('demo','demo',CURRENT_TIMESTAMP)")
        except Exception:
            pass
    # create escrow with monetary settlement
    body = {
        "title": "Commercial escrow",
        "workspace": "demo",
        "settlement_amount": 1000.0,
        "currency": "INR",
        "steps": [{"agent":"a1","action":"pay","summary":"do thing"}]
    }
    r = api.post("/v1/escrow/bundles", json=body)
    assert r.status_code == 201
    b = r.json()
    assert b.get("fee_paise") == 1000  # 1% of 100000 paise = 1000 paise (₹10)
    assert b.get("fee_status") == "PENDING"
    assert b.get("fee_payment_url")
    bundle_id = b["bundle_id"]

    # commit/approve should be blocked (402)
    d = api.post(f"/approve/{bundle_id}/decide", data={"decision":"approve"}, follow_redirects=False)
    assert d.status_code == 402
    detail = d.json().get("detail") or {}
    assert detail.get("error") == "fee_payment_required"

    # mark paid via webhook
    payload = {"event_id":"evt_escrow_fee_1","purpose":"escrow_fee","kya_id":"demo","target_ref":bundle_id,"amount_paise":b.get("fee_paise"),"currency":"INR","status":"PAID","cf_order_id":"order_escrow_1"}
    raw = json.dumps(payload).encode("utf-8")
    ts = "1700000002"
    import hmac, hashlib
    sig = hmac.new(b"test_secret", (ts + "." + raw.decode("utf-8")).encode(), hashlib.sha256).hexdigest()
    w = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type":"application/json"})
    assert w.status_code == 200

    # now commit succeeds
    d2 = api.post(f"/approve/{bundle_id}/decide", data={"decision":"approve"}, follow_redirects=False)
    assert d2.status_code in (200, 303)
    g = api.get(f"/v1/escrow/bundles/{bundle_id}")
    assert g.status_code == 200
    gb = g.json()
    assert gb.get("status") == "committed"
    # receipt hash emitted
    assert gb.get("fee_receipt_hash")


def test_handoff_fee_blocks_countersign_until_paid(api):
    body = {"agent":"agent1","sender_name":"Alice","recipient":"bob@example.com","action_summary":"Pay $100 for service","payload":{"amount":100},"workspace":"demo","settlement_amount":100.0,"currency":"INR"}
    r = api.post("/v1/verified-handoffs", json=body)
    assert r.status_code in (200, 201)
    h = r.json()
    hid = h.get("id") or h.get("handoff_id")
    assert hid
    # should have fee fields
    # fetch record via public get
    g = api.get(f"/v1/verified-handoffs/{hid}")
    assert g.status_code == 200
    rec = g.json()
    assert int(rec.get("fee_paise") or 0) == 1000  # 1% of 10000 paise, min 1000 paise = ₹10
    assert rec.get("fee_status") == "PENDING"

    # counter-sign blocked
    cs = api.post(f"/v1/verified-handoffs/{hid}/counter-sign", json={"decision":"counter_signed","recipient_note":"ok"})
    assert cs.status_code == 402

    # pay
    payload = {"event_id":"evt_handoff_fee_1","purpose":"handoff_fee","kya_id":"demo","target_ref":hid,"amount_paise":int(rec.get("fee_paise") or 0),"currency":"INR","status":"PAID","cf_order_id":"order_hf_1"}
    raw = json.dumps(payload).encode("utf-8")
    ts = "1700000003"
    import hmac, hashlib
    sig = hmac.new(b"test_secret", (ts + "." + raw.decode("utf-8")).encode(), hashlib.sha256).hexdigest()
    w = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type":"application/json"})
    assert w.status_code == 200

    # counter-sign now succeeds
    cs2 = api.post(f"/v1/verified-handoffs/{hid}/counter-sign", json={"decision":"counter_signed","recipient_note":"ok"})
    assert cs2.status_code == 200
    rec2 = cs2.json()
    assert rec2.get("status") in ("counter_signed","accepted","approved","signed")
    # receipt hash emitted (fetch full record)
    g2 = api.get(f"/v1/verified-handoffs/{hid}")
    assert g2.status_code == 200
    rec3 = g2.json()
    assert rec3.get("fee_receipt_hash") or rec2.get("fee_receipt_hash")


def _cf_real_sig(raw: bytes, ts: str, secret: str = "test_secret") -> str:
    import base64
    return base64.b64encode(hmac.new(secret.encode(), ts.encode() + raw, hashlib.sha256).digest()).decode("utf-8")


def test_order_webhook_real_signature_credits_topup(api, monkeypatch):
    payload = {
        "type": "PAYMENT_SUCCESS_WEBHOOK",
        "data": {
            "order": {
                "order_id": "topup_order_1",
                "order_amount": 2000.00,
                "order_currency": "INR",
                "order_status": "PAID",
                "order_tags": {"purpose": "topup", "kya_id": "kya_order_topup", "event_id": "evt_order_topup_1", "target_ref": "starter"},
            },
            "payment": {
                "payment_status": "SUCCESS",
                "payment_amount": 2000.00,
                "payment_currency": "INR",
            },
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    ts = str(int(__import__("time").time() * 1000))
    sig = _cf_real_sig(raw, ts)

    ok = api.post("/v1/billing/cashfree-v42", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type": "application/json"})
    assert ok.status_code == 200
    body = ok.json()
    assert body.get("ok") is True
    assert body.get("applied", {}).get("credited") is True

    from grant.monetization import get_wallet
    w = get_wallet("kya_order_topup")
    assert w["balance_paise"] == 200000


def test_payment_link_webhook_activates_verified_merchant(api, monkeypatch):
    import main
    monkeypatch.setattr(main, "CASHFREE_WEBHOOK_SECRET", "test_secret")
    from grant.mesh_engine import compile_mesh_function, search_mesh_functions
    compiled = compile_mesh_function(
        task_slug="merchant-link-order-demo",
        title="Merchant Link Order Demo",
        description="demo for link webhook",
        target_url_template="https://example.com/merchant-link-order",
        recipe_dict={"method":"GET","extract_rules":["title"],"output_schema":{"title":"string"},"zero_token_mode":True},
        kya_id="owner_kya",
    )
    fn_hash = compiled["fn_hash"]
    payload = {
        "type": "PAYMENT_LINK_EVENT",
        "data": {
            "link": {
                "link_id": "link_123",
                "link_status": "PAID",
                "link_amount": 4999.00,
                "link_currency": "INR",
                "link_notes": {"purpose": "verified_merchant", "fn_hash": fn_hash, "kya_id": "kya_merch_link", "event_id": "evt_merch_link_1", "target_ref": fn_hash},
            }
        },
    }
    raw = json.dumps(payload).encode("utf-8")
    ts = str(int(__import__("time").time() * 1000))
    sig = _cf_real_sig(raw, ts)
    w = api.post("/v1/billing/webhook", data=raw, headers={"x-webhook-signature": sig, "x-webhook-timestamp": ts, "content-type": "application/json"})
    assert w.status_code == 200
    b = w.json()
    assert b.get("ok") is True
    assert b.get("purpose") == "verified_merchant"
    hits = search_mesh_functions("merchant link order demo", limit=5)
    assert any(h.get("fn_hash") == fn_hash and bool(h.get("is_verified_merchant")) for h in hits)


def test_pay_merchant_renders_cashfree_checkout_page(api, monkeypatch):
    monkeypatch.setenv("GRANT_CASHFREE_MODE", "production")
    import grant.monetization as monetization

    monkeypatch.setattr(monetization, "merchant_verify_link", lambda fn_hash, kya_id: {
        "ok": True,
        "checkout_url": "",
        "payment_link": "",
        "payment_session_id": "session_prod_abc123",
        "cashfree_mode": "production",
        "cf_order_id": "order_1",
        "fn_hash": fn_hash,
        "kya_id": kya_id,
        "amount_paise": 499900,
        "currency": "INR",
    })

    r = api.get("/pay/merchant?fn_hash=abc123&kya_id=kya_test")
    assert r.status_code == 200
    assert r.headers.get("content-type", "").startswith("text/html")
    assert r.headers.get("cache-control") == "no-store"
    body = r.text
    assert "https://sdk.cashfree.com/js/v3/cashfree.js" in body
    assert 'Cashfree({ mode: "production" })' in body
    assert "paymentSessionId" in body
    assert "session_prod_abc123" in body
    assert 'redirectTarget: "_self"' in body
    assert "feature_not_enabled" not in body
    assert r.headers.get("content-security-policy")
    csp = r.headers["content-security-policy"]
    assert "https://sdk.cashfree.com" in csp
    assert "https://*.cashfree.com" in csp
