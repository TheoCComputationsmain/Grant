"""Grant v2.6: native Mira, dual pricing, and referral milestones."""
import os
import tempfile
import uuid
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / "grant_v26_test.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v26-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v26-telemetry-test-token-not-for-production")

import pytest
from fastapi.testclient import TestClient

import main
from grant import mira, plans, referrals


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _org(prefix: str = "mira") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def _workspace(org: str) -> str:
    with main.transaction() as conn:
        main.create_org_record(conn, org, f"{org} v2.6 test")
    main.get_plan(org)
    return org


def _bearer(org: str) -> dict[str, str]:
    _workspace(org)
    with main.transaction() as conn:
        _, raw = main.mint_api_key(conn, org, f"user_{org}", "v2.6 test key")
    return {"Authorization": f"Bearer {raw}"}


def _cron_headers() -> dict[str, str]:
    if main.CRON_SECRET:
        return {"Authorization": f"Bearer {main.CRON_SECRET}"}
    if main.OPS_TOKEN:
        return {"x-grant-ops-token": main.OPS_TOKEN}
    raise AssertionError("the test cron secret is not configured")


def _create_task(api, headers, prompt: str, template: str = "") -> dict:
    response = api.post(
        "/mira/tasks",
        json={"prompt": prompt, "template": template},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["id"].startswith("mira_")
    return body


def _activity(api, headers) -> list[dict]:
    response = api.get("/api/mira/activity?limit=100", headers=headers)
    assert response.status_code == 200
    return response.json()["items"]


def _tick(api) -> dict:
    response = api.post("/api/cron/mira-tick", headers=_cron_headers())
    assert response.status_code == 200, response.text
    return response.json()["mira"]


def _task_by_id(api, headers, task_id: str) -> dict:
    return {item["id"]: item for item in _activity(api, headers)}[task_id]


def test_mira_cta_is_on_every_public_page(api):
    # v4.7.0 mesh-first nav: top bar is cleaned (no Meet Mira), but /mira page remains.
    for path in ("/", "/try", "/docs", "/plans", "/account", "/activity"):
        page = api.get(path)
        assert page.status_code == 200, path
        assert 'href="/mesh"' in page.text, path
        assert "Live Mesh" in page.text, path
        assert "Meet Mira" not in page.text.split('<nav',1)[-1].split('</nav>')[0] if '<nav' in page.text else True
    mira = api.get('/mira')
    assert mira.status_code == 200
    assert 'Ask Anything' in mira.text


def test_mira_page_renders_liquid_glass_ask_anything_and_statuses(api):
    page = api.get("/mira")
    assert page.status_code == 200
    assert 'placeholder="Ask Anything"' in page.text
    assert "backdrop-filter" in page.text
    assert "/api/mira/activity" in page.text

    for chip in (
        "Watch price/ticket drops",
        "Draft &amp; queue follow-up replies",
        "Monitor daily bills &amp; deadlines",
        "Run a Grant-protected research task",
    ):
        assert chip in page.text, chip

    for label in (
        "Queued",
        "Running",
        "Paused at Grant Checkpoint",
        "Completed",
        "Safe-Hold Paused",
    ):
        assert label in page.text, label


def test_mira_tables_are_namespaced_for_the_shared_neon_database():
    """Grant shares its Neon DB with the retired standalone Mira app.

    That app already owns unprefixed ``mira_tasks`` / ``mira_task_runs`` /
    ``mira_referrals`` / ``mira_referral_milestones`` tables with a user-based
    shape. Grant must only create and index its own ``grant_mira_*`` tables, or
    ``CREATE INDEX ... (org_id)`` fails at boot and every request 500s.
    """
    import re

    migration = (
        Path(__file__).resolve().parent.parent / "migrations" / "007_mira_v260.sql"
    ).read_text(encoding="utf-8")
    sql_only = "\n".join(
        line for line in migration.splitlines() if not line.lstrip().startswith("--")
    )
    for table in (
        "grant_mira_tasks",
        "grant_mira_task_runs",
        "grant_mira_referral_codes",
        "grant_mira_referrals",
        "grant_mira_referral_milestones",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql_only, table
    assert not re.search(
        r"(?<!grant_)mira_(tasks|task_runs|referrals|referral_codes|referral_milestones)",
        sql_only,
    )


def test_readonly_mira_task_completes_and_stays_auditable(api):
    org = _org("done")
    headers = _bearer(org)
    mira._reset_breakers()

    task = _create_task(api, headers, "Watch the price of a concert ticket")
    assert task["status"] == "queued"
    assert task["status_label"] == "Queued"

    result = _tick(api)
    assert result["claimed"] >= 1

    item = _task_by_id(api, headers, task["id"])
    assert item["status"] == "completed"
    assert item["status_label"] == "Completed"
    assert item["result"]

    page = api.get("/mira", headers=headers)
    assert "Completed" in page.text
    assert "Watch the price of a concert ticket" in page.text


def test_mira_safe_hold_on_timeout_and_malformed_result(api, monkeypatch):
    org = _org("safehold")
    headers = _bearer(org)
    mira._reset_breakers()

    slow = _create_task(api, headers, "Watch a price while I am offline", template="price_watch")

    def boom(_task):
        raise mira.MiraTimeout("probe timed out")

    monkeypatch.setattr(mira, "_external_probe", boom)
    _tick(api)

    item = _task_by_id(api, headers, slow["id"])
    assert item["status"] == "paused_safe_hold"
    assert item["status_label"] == "Safe-Hold Paused"
    assert item["error_code"] == "timeout"
    assert "Safe-Hold Paused" in api.get("/mira", headers=headers).text

    mira._reset_breakers()
    malformed = _create_task(api, headers, "Watch another price", template="price_watch")
    monkeypatch.setattr(mira, "_external_probe", lambda _task: None)
    _tick(api)

    item = _task_by_id(api, headers, malformed["id"])
    assert item["status"] == "paused_safe_hold"
    assert item["error_code"] == "malformed_result"

    mira._reset_breakers()


def test_sensitive_mira_task_pauses_at_grant_checkpoint(api):
    org = _org("checkpoint")
    headers = _bearer(org)
    mira._reset_breakers()

    task = _create_task(api, headers, "Draft a reply to this customer", template="auto_reply")
    _tick(api)

    item = _task_by_id(api, headers, task["id"])
    assert item["status"] == "paused_checkpoint"
    assert item["status_label"] == "Paused at Grant Checkpoint"
    assert item["request_id"].startswith("req_")
    assert item["rewind_receipt_id"].startswith("rwd_")

    page = api.get("/mira", headers=headers).text
    assert "Paused at Grant Checkpoint" in page
    assert item["request_id"] in page
    assert item["rewind_receipt_id"] in page


def test_mira_tick_requires_secret_and_claims_a_bounded_batch(api):
    org = _org("cron")
    headers = _bearer(org)
    mira._reset_breakers()

    for index in range(27):
        _create_task(api, headers, f"Watch price drop number {index}", template="price_watch")

    unauthenticated = api.post("/api/cron/mira-tick")
    assert unauthenticated.status_code == 401

    result = _tick(api)
    assert result["claimed"] == mira.MAX_CLAIM == 25

    queued = [item for item in _activity(api, headers) if item["status"] == "queued"]
    assert len(queued) >= 2

    drained = _tick(api)
    assert drained["claimed"] >= 2
    assert not [item for item in _activity(api, headers) if item["status"] == "queued"]


def test_plans_page_shows_standalone_and_bundled_prices(api):
    page = api.get("/plans")
    assert page.status_code == 200
    text = page.text

    assert "Standalone Grant" in text
    assert "Grant + Mira" in text
    assert "1 Mira starter worker up to 2 hrs/day" in text
    assert "Full Mira suite included free" in text

    for price in ("$0/mo", "$20/mo", "$150/mo", "$4,000/mo"):
        assert price in text, price
    for bundle_price in ("$50/mo", "$180/mo", "$4,050/mo"):
        assert bundle_price in text, bundle_price

    assert "$20 + $30" in text
    assert "$150 + $30" in text
    assert "$4,000 + $50 dedicated fleet" in text


def test_plans_module_exposes_dual_pricing_contract():
    assert plans.TIERS["free"].monthly_usd == 0
    assert plans.TIERS["plus"].monthly_usd == 20
    assert plans.TIERS["pro"].monthly_usd == 150
    assert plans.TIERS["enterprise"].monthly_usd == 4_000

    assert plans.BUNDLES["plus_mira"].monthly_usd == 50
    assert plans.BUNDLES["plus_mira"].base_tier == "plus"
    assert plans.BUNDLES["pro_mira"].monthly_usd == 180
    assert plans.BUNDLES["pro_mira"].base_tier == "pro"
    assert plans.BUNDLES["enterprise_mira_fleet"].monthly_usd == 4_050
    assert plans.BUNDLES["enterprise_mira_fleet"].base_tier == "enterprise"

    assert plans.mira_included("enterprise") is True
    assert plans.mira_included("plus_mira") is True
    assert plans.mira_included("plus") is False
    assert plans.mira_summary("free")["free_trial_seconds_per_day"] == 2 * 60 * 60

    assert plans.referral_rewards() == [
        {"milestone": 20, "tier": "plus", "tier_name": "Plus", "days": 30},
        {"milestone": 50, "tier": "pro", "tier_name": "Pro", "days": 30},
        {"milestone": 100, "tier": "enterprise", "tier_name": "Enterprise", "days": 30},
    ]


def test_checkout_accepts_standalone_and_bundle_slugs(api, monkeypatch):
    monkeypatch.setenv(
        "GRANT_CASHFREE_PLUS_MONTHLY_URL",
        "https://payments-test.cashfree.com/forms/grant-plus-monthly-inr",
    )
    monkeypatch.setenv(
        "GRANT_CASHFREE_PRO_MONTHLY_URL",
        "https://payments-test.cashfree.com/forms/grant-pro-monthly-inr",
    )
    monkeypatch.setenv(
        "GRANT_CASHFREE_PLUS_MIRA_MONTHLY_URL",
        "https://payments-test.cashfree.com/forms/grant-plus-mira-monthly-inr",
    )
    monkeypatch.setenv(
        "GRANT_CASHFREE_PRO_MIRA_MONTHLY_URL",
        "https://payments-test.cashfree.com/forms/grant-pro-mira-monthly-inr",
    )
    org = _workspace(_org("checkout"))

    expected = {
        "plus": "grant-plus-monthly-inr",
        "pro": "grant-pro-monthly-inr",
        "plus_mira": "grant-plus-mira-monthly-inr",
        "pro_mira": "grant-pro-mira-monthly-inr",
        "concierge": "grant-plus-monthly-inr",
    }
    for slug, suffix in expected.items():
        response = api.get(f"/v1/checkout/{slug}?org_id={org}", follow_redirects=False)
        assert response.status_code == 302, slug
        assert response.headers["location"].endswith(suffix), slug

    for slug in ("enterprise", "enterprise_mira_fleet"):
        response = api.get(f"/v1/checkout/{slug}?org_id={org}", follow_redirects=False)
        assert response.status_code == 302
        assert "/pricing#enterprise" in response.headers["location"]

    alias = api.get(f"/checkout/plus_mira?org_id={org}", follow_redirects=False)
    assert alias.status_code == 302
    assert alias.headers["location"].endswith("grant-plus-mira-monthly-inr")

    missing = api.get("/v1/checkout/not-a-plan?org_id=ws_missing", follow_redirects=False)
    assert missing.status_code == 404


def test_billing_normalizes_bundle_slugs_without_changing_core_tier():
    from grant import billing

    def paid(plan: str) -> dict:
        return billing.normalize_event(
            {
                "type": "PAYMENT_LINK_EVENT",
                "data": {
                    "cf_link_id": "cf_bundle_1",
                    "link_id": f"grant_org_bundle_{plan}_monthly",
                    "link_status": "PAID",
                    "link_notes": {"org_id": "org_bundle", "plan": plan, "cycle": "monthly"},
                    "order": {"transaction_id": "txn_bundle", "transaction_status": "SUCCESS"},
                },
            }
        )

    plus = paid("plus_mira")
    assert plus is not None
    assert plus["tier"] == "plus"
    assert plus["bundle"] == "plus_mira"
    assert plus["status"] == "active"

    pro = paid("pro_mira")
    assert pro is not None
    assert pro["tier"] == "pro"
    assert pro["bundle"] == "pro_mira"

    assert billing.core_tier("enterprise_mira_fleet") == "enterprise"
    assert billing.resolve_bundle("enterprise_mira_fleet") == "enterprise_mira_fleet"


def test_referrals_page_and_links_are_native_to_grant(api):
    page = api.get("/referrals")
    assert page.status_code == 200
    for milestone in ("20 verified", "50 verified", "100 verified"):
        assert milestone in page.text, milestone
    assert "Plus free for +30 days" in page.text
    assert "Pro free for +30 days" in page.text
    assert "Enterprise free for +30 days" in page.text

    org = _org("refpage")
    _workspace(org)
    code = referrals.ensure_code(org)

    linked = api.get(f"/r/{code}", follow_redirects=False)
    assert linked.status_code == 303
    assert linked.headers["location"].startswith("/signup?")
    assert code in linked.headers["location"]
    assert linked.cookies.get("grant_ref") == code

    unknown = api.get("/r/ZZZZZZZZ", follow_redirects=False)
    assert unknown.status_code == 404


def test_referral_milestones_unlock_plus_pro_and_enterprise(monkeypatch):
    referrer = _workspace(_org("ref"))
    code = referrals.ensure_code(referrer)
    monkeypatch.setattr(referrals, "_has_real_activity", lambda conn, org: True)

    targets = {20: "plus", 50: "pro", 100: "enterprise"}
    for index in range(1, 101):
        invitee = _org(f"invitee{index}")
        registered = referrals.register_referral(code, invitee)
        assert registered["status"] == "pending"
        verified = referrals.verify_referral(invitee)
        assert verified["ok"] is True
        if index in targets:
            status = referrals.milestone_status(referrer)
            assert index in status["granted"]
            plan = main.get_plan(referrer)
            assert plan["tier"] == targets[index]
            assert plan["status"] == "active"

    status = referrals.milestone_status(referrer)
    assert status["verified"] == 100
    assert status["granted"] == [20, 50, 100]
    assert status["next_milestone"] is None

    history = referrals.reward_history(referrer)
    assert [item["milestone"] for item in history] == [20, 50, 100]
    assert [item["tier"] for item in history] == ["plus", "pro", "enterprise"]
    assert all(item["days"] == 30 for item in history)


def test_referrals_reject_self_and_inactive_invitees(monkeypatch):
    org = _workspace(_org("refguard"))
    code = referrals.ensure_code(org)

    with pytest.raises(referrals.ReferralError):
        referrals.register_referral(code, org)

    monkeypatch.setattr(referrals, "_has_real_activity", lambda conn, owner: False)
    invitee = _org("inactive")
    referrals.register_referral(code, invitee)
    result = referrals.verify_referral(invitee)
    assert result["ok"] is False
    assert result["reason"] == "no_real_activity"

    with pytest.raises(referrals.ReferralError):
        referrals.register_referral("NOTACODE", _org("unknown"))
