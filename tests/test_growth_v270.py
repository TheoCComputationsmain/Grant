"""v2.7.0 growth: Serverdex badge, holiday sale, referral unlock, anti-abuse, trial reminders."""
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v270_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v270-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v270-ops-test-token")
os.environ.setdefault("GRANT_CASHFREE_ENTERPRISE_MIRA_HOLIDAY_ANNUAL_URL", "https://payments.cashfree.com/forms/grant-enterprise-mira-holiday-annual")
os.environ.setdefault("GRANT_CASHFREE_PRO_MIRA_HOLIDAY_ANNUAL_URL", "https://payments.cashfree.com/forms/grant-pro-mira-holiday-annual")

import pytest
from fastapi.testclient import TestClient

import main
from grant import anti_abuse, growth, plans, referrals


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _org(prefix: str = "g270") -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def _workspace(org: str) -> str:
    with main.transaction() as conn:
        main.create_org_record(conn, org, "Growth test")
        return org


def test_serverdex_badge_present_on_homepage(api):
    response = api.get("/")
    assert response.status_code == 200
    body = response.text
    assert 'href="https://serverdex.io/server/io-github-theoccomputationsmain-grant-consent?utm_source=badge"' in body
    assert 'src="https://serverdex.io/brand/badge.svg"' in body
    assert 'rel="noopener"' in body
    assert 'loading="lazy"' in body
    assert 'nofollow' not in body.split("serverdex.io/server/io-github-theoccomputationsmain-grant-consent?utm_source=badge")[0][-80:]
    # Holiday banner dollar amounts must render (no $-template mangling).
    assert "$8,000/yr" in body
    assert "$500/yr" in body
    assert "$48,000/yr" in body
    assert "at $8,000 upfront" in body
    # mangled forms: $ was eaten by template substitution
    assert ">,000/yr Enterprise + Mira" not in body
    assert ">/yr Pro + Mira" not in body
    assert "at ,000 upfront" not in body
    assert "(reg. ,000/yr)" not in body
    # no orphaned mangled dollar amounts remain anywhere on homepage
    cleaned = body.replace("$8,000/yr", "").replace("$48,000/yr", "").replace("$8,000 upfront", "")
    assert ",000/yr" not in cleaned
    assert ",000 upfront" not in cleaned


def test_plans_page_shows_holiday_lock_in_and_keeps_regular_prices(api):
    response = api.get("/plans")
    assert response.status_code == 200
    body = response.text
    # Required existing regular price substrings (must remain).
    for needle in [
        "$0/mo", "$20/mo", "$150/mo", "$4,000/mo", "$50/mo", "$180/mo", "$4,050/mo",
        "$20 + $30", "$150 + $30", "$4,000 + $50 dedicated fleet",
    ]:
        assert needle in body, needle
    # Holiday offers.
    assert "Holiday Founder's Lock-In" in body
    assert "Valid through 2026-12-31" in body
    assert "40% Off For Life" in body
    assert "2 Months Free on annual billing" in body
    assert "$8,000 / year" in body
    assert "$500 / year" in body
    assert "Founding 6 Organizations Offer" in body
    assert "reg. $48,000/yr" in body
    assert "reg. $2,160/yr" in body
    # Monthly lock-in prices.
    assert "Plus $12/mo (reg. $20)" in body
    assert "Plus + Mira $30/mo (reg. $50)" in body
    assert "Pro $90/mo (reg. $150)" in body
    assert "Pro + Mira $108/mo (reg. $180)" in body


def test_holiday_checkout_slugs_redirect_and_standard_slugs_still_work(api, monkeypatch):
    org = _workspace(_org("checkout"))
    # Standard slugs still work.
    monkeypatch.setattr(main.cashfree, "monthly_form_url", lambda plan, env=None: "https://payments.cashfree.com/forms/ok")
    for slug in ["plus", "pro", "plus_mira", "pro_mira"]:
        r = api.get(f"/v1/checkout/{slug}?org_id={org}", follow_redirects=False)
        assert r.status_code == 302, (slug, r.text)

    # Holiday annual slugs redirect to configured Cashfree forms.
    r = api.get(f"/v1/checkout/enterprise_mira_holiday_annual?org_id={org}", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "https://payments.cashfree.com/forms/grant-enterprise-mira-holiday-annual"

    r = api.get(f"/v1/checkout/pro_mira_holiday_annual?org_id={org}", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "https://payments.cashfree.com/forms/grant-pro-mira-holiday-annual"

    # Holiday monthly slug uses API link creation when no form URL is configured.
    monkeypatch.setattr(
        main.cashfree,
        "create_payment_link",
        lambda plan, cycle, org_id, **kw: {"link_url": "https://payments.cashfree.com/links/holiday-monthly", "link_id": "lnk_test", "cf_link_id": "cf", "request_id": "r", "mode": "sandbox"},
    )
    r = api.get(f"/v1/checkout/plus_holiday_monthly?org_id={org}", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "https://payments.cashfree.com/links/holiday-monthly"


def test_holiday_cashfree_price_mapping():
    assert main.cashfree.price_for("plus_holiday_monthly", "monthly", "USD") == 12.0
    assert main.cashfree.price_for("plus_mira_holiday_monthly", "monthly", "USD") == 30.0
    assert main.cashfree.price_for("pro_holiday_monthly", "monthly", "USD") == 90.0
    assert main.cashfree.price_for("pro_mira_holiday_monthly", "monthly", "USD") == 108.0
    assert main.cashfree.price_for("pro_mira_holiday_annual", "annual", "USD") == 500.0
    assert main.cashfree.price_for("enterprise_mira_holiday_annual", "annual", "USD") == 8000.0
    assert main.cashfree.price_for("enterprise_mira_referral_annual", "annual", "USD") == 150.0


def _mark_verified_referral(referrer: str, invitee: str, *, device: str = "") -> dict:
    with main.transaction() as conn:
        main.create_org_record(conn, invitee, "Invitee")
    referrals.register_referral(referrals.ensure_code(referrer), invitee, device_hash=device or f"dev-{invitee}")
    with main.transaction() as conn:
        conn.execute(
            "INSERT INTO grant_mira_tasks (id, org_id, template, title, status, summary, params_json, result_summary, error_code, request_id, rewind_receipt_id, attempts, due_at, created_at, updated_at) "
            "VALUES (?, ?, 'daily_report', 't', 'completed', '', '{}', 'ok', '', '', '', 1, ?, ?, ?)",
            ("task_" + uuid.uuid4().hex[:10], invitee, main.iso(), main.iso(), main.iso()),
        )
    return referrals.verify_referral(invitee, device_hash=device or f"dev-{invitee}")


def test_referral_100_unlock_is_server_gated_and_progress_visible(api):
    referrer = _workspace(_org("ref"))
    # Not eligible yet.
    blocked = api.get(f"/v1/checkout/enterprise_mira_referral_annual?org_id={referrer}", follow_redirects=False)
    assert blocked.status_code == 303
    assert "/account?" in blocked.headers["location"]
    assert "unlock=locked" in blocked.headers["location"]

    # Create 100 verified referrals.
    for i in range(100):
        _mark_verified_referral(referrer, _workspace(_org(f"i{i}")), device=f"device-{i}")

    status = referrals.milestone_status(referrer)
    assert status["verified"] == 100
    assert status["annual_unlock_eligible"] is True

    # Eligible now: checkout is gated open.
    ok = api.get(f"/v1/checkout/enterprise_mira_referral_annual?org_id={referrer}", follow_redirects=False)
    # No form URL configured for referral slug in env; our code falls back to API link creation which will fail without creds.
    # That should redirect to plans?checkout=unavailable, which still proves the gate passed (not locked to account).
    assert ok.status_code in {302, 303}
    assert "unlock=locked" not in ok.headers.get("location", "")

    # Progress block appears on account/mira/receipt.
    account = api.get("/account", headers={"Authorization": f"Bearer {_seed_key(referrer)}"})
    assert account.status_code == 200
    for needle in ["0 → 20 → 50 → 100", f"/r/{status['code']}", "100 verified referrals", "$150 / year"]:
        assert needle in account.text, needle

    mira_page = api.get("/mira", headers={"Authorization": f"Bearer {_seed_key(referrer)}"})
    assert mira_page.status_code == 200
    assert f"/r/{status['code']}" in mira_page.text


def _seed_key(org: str) -> str:
    with main.transaction() as conn:
        _, raw = main.mint_api_key(conn, org, f"user_{org}", "test")
        return raw


def test_receipt_page_contains_referral_invite_block(api):
    org = _workspace(_org("receipt"))
    with main.transaction() as conn:
        conn.execute(
            "INSERT INTO requests (id, token, workspace, agent, action, summary, scope_json, scope_hash, requester, callback_url, channel, gateway_hash, created_at, expires_at, status, decision, decision_at, policy) "
            "VALUES (?, ?, ?, 'agent', 'refund', 'summary', '{}', 'scopehash', '', '', 'browser_popup', '', ?, ?, 'approved', 'approved', ?, NULL)",
            ("req_v270_receipt", "tok_v270_receipt", org, main.iso(), main.iso_plus(30), main.iso()),
        )
    response = api.get("/receipt/req_v270_receipt")
    assert response.status_code == 200
    assert ("Invite a friend to Grant" in response.text) or ("/account#referrals" in response.text) or ("/r/" in response.text)


def test_anti_abuse_blocks_disposable_and_duplicate_trial_claims():
    assert anti_abuse.is_disposable_email("person@mailinator.com") is True
    assert anti_abuse.is_disposable_email("person@gmail.com") is False
    assert anti_abuse.canonical_email_hash("Person+promo@gmail.com") == anti_abuse.canonical_email_hash("person@gmail.com")

    email = f"real_{uuid.uuid4().hex[:8]}@example.com"
    org1 = _workspace(_org("a1"))
    hashes = anti_abuse.ensure_trial_eligibility(email=email, device_fingerprint="device-1", org_id=org1)
    assert hashes["email_hash"]
    assert hashes["device_hash"]  # stored
    # Same person (canonicalized email) is blocked.
    with pytest.raises(anti_abuse.AbuseBlocked):
        anti_abuse.ensure_trial_eligibility(email=email.upper(), device_fingerprint="device-2", org_id=_workspace(_org("a2")))
    # Plus-tag variant is blocked (same canonical email).
    with pytest.raises(anti_abuse.AbuseBlocked):
        local, domain = email.split("@", 1)
        anti_abuse.ensure_trial_eligibility(email=f"{local}+tag@{domain}", device_fingerprint="device-3", org_id=_workspace(_org("a2b")))
    # Different real email is allowed (device hash stored but not a sole hard block).
    other = f"other_{uuid.uuid4().hex[:6]}@example.com"
    other_hashes = anti_abuse.ensure_trial_eligibility(email=other, device_fingerprint="device-1", org_id=_workspace(_org("a3")))
    assert other_hashes["email_hash"] != hashes["email_hash"]


def test_trial_reminder_dedup_and_window(api, monkeypatch):
    # Eligible trial ending 2026-12-14.
    org = _workspace(_org("trial"))
    with main.transaction() as conn:
        conn.execute(
            "INSERT INTO plans (org_id, tier, status, trial_tier, trial_ends_at, plan_expires_at, quota_reset_at, checkout_id, customer_ref, created_at, updated_at) "
            "VALUES (?, 'free', 'trial', 'pro', '2026-12-14T00:00:00Z', '', '', '', '', ?, ?)",
            (org, main.iso(), main.iso()),
        )
        conn.execute(
            "INSERT OR REPLACE INTO billing_contacts (org_id, email, updated_at) VALUES (?, ?, ?)",
            (org, f"{org}@example.com", main.iso()),
        )

    sent = []

    def fake_send(to, env=None):
        sent.append(to)
        return "console"

    monkeypatch.setattr(growth.emailer, "send_trial_reminder", fake_send)

    before = growth.run_trial_reminders(now=datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc), send=True)
    assert before["skipped_reason"] == "outside_window"
    assert sent == []

    first = growth.run_trial_reminders(now=datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc), send=True)
    assert first["eligible"] == 1
    assert first["sent"] == 1
    assert len(sent) == 1

    second = growth.run_trial_reminders(now=datetime(2026, 12, 8, 10, 0, tzinfo=timezone.utc), send=True)
    assert second["duplicate"] == 1
    assert second["sent"] == 0
    assert len(sent) == 1

    # Account banner appears in-window for that trial.
    monkeypatch.setattr(main, "iso", lambda: "2026-12-09T12:00:00Z")
    page = api.get("/account", headers={"Authorization": f"Bearer {_seed_key(org)}"})
    assert page.status_code == 200
    assert "Your 14-day trial ends December 14" in page.text
    assert "Refer a friend" in page.text
