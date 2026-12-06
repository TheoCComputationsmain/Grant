"""v2.7.2 organic discovery & paid conversion engine."""
import os
import tempfile
import uuid
import zipfile
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v272_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v272-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v272-ops-test-token")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _create_approved_request(api) -> str:
    created = api.post(
        "/v1/approvals",
        json={
            "agent": "sales-agent",
            "action": "send_proposal",
            "summary": "Send proposal to acme",
            "scope": {"customer": "acme", "amount": 1200},
            "workspace": "acme-sales",
            "ttl_minutes": 30,
        },
    )
    assert created.status_code in (200, 201, 202)
    body = created.json()
    req_id = body.get("id") or body.get("request_id")
    assert req_id
    decided = api.post(f"/approve/{req_id}/decide", data={"decision": "approve"})
    assert decided.status_code in (200, 303)
    return req_id


def test_llms_txt_exposes_core_pillars_and_endpoints(api):
    r = api.get("/llms.txt")
    assert r.status_code == 200
    assert "text/plain" in r.headers.get("content-type", "")
    body = r.text
    for pillar in [
        "Human Approvals",
        "Atomic Escrow",
        "Affect Guardrails",
        "Signed Agent Handoffs & Delegation",
        "Ctrl+Z Rewind",
    ]:
        assert pillar in body
    assert "https://grant.test/api/mcp" in body
    assert "https://grant.test/openapi.json" in body
    assert "claude mcp add --transport http grant-consent" in body


def test_llms_full_txt_exposes_core_pillars_and_endpoints(api):
    r = api.get("/llms-full.txt")
    assert r.status_code == 200
    body = r.text
    for pillar in [
        "Human Approvals",
        "Atomic Escrow",
        "Affect Guardrails",
        "Signed Agent Handoffs & Delegation",
        "Ctrl+Z Rewind",
    ]:
        assert pillar in body
    assert "https://grant.test/api/mcp" in body
    assert "https://grant.test/openapi.json" in body
    assert "/v1/approvals" in body
    assert "/v1/escrow/bundles" in body
    assert "/v1/affect/state" in body
    assert "/v1/handoffs/sign" in body
    assert "/v1/rewind/preview" in body


def test_sitemap_indexes_required_pages(api):
    r = api.get("/sitemap.xml")
    assert r.status_code == 200
    body = r.text
    for path in [
        "/",
        "/try",
        "/mira",
        "/docs",
        "/plans",
        "/referrals",
        "/use-cases/claude-code-approvals",
        "/use-cases/cursor-agent-rewind",
        "/use-cases/crewai-human-in-the-loop",
        "/use-cases/litellm-gateway-consent",
        "/use-cases/multi-agent-escrow",
        "/use-cases/signed-agent-handoffs",
    ]:
        assert f"<loc>https://grant.test{path}</loc>" in body


def test_robots_points_to_sitemap_and_allows_crawl(api):
    r = api.get("/robots.txt")
    assert r.status_code == 200
    body = r.text
    assert "Allow: /" in body
    assert "Sitemap: https://grant.test/sitemap.xml" in body
    assert "Disallow: /v1/" in body


@pytest.mark.parametrize(
    "slug",
    [
        "claude-code-approvals",
        "cursor-agent-rewind",
        "crewai-human-in-the-loop",
        "litellm-gateway-consent",
        "multi-agent-escrow",
        "signed-agent-handoffs",
    ],
)
def test_use_case_pages_have_demo_cta_and_holiday_lock_in(api, slug):
    r = api.get(f"/use-cases/{slug}")
    assert r.status_code == 200
    body = r.text
    assert 'href="/try"' in body
    assert "$8,000/yr Enterprise + Mira" in body
    assert "$500/yr Pro + Mira" in body
    assert "Holiday Founder's Lock-In" in body
    # Each page should mention the relevant core value (at least MCP/OpenAPI)
    assert "/api/mcp" in body


def test_receipt_page_has_viral_install_card_and_referral_progress(api):
    req_id = _create_approved_request(api)
    r = api.get(f"/receipt/{req_id}")
    assert r.status_code == 200
    body = r.text
    assert "Protect Your Own AI Agents in 10 Seconds" in body
    assert "claude mcp add --transport http grant-consent https://grant-approve.vercel.app/api/mcp" in body
    assert "Copy command" in body
    # referral invite / progress markers
    assert "/account#referrals" in body
    assert "0" in body and "100" in body
    # the share block renders progress markers
    assert "20" in body and "50" in body


def test_agensi_skill_zip_has_skill_md_at_root():
    root = Path(__file__).resolve().parents[1]
    zip_path = root / "dist" / "grant-agensi-skill.zip"
    assert zip_path.exists(), f"missing {zip_path}"
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        assert names == ["SKILL.md"]
        # ensure not nested
        assert all("/" not in n and "\\" not in n for n in names)
        content = z.read("SKILL.md").decode("utf-8")
    # frontmatter
    assert content.startswith("---")
    assert "name: grant-consent" in content
    assert "description:" in content
    # strict compliance: no paid tiers / plans / pricing / upgrade links
    lower = content.lower()
    assert "/plans" not in lower
    assert "/pricing" not in lower
    assert "upgrade" not in lower
    assert "paid tier" not in lower
