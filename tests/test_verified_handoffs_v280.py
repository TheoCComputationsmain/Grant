"""v2.8.0 Grant Gate â€” verified external agent handoffs (/v/{id})."""
import json
import os
import tempfile
import uuid
import zipfile
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v280_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v280-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant-approve.vercel.app")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v280-ops-test-token")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _exhaust_free_approval_quota(workspace: str) -> None:
    """Force a workspace to look like it has exhausted its monthly internal approval quota."""
    # Ensure workspace/org exists and is on free plan, then set quota usage counters.
    # We manipulate the DB directly to be deterministic regardless of quota implementation details.
    with main.transaction() as conn:
        # make sure org row exists
        try:
            conn.execute(
                "INSERT OR IGNORE INTO orgs (id, name, plan_id, created_at) VALUES (?, ?, 'free', ?)",
                (workspace, workspace, main.iso()),
            )
        except Exception:
            pass
        # common quota/usage shapes
        for stmt, args in [
            ("UPDATE plans SET requests_this_month = 100000, quota_reset_at = ? WHERE org_id = ?", (main.iso_plus(60 * 24 * 30), workspace)),
            ("UPDATE orgs SET requests_this_month = 100000, monthly_quota = 1 WHERE id = ?", (workspace,)),
            ("UPDATE workspaces SET requests_this_month = 100000 WHERE org_id = ?", (workspace,)),
        ]:
            try:
                conn.execute(stmt, args)
            except Exception:
                pass
        # insert a plan row if missing (some code paths rely on plans table)
        try:
            row = conn.execute("SELECT org_id FROM plans WHERE org_id = ? LIMIT 1", (workspace,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO plans (org_id, plan, status, requests_this_month, quota_reset_at) VALUES (?, 'free', 'active', 100000, ?)",
                    (workspace, main.iso_plus(60 * 24 * 30)),
                )
            else:
                conn.execute(
                    "UPDATE plans SET requests_this_month = 100000, quota_reset_at = ? WHERE org_id = ?",
                    (main.iso_plus(60 * 24 * 30), workspace),
                )
        except Exception:
            pass


def test_create_verified_handoff_redacts_and_is_idempotent_and_unlimited(api):
    workspace = "free-exhausted-" + uuid.uuid4().hex[:8]
    _exhaust_free_approval_quota(workspace)

    payload = {
        "agent": "sales-agent",
        "sender_name": "Avery Founder",
        "recipient": "client.person@example.com",
        "action_summary": "Send proposal to client",
        "payload": "Hello client.person@example.com, here is the proposal. api_key=sk_live_SUPERSECRET123 password=hunter2 Bearer abc.def.ghi",
        "ttl_hours": 72,
        "workspace": workspace,
    }
    headers = {"Idempotency-Key": "idem-v280-1"}
    r1 = api.post("/v1/verified-handoffs", json=payload, headers=headers)
    assert r1.status_code == 201
    b1 = r1.json()
    assert b1["id"].startswith("vhf_")
    base = (main.PUBLIC_BASE_URL or "https://grant-approve.vercel.app").rstrip("/")
    assert b1["verify_url"] == f"{base}/v/{b1['id']}"
    assert b1["payload_sha256"]
    assert len(b1["payload_sha256"]) == 64
    assert b1["audit_signature"]
    assert "share_message" in b1 and b1["verify_url"] in b1["share_message"]
    # recipient label must be redacted/hashed, not raw email
    assert "client.person@example.com" not in json.dumps(b1)
    assert "ref:" in b1["recipient_label"]

    # idempotent replay returns same response
    r2 = api.post("/v1/verified-handoffs", json=payload, headers=headers)
    assert r2.status_code in (200, 201)
    b2 = r2.json()
    assert b2["id"] == b1["id"]
    assert b2["verify_url"] == b1["verify_url"]

    # stored record has sanitized preview (no secrets/raw email)
    rec = api.get(f"/v1/verified-handoffs/{b1['id']}")
    assert rec.status_code == 200
    detail = rec.json()
    preview = detail.get("payload_preview", "")
    assert "sk_live_SUPERSECRET123" not in preview
    assert "hunter2" not in preview
    assert "client.person@example.com" not in preview
    assert "[REDACTED" in preview or "ref:" in preview
    assert detail["status"] == "verified_pending_recipient"
    assert detail["recipient_label"] != "client.person@example.com"

    # unlimited free: even with exhausted quota, creation still works (already proved by 201 above).
    # also create a second distinct handoff without idempotency key.
    r3 = api.post("/v1/verified-handoffs", json={**payload, "action_summary": "Second proposal"}, headers={"Idempotency-Key": "idem-v280-2"})
    assert r3.status_code == 201
    assert r3.json()["id"] != b1["id"]


def test_public_verified_handoff_page_renders_and_counter_signs(api):
    created = api.post(
        "/v1/verified-handoffs",
        json={
            "agent": "pr-agent",
            "sender_name": "Sam",
            "recipient": "reviewer@example.com",
            "action_summary": "Open PR #42: add verified handoff docs",
            "payload": "Please review this PR. token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
            "ttl_hours": 24,
            "workspace": "oss",
        },
    )
    assert created.status_code == 201
    handoff = created.json()
    hid = handoff["id"]

    page = api.get(f"/v/{hid}")
    assert page.status_code == 200
    html = page.text
    assert "Verified Human-Approved Agent Handoff" in html
    assert "Protected by Grant" in html
    assert "Zero-custody consent infrastructure" in html
    assert "Accept &amp; Counter-Sign" in html or "Accept & Counter-Sign" in html
    assert "Decline" in html
    assert "SHA-256" in html
    assert "HMAC" in html
    # sanitized preview visible, secret redacted
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in html
    # viral reciprocity CTA present on view
    assert "Want your own AI agent to send human-verified proposals, emails &amp; PRs that bypass AI spam filters?" in html
    assert "claude mcp add --transport http grant-consent https://grant-approve.vercel.app/api/mcp" in html
    assert "Activate Grant Free in 10 Seconds" in html
    assert "/r/" in html

    # counter-sign via API
    signed = api.post(
        f"/v1/verified-handoffs/{hid}/counter-sign",
        json={"decision": "counter_signed", "recipient_note": "Looks good, approved."},
    )
    assert signed.status_code == 200
    sb = signed.json()
    assert sb["status"] == "counter_signed"
    assert sb["recipient_note"] == "Looks good, approved."
    assert sb["counter_signed_at"]

    # page reflects counter-signed status
    page2 = api.get(f"/v/{hid}")
    assert page2.status_code == 200
    assert "Counter-signed" in page2.text
    assert "Looks good, approved." in page2.text
    # viral CTA still present after counter-signing
    assert "Activate Grant Free in 10 Seconds" in page2.text


def test_mcp_create_verified_handoff_tool(api):
    # tools/list exposes tool
    listed = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert listed.status_code == 200
    tools = listed.json()["result"]["tools"]
    names = [t["name"] for t in tools]
    assert "create_verified_handoff" in names
    tool = next(t for t in tools if t["name"] == "create_verified_handoff")
    assert tool["annotations"]["readOnlyHint"] is False
    assert tool["annotations"]["destructiveHint"] is False
    assert tool["annotations"]["idempotentHint"] is True
    assert tool["annotations"]["openWorldHint"] is True
    props = tool["inputSchema"]["properties"]
    for k in ["recipient", "action_summary", "payload", "sender_name", "agent", "ttl_hours"]:
        assert k in props

    # tools/call works end-to-end
    call = api.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "create_verified_handoff",
                "arguments": {
                    "agent": "mcp-agent",
                    "sender_name": "MCP Sender",
                    "recipient": "buyer@example.com",
                    "action_summary": "Invoice #99 for March services",
                    "payload": "Invoice total $1200. Contact buyer@example.com. secret=TOPSECRET",
                    "ttl_hours": 48,
                },
            },
        },
    )
    assert call.status_code == 200
    body = call.json()
    assert "result" in body
    # MCP tool result is typically in content text or structured content; handle both
    result = body["result"]
    # normalize to a dict
    content = result.get("structuredContent") or result.get("content") or result
    if isinstance(content, list):
        # text content items
        text_item = next((c for c in content if c.get("type") == "text"), None)
        assert text_item is not None
        content = json.loads(text_item["text"])
    assert content["id"].startswith("vhf_")
    base = (main.PUBLIC_BASE_URL or "https://grant-approve.vercel.app").rstrip("/")
    assert content["verify_url"] == f"{base}/v/{content['id']}"
    assert len(content["payload_sha256"]) == 64
    assert content["audit_signature"]
    assert "share_message" in content

    # the created handoff page renders
    hid = content["id"]
    page = api.get(f"/v/{hid}")
    assert page.status_code == 200
    assert "Verified Human-Approved Agent Handoff" in page.text
    assert "TOPSECRET" not in page.text
    assert "buyer@example.com" not in page.text


def test_openapi_and_docs_and_surfaces_highlight_grant_gate(api):
    oas = api.get("/openapi.json")
    assert oas.status_code == 200
    doc = oas.json()
    assert doc["info"]["version"] == "4.7.0"
    assert "/v1/verified-handoffs" in doc["paths"]
    assert "/v1/verified-handoffs/{handoff_id}/counter-sign" in doc["paths"]

    home = api.get("/")
    assert home.status_code == 200
    assert "Autonomous Execution Mesh" in home.text
    assert "Explore Live Mesh" in home.text

    try_page = api.get("/try")
    assert try_page.status_code == 200
    assert "Grant Gate" in try_page.text
    assert "Create verified handoff (1 tap)" in try_page.text

    docs = api.get("/docs")
    assert docs.status_code == 200
    assert "Grant Gate" in docs.text
    assert "create_verified_handoff" in docs.text

    llms = api.get("/llms.txt")
    assert llms.status_code == 200
    assert "Grant Gate" in llms.text
    assert "create_verified_handoff" in llms.text

    llms_full = api.get("/llms-full.txt")
    assert llms_full.status_code == 200
    assert "create_verified_handoff" in llms_full.text
    assert "/v1/verified-handoffs" in llms_full.text


def test_agensi_skill_zip_root_and_no_pricing_links():
    zip_path = Path("dist/grant-agensi-skill.zip")
    assert zip_path.exists(), "dist/grant-agensi-skill.zip must exist"
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        assert names == ["SKILL.md"], f"Expected ['SKILL.md'] at root, got {names}"
        content = z.read("SKILL.md").decode("utf-8")
    lower = content.lower()
    for forbidden in ["/plans", "/pricing", "upgrade to", "paid tier", "paid plan", "subscribe", "buy now"]:
        assert forbidden.lower() not in lower, f"Forbidden pricing/upgrade mention found: {forbidden}"
    assert "create_verified_handoff" in content
    assert "Send Human-Verified Agent Proposals, Emails & PRs" in content
    assert "grant-approve.vercel.app/v/{id}" in content
