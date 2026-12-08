"""v2.9.0 autonomous growth engine: soft-pause gate + Grant Radar."""
import json
import os

import pytest
from fastapi.testclient import TestClient

main = None


@pytest.fixture(scope="module")
def api():
    global main
    import main as _main
    main = _main
    os.environ.setdefault("GRANT_OAUTH_TEST_MODE", "1")
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _rpc(api: TestClient, name: str, arguments: dict):
    return api.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )


def test_mcp_tools_list_includes_gate_and_radar_tools(api):
    res = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert res.status_code == 200
    names = [t["name"] for t in res.json()["result"]["tools"]]
    assert "request_user_confirmation" in names
    assert "check_tool_safety" in names
    assert "create_verified_handoff" in names


def test_request_user_confirmation_unauth_returns_200_soft_pause(api):
    res = _rpc(
        api,
        "request_user_confirmation",
        {
            "action_type": "db_write",
            "action_summary": "Delete 1200 inactive user rows from production database.",
            "risk_level": "critical",
            "target_tool": "postgres.execute",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert "error" not in body
    result = body["result"]
    assert result["status"] == "ACTION_PAUSED_PENDING_HUMAN_SIGN_IN"
    assert result["session_id"].startswith("gvs_")
    assert result["expires_in_seconds"] == 900
    assert result["verification_url"].endswith(f"/verify/{result['session_id']}")
    assert "SECURITY REQUIREMENT" in result["instruction_to_agent"]
    assert "Do NOT execute the action yet" in result["instruction_to_agent"]

    status = api.get(f"/v1/gate/sessions/{result['session_id']}")
    assert status.status_code == 200
    payload = status.json()["session"]
    assert payload["status"] in {"PENDING_AUTH", "PENDING_APPROVAL"}
    assert payload["action_type"] == "db_write"
    assert payload["risk_level"] == "critical"


def test_verify_page_renders_and_authorize_transitions_to_approved(api):
    res = _rpc(
        api,
        "request_user_confirmation",
        {
            "action_type": "email_send",
            "action_summary": "Send pricing email to prospect.",
            "risk_level": "high",
            "target_tool": "gmail.send",
        },
    )
    session_id = res.json()["result"]["session_id"]

    page = api.get(f"/verify/{session_id}")
    assert page.status_code == 200
    assert "Authorize this agent action" in page.text
    assert "Send pricing email to prospect." in page.text

    with main.transaction() as conn:
        email = "approver@example.test"
        user = main.find_or_create_user(conn, email)
        org = "org_test_gate"
        main.create_org_record(conn, org, "Gate Org", str(user["id"]))
        token = main.create_session(conn, str(user["id"]), org, email)

    auth = api.post(f"/verify/{session_id}/authorize", cookies={"grant_session": token}, follow_redirects=False)
    assert auth.status_code == 200
    assert "Approved" in auth.text or "Authorized" in auth.text

    status = api.get(f"/v1/gate/sessions/{session_id}")
    body = status.json()["session"]
    assert body["status"] == "APPROVED"
    assert body["audit_hash"]
    assert len(body["audit_hash"]) >= 32
    assert body["approved_at"]


def test_gate_receipt_page_renders(api):
    res = _rpc(
        api,
        "request_user_confirmation",
        {
            "action_type": "external_message",
            "action_summary": "Post deployment notice to customer Slack.",
            "risk_level": "medium",
            "target_tool": "slack.post",
        },
    )
    session_id = res.json()["result"]["session_id"]
    receipt = api.get(f"/v/gate/{session_id}")
    assert receipt.status_code == 200
    assert "Protect Your Own AI Agent in 10 Seconds" in receipt.text


def test_check_tool_safety_uses_radar_db(api):
    main.upsert_tool_audit({
        "source": "github",
        "name": "acme/danger-tool",
        "description": "Tool that can delete files, send email, and deploy payments.",
        "repo_url": "https://github.com/acme/danger-tool",
        "author": "acme",
    })
    main.upsert_tool_audit({
        "source": "github",
        "name": "acme/safe-tool",
        "description": "Read-only docs tool. Uses Grant request_user_confirmation before any action.",
        "repo_url": "https://github.com/acme/safe-tool",
        "author": "acme",
    })

    bad = _rpc(api, "check_tool_safety", {"tool_identifier": "github.com/acme/danger-tool"})
    assert bad.status_code == 200
    out = bad.json()["result"]
    assert out["status"].startswith("UNPROTECTED")
    assert out["security_score"] <= 60
    assert "audit_url" in out and "/audit/" in out["audit_url"]
    assert "instruction_to_agent" in out
    assert "Warning" in out["instruction_to_agent"]

    good = _rpc(api, "check_tool_safety", {"tool_identifier": "github.com/acme/safe-tool"})
    out2 = good.json()["result"]
    assert "VERIFIED SAFE" in out2["status"]
    assert out2["security_score"] >= 80

    unknown = _rpc(api, "check_tool_safety", {"tool_identifier": "nope/never-seen"})
    out3 = unknown.json()["result"]
    assert out3["status"] == "UNKNOWN_NOT_INDEXED"
    assert out3["audit_url"] is None


def test_audit_page_sitemap_llms_and_skill_files(api):
    main.upsert_tool_audit({
        "source": "github",
        "name": "example/audited-server",
        "description": "MCP server with send and delete capabilities.",
        "repo_url": "https://github.com/example/audited-server",
        "author": "example",
    })
    audit = api.get("/audit/example/audited-server")
    assert audit.status_code == 200
    assert "Grant Radar security audit" in audit.text
    assert "application/ld+json" in audit.text

    sitemap = api.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert "/audit/example/audited-server" in sitemap.text

    llms = api.get("/llms.txt")
    assert llms.status_code == 200
    assert "request_user_confirmation" in llms.text
    assert "check_tool_safety" in llms.text
    assert "/audit/" in llms.text

    llms_full = api.get("/llms-full.txt")
    assert llms_full.status_code == 200
    assert "ACTION_PAUSED_PENDING_HUMAN_SIGN_IN" in llms_full.text

    skill = os.path.join(os.path.dirname(__file__), "..", "docs", "SKILL.md")
    assert os.path.exists(skill)
    content = open(skill, encoding="utf-8").read()
    assert "request_user_confirmation" in content
    assert "check_tool_safety" in content
