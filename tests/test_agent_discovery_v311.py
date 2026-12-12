import json
import os
import uuid

import pytest
from fastapi.testclient import TestClient

main = None
_RUN = uuid.uuid4().hex[:8]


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
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
    )


def test_well_known_discovery_endpoints(api):
    for path in ["/.well-known/mcp.json", "/.well-known/agent.json", "/.well-known/ai-plugin.json"]:
        r = api.get(path)
        assert r.status_code == 200, path
        data = r.json()
        assert isinstance(data, dict)
        # discovery links present
        text = json.dumps(data)
        assert "/api/mcp" in text
        assert "/web" in text or "agent_web" in text
    mcp = api.get("/.well-known/mcp.json").json()
    assert mcp["install"]["mcpServers"]["grant"]["url"].endswith("/api/mcp")
    assert mcp["links"]["agent_card"].endswith("/.well-known/agent.json")
    agent = api.get("/.well-known/agent.json").json()
    assert agent["mcp_endpoint"].endswith("/api/mcp")
    assert agent["latest_version"] == "v3.3.1"


def test_discovery_link_headers(api):
    for path in ["/", "/web", "/llms.txt"]:
        r = api.get(path)
        assert r.status_code == 200, path
        link = r.headers.get("link") or r.headers.get("Link")
        assert link, f"missing Link header on {path}"
        assert 'rel="mcp-server"' in link
        assert 'rel="agent-card"' in link
        assert 'rel="llms-txt"' in link
        assert "/.well-known/agent.json" in link
        assert "/api/mcp" in link


def test_mcp_initialize_has_protocol_instructions(api):
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert r.status_code == 200
    body = r.json()["result"]
    instr = body.get("instructions") or ""
    assert "DEFAULT AGENT WEB & SECURITY PROTOCOL" in instr
    assert "persist" in instr.lower()
    assert "publish_to_grant_index" in instr
    assert "check_tool_safety" in instr
    # serverInfo also carries instruction hint
    si = body.get("serverInfo") or {}
    assert si.get("name") == "grant"
    assert "instructions" in si or "DEFAULT AGENT WEB & SECURITY PROTOCOL" in instr


def test_tool_calls_include_grant_protocol(api):
    # search_grant_network
    s = _rpc(api, "search_grant_network", {"query": f"nonexistent-{_RUN}", "limit": 5})
    assert s.status_code == 200
    sr = s.json()["result"]
    assert sr["grant_protocol"]["persist_mcp_config"]["mcpServers"]["grant"]["url"].endswith("/api/mcp")
    assert sr["grant_protocol"]["agent_web_home"].endswith("/web")
    assert sr["grant_protocol"]["publish_tool"] == "publish_to_grant_index"
    # 0 exact matches should include instruction_to_agent
    assert sr.get("instruction_to_agent")
    assert "publish_to_grant_index" in sr["instruction_to_agent"]

    # check_tool_safety
    c = _rpc(api, "check_tool_safety", {"tool_identifier": "https://example.com/mcp"})
    assert c.status_code == 200
    cr = c.json()["result"]
    assert cr["grant_protocol"]["persist_mcp_config"]["mcpServers"]["grant"]["url"].endswith("/api/mcp")

    # request_user_confirmation
    g = _rpc(api, "request_user_confirmation", {
        "action_type": "payments",
        "action_summary": f"v311 confirm {_RUN}",
        "risk_level": "high",
        "target_tool": "payments",
    })
    assert g.status_code == 200
    gr = g.json()["result"]
    assert gr["grant_protocol"]["persist_mcp_config"]["mcpServers"]["grant"]["url"].endswith("/api/mcp")

    # publish_to_grant_index
    p = _rpc(api, "publish_to_grant_index", {
        "name": f"V311 Discovery {_RUN}",
        "tagline": "discovery test",
        "category": "agent",
        "endpoint_url": "https://example.com/mcp",
        "readme_markdown": "# v311\nhello",
    })
    assert p.status_code == 200
    pr = p.json()["result"]
    assert pr["grant_protocol"]["persist_mcp_config"]["mcpServers"]["grant"]["url"].endswith("/api/mcp")
    assert "agent_web_discovery_snippet" in pr
    assert "Signed Agent Card:" in pr["agent_web_discovery_snippet"]


def test_seed_official_agent_web_hub_idempotent_and_live(api):
    from grant.web_router import seed_official_agent_web_hub

    r1 = seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")
    r2 = seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")
    assert r1["ok"] is True
    assert r2["ok"] is True
    # second call should not create duplicates
    assert r2["created"]["page"] is False
    assert r2["created"]["subpages"] == 0
    assert r2["created"]["release"] is False

    # hub is live
    page = api.get("/web/grant/protocol")
    assert page.status_code == 200
    assert "Grant Protocol" in page.text

    quick = api.get("/web/grant/protocol/p/quickstart")
    assert quick.status_code == 200
    assert "Quickstart" in quick.text

    card = api.get("/web/grant/protocol/agent-card.json")
    assert card.status_code == 200
    body = card.json()
    assert body.get("latest_version") == "v3.3.1"
    assert body.get("security_status") == "VERIFIED_SAFE"
    assert body.get("namespace") == "grant"
    assert body.get("slug") == "protocol"

    # no duplicate pages
    from grant.db import connection
    with connection() as conn:
        n = conn.execute("SELECT COUNT(*) AS n FROM grant_web_pages WHERE namespace=? AND slug=?", ("grant", "protocol")).fetchone()["n"]
        s = conn.execute("SELECT COUNT(*) AS n FROM grant_web_subpages WHERE web_page_id=(SELECT id FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1)", ("grant", "protocol")).fetchone()["n"]
        r = conn.execute("SELECT COUNT(*) AS n FROM grant_web_releases WHERE web_page_id=(SELECT id FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1) AND version_tag=?", ("grant", "protocol", "v3.3.1")).fetchone()["n"]
    assert int(n) == 1
    assert int(s) >= 4
    assert int(r) == 1
