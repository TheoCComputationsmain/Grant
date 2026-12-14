import os
import tempfile
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / "grant_web_founder_v321_test.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "founder-v321-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_APPROVAL_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v321-ops-token-not-for-production")

import pytest
from fastapi.testclient import TestClient

import main
from grant.founder_console import dashboard_snapshot, record_visit_event, record_publish_event


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def test_well_known_agent_card_json_alias(api):
    r = api.get("/.well-known/agent-card.json")
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == "*"
    body = r.json()
    assert body.get("name") == "Grant Execution Mesh"
    assert body.get("schema") == "grant.agent-card.v1"
    assert body.get("mcp_endpoint") == "https://grant.test/api/mcp"
    assert body.get("mesh_index") == "https://grant.test/v1/fn"
    # alias should match agent.json
    r2 = api.get("/.well-known/agent.json")
    assert r2.status_code == 200
    assert r2.json().get("mcp_endpoint") == body.get("mcp_endpoint")
    assert r2.json().get("mesh_index") == body.get("mesh_index")


def test_founder_console_auth_valid_invalid_and_logout(api):
    # unauthenticated GET shows login
    r = api.get("/web/founder")
    assert r.status_code == 200
    assert "Founder Console" in r.text
    assert "Passphrase" in r.text
    assert "Private Grant analytics" in r.text

    # invalid creds
    bad = api.post("/web/founder/login", data={"name": "Pranav", "passphrase": "wrong"})
    assert bad.status_code == 401
    assert "Invalid credentials" in bad.text

    # valid creds
    ok = api.post("/web/founder/login", data={"name": "Pranav", "passphrase": "I Have my Balls locked in"}, follow_redirects=False)
    assert ok.status_code == 303
    assert ok.headers.get("location") == "/web/founder"
    set_cookie = ok.headers.get("set-cookie", "")
    assert "grant_founder_session=" in set_cookie
    assert "HttpOnly" in set_cookie

    # authenticated dashboard
    dash = api.get("/web/founder")
    assert dash.status_code == 200
    assert "AI Agents Visiting Today" in dash.text
    assert "Daily Traffic Breakdown" in dash.text
    assert "Who Is Uploading" in dash.text
    assert "Log out" in dash.text

    # logout
    out = api.post("/web/founder/logout", follow_redirects=False)
    assert out.status_code == 303
    assert "grant_founder_session=" in (out.headers.get("set-cookie") or "")


def test_founder_visit_and_publish_tracking(api):
    # agent visit via AI UA + agent-card endpoint
    r = api.get("/.well-known/agent-card.json", headers={"user-agent": "GPTBot/1.0"})
    assert r.status_code == 200

    # json search/list visit counted as agent/search
    s = api.get("/web/search?q=grant&format=json", headers={"user-agent": "python-httpx/0.27"})
    assert s.status_code == 200

    # publish event
    record_publish_event()

    snap = dashboard_snapshot()
    kpis = snap.get("kpis") or {}
    assert int(kpis.get("agent_visits_today") or 0) >= 1
    assert int(kpis.get("agent_visits_all_time") or 0) >= 1
    assert int(kpis.get("agent_searches_today") or 0) >= 1
    # publish increments daily stat
    totals = snap.get("totals") or {}
    assert int(totals.get("new_publishes") or 0) >= 1

    # dashboard renders tracked numbers
    ok = api.post("/web/founder/login", data={"name": "Pranav", "passphrase": "I Have my Balls locked in"}, follow_redirects=False)
    assert ok.status_code == 303
    dash = api.get("/web/founder")
    assert dash.status_code == 200
    assert "AI Agents Visiting All-Time" in dash.text
    assert "New Publishes" in dash.text or "Daily Traffic Breakdown" in dash.text
