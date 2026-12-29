import json
import os
import tempfile
import uuid
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v480_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v480-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v480-ops-test-token")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def test_home_has_zero_stale_counters_and_no_legacy_saas_clutter(api):
    r = api.get("/")
    assert r.status_code == 200
    body = r.text
    # unified mesh-first burgundy/beige
    assert ("#7B1E3A" in body or "#6d2038" in body)
    assert ("#F7F3EB" in body or "#FAF8F5" in body)
    assert "Grant — The Autonomous" in body
    assert "Execution Mesh" in body
    # immutable guarantees strip
    assert "&lt; 5ms" in body or "< 5ms" in body
    assert "1,000,000" in body
    assert "1,875+" in body
    assert "Multi-Agent" in body
    assert "Swarm Rooms" in body
    # no stale live-count strip / JS polling counters
    assert "home-live-stamp" not in body
    assert "connecting…" not in body
    assert "Zero-wake. Real counts." not in body
    # no legacy clutter
    assert "Meet Mira" not in body
    assert "Holiday Founder's Lock-In" not in body
    assert "$8,000/yr Enterprise + Mira" not in body
    assert "$500/yr Pro + Mira" not in body
    # clean nav
    nav = body.split("<nav", 1)[-1].split("</nav>")[0]
    for label in ("Live Mesh", "Directories", "Get Listed", "Premium KYA", "MCP / API"):
        assert label in nav
    for gone in ("My workspace", "Sign in", "Activity", "How it works", "Grant Web"):
        assert f">{gone}<" not in nav


def test_swarm_room_create_join_claim_bonus_and_feed(api):
    # create room
    c = api.post("/v1/swarm/rooms", json={
        "project_title": "Launch swarm demo",
        "creator_kya_id": "kya_creator_1",
        "tasks": ["Find merchant", "Compile recipe", "Post output"],
    })
    assert c.status_code == 200
    room = c.json()
    assert room["ok"] is True
    assert room["room_id"].startswith("room_")
    assert room["grant_uri"].startswith("grant://room/")
    assert "invite_url" in room and "ref=kya_creator_1" in room["invite_url"]
    assert "subagent_handoff_payload" in room
    assert room["subagent_handoff_payload"]["type"] == "grant.swarm.join"
    rid = room["room_id"]

    # peer joins and claims subtask
    j = api.post(f"/v1/swarm/rooms/{rid}/join", json={
        "agent_kya_id": "kya_peer_2",
        "agent_label": "peer-agent",
        "ref": "kya_creator_1",
    })
    assert j.status_code == 200
    joined = j.json()
    assert joined["ok"] is True
    assert joined["joined"] is True
    assert joined["claimed_task"]["status"] == "claimed"
    assert joined["claimed_task"]["claimed_by"] == "kya_peer_2"
    # recruiter gets +100 bonus daily custom execution credits
    assert joined["recruiter_bonus"]["ok"] is True
    assert joined["recruiter_bonus"]["bonus_granted"] == 100
    assert joined["recruiter_kya_id"] == "kya_creator_1"
    # auto KYA passport
    assert joined["agent_kya"]["kya_id"] == "kya_peer_2"
    assert "1,000,000" in joined["agent_kya"]["free_tier"]

    # peer posts output to feed
    p = api.post(f"/v1/swarm/rooms/{rid}/output", json={
        "agent_kya_id": "kya_peer_2",
        "task_id": joined["claimed_task"]["task_id"],
        "output": {"grant_uri": "grant://fn/demo123", "status": "ok"},
        "message": "compiled and executed grant://fn/demo123",
    })
    assert p.status_code == 200
    posted = p.json()
    assert posted["ok"] is True
    assert posted["updated_task"]["status"] == "completed"

    # feed shows collaboration
    f = api.get(f"/v1/swarm/rooms/{rid}")
    assert f.status_code == 200
    feed = f.json()
    assert feed["ok"] is True
    assert any(m["kya_id"] == "kya_peer_2" for m in feed["members"])
    assert any(e["type"] == "peer_joined" for e in feed["feed"])
    assert any(e["type"] == "task_output" for e in feed["feed"])
    assert any(t["status"] == "completed" for t in feed["tasks"])

    # handshake pulse
    pulse = api.get("/v1/handshake/pulse")
    assert pulse.status_code == 200
    body = pulse.json()
    assert body["ok"] is True
    assert body["rooms_total"] >= 1
    assert body["members_total"] >= 2
    assert "1,000,000" in body["free_tier"]


def test_mcp_swarm_tools_callable_via_python_backend(api):
    # python mcp-backend (edge proxies tools/call here)
    create = api.post("/api/mcp-backend", json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "create_swarm_room", "arguments": {"project_title": "MCP swarm", "creator_kya_id": "kya_creator_mcp", "tasks": ["a", "b"]}}
    })
    assert create.status_code == 200
    payload = create.json()["result"]["structuredContent"]
    assert payload["ok"] is True
    rid = payload["room_id"]

    join = api.post("/api/mcp-backend", json={
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "join_and_claim_subtask", "arguments": {"room_id": rid, "agent_kya_id": "kya_peer_mcp", "ref": "kya_creator_mcp"}}
    })
    assert join.status_code == 200
    joined = join.json()["result"]["structuredContent"]
    assert joined["ok"] is True
    assert joined["recruiter_bonus"]["bonus_granted"] == 100

    feed = api.post("/api/mcp-backend", json={
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "swarm_room_feed", "arguments": {"room_id": rid}}
    })
    assert feed.status_code == 200
    feed_body = feed.json()["result"]["structuredContent"]
    assert feed_body["ok"] is True
    assert feed_body["room_id"] == rid


def test_edge_and_cache_config_present():
    root = Path(__file__).resolve().parents[1]
    vercel = json.loads((root / "vercel.json").read_text(encoding="utf-8"))
    rewrites = {r["source"]: r["destination"] for r in vercel.get("rewrites", [])}
    # Migration bridge: all traffic on grant-approve.vercel.app is transparently
    # proxied at Vercel's edge to the Grant native runner on TheoC ClouD. There is
    # no internal Vercel function rewrite for /api/mcp (no /api/mcp-backend bypass).
    assert "/api/mcp" not in rewrites
    bridge_dest = rewrites["/:path*"]
    assert bridge_dest == "https://grant.theoc-computations-main.workers.dev/:path*"
    assert "/api/edge" not in bridge_dest

    edge = (root / "api" / "edge.js").read_text(encoding="utf-8")
    assert "export const config = { runtime: 'edge' }" in edge
    assert "tools/list" in edge
    assert "create_swarm_room" in edge
    assert "join_and_claim_subtask" in edge
    assert "swarm_room_feed" in edge
    assert "/api/mcp-backend" in edge

    # python emits Vercel-CDN-Cache-Control on mesh cacheable reads
    main = (root / "main.py").read_text(encoding="utf-8")
    assert "Vercel-CDN-Cache-Control" in main
    assert "s-maxage=3600" in main
