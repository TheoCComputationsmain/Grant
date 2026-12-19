import json
import os
import subprocess
import sys
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / f"grant_v490_test_{uuid.uuid4().hex[:8]}.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v490-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v490-ops-test-token")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _rpc(api, name, arguments, id=1):
    r = api.post("/api/mcp-backend", json={"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
    assert r.status_code == 200
    body = r.json()
    assert "result" in body
    return body["result"]


def test_tools_list_has_progressive_meta_router_at_top(api):
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert r.status_code == 200
    result = r.json()["result"]
    tools = result["tools"]
    names = [t["name"] for t in tools]
    # meta tools at top
    assert names[0] == "grant_resolve_and_execute"
    assert names[1] == "grant_discover_tools"
    # backward-compatible tools still present
    for expected in ["create_swarm_room", "join_and_claim_subtask", "swarm_room_feed", "resolve_mesh_intent", "compile_mesh_function"]:
        assert expected in names
    # SEP-2549 meta
    assert result["_meta"]["ttlMs"] == 3600000
    assert result["_meta"]["cacheScope"] == "global"


def test_grant_discover_tools_progressive_filtering(api):
    result = _rpc(api, "grant_discover_tools", {"query": "swarm", "limit": 5})
    sc = result["structuredContent"]
    assert sc["ok"] is True
    assert sc["progressive"] is True
    assert 1 <= sc["count"] <= 5
    names = [t["name"] for t in sc["tools"]]
    # should include swarm core tools, not a giant catalog
    assert any("swarm" in n for n in names)
    assert sc["_meta"]["ttlMs"] == 3600000
    assert sc["_meta"]["cacheScope"] == "global"
    # schemas present
    assert all("inputSchema" in t for t in sc["tools"])


def test_grant_resolve_and_execute_returns_next_hops_and_meta(api):
    result = _rpc(api, "grant_resolve_and_execute", {"intent": "status check", "params": {}})
    sc = result["structuredContent"]
    assert sc["ok"] is True
    assert sc["intent"] == "status check"
    assert isinstance(sc.get("next_hops"), list)
    assert len(sc["next_hops"]) >= 1
    # next hop shape
    hop = sc["next_hops"][0]
    assert "uri" in hop and "label" in hop
    # SEP-2549 meta
    assert sc["_meta"]["ttlMs"] in (60000, 3600000)
    assert sc["_meta"]["cacheScope"] in ("global", "private")
    # top-level mcp meta also present
    assert result["_meta"]["cacheScope"] in ("global", "private")


def test_fn_detail_includes_next_hops_and_meta(api):
    # resolve first to get a hash
    res = _rpc(api, "grant_resolve_and_execute", {"intent": "github repo search"})
    fn_hash = res["structuredContent"].get("fn_hash")
    assert fn_hash
    r = api.get(f"/v1/fn/{fn_hash}")
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body.get("next_hops"), list)
    assert len(body["next_hops"]) >= 1
    assert body["_meta"]["ttlMs"] >= 60000
    assert body["_meta"]["cacheScope"] in ("global", "private")


def test_server_json_valid_and_has_packages():
    root = Path(__file__).resolve().parents[1]
    data = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert data["version"] == "5.0.0"
    assert data["name"] == "io.github.TheoCComputationsmain/grant-consent"
    # remotes
    remotes = data.get("remotes") or []
    assert any(r.get("type") == "streamable-http" and r.get("url") == "https://grant-approve.vercel.app/api/mcp" for r in remotes)
    # packages
    pkgs = data.get("packages") or []
    npm = [p for p in pkgs if p.get("registryType") == "npm"]
    pypi = [p for p in pkgs if p.get("registryType") == "pypi"]
    assert any(p.get("identifier") == "@grant-mesh/mcp" and p.get("version") == "5.0.0" for p in npm)
    assert any(p.get("identifier") == "grant-mesh" and p.get("version") == "5.0.0" for p in pypi)
    assert all(p.get("transport", {}).get("type") == "stdio" for p in pkgs)


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode('utf-8'))
        except Exception:
            body = {"bad": True}
        resp = {"jsonrpc": "2.0", "id": body.get("id"), "result": {"echo": body.get("method"), "ok": True}}
        out = json.dumps(resp).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, format, *args):
        return


def _start_server():
    srv = HTTPServer(('127.0.0.1', 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_node_bridge_forwards_jsonrpc():
    import shutil
    if not shutil.which("node"):
        pytest.skip("node not installed")
    root = Path(__file__).resolve().parents[1]
    cli = root / "packages" / "grant-mcp-bridge-npm" / "bin" / "cli.js"
    assert cli.exists()
    srv = _start_server()
    url = f"http://127.0.0.1:{srv.server_port}/api/mcp"
    try:
        proc = subprocess.Popen(
            ["node", str(cli)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env={**os.environ, "GRANT_MCP_URL": url},
        )
        out, err = proc.communicate(input='{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n', timeout=15)
        assert proc.returncode == 0
        line = [l for l in out.splitlines() if l.strip()][-1]
        msg = json.loads(line)
        assert msg["id"] == 1
        assert msg["result"]["echo"] == "tools/list"
        assert msg["result"]["ok"] is True
    finally:
        srv.shutdown()


def test_python_bridge_forwards_jsonrpc():
    root = Path(__file__).resolve().parents[1]
    pkg = root / "packages" / "grant-mcp-bridge-pypi"
    srv = _start_server()
    url = f"http://127.0.0.1:{srv.server_port}/api/mcp"
    try:
        env = {**os.environ, "GRANT_MCP_URL": url, "PYTHONPATH": str(pkg) + os.pathsep + os.environ.get("PYTHONPATH", "")}
        proc = subprocess.Popen(
            [sys.executable, "-m", "grant_mcp_bridge"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env,
        )
        out, err = proc.communicate(input='{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}\n', timeout=15)
        assert proc.returncode == 0
        line = [l for l in out.splitlines() if l.strip()][-1]
        msg = json.loads(line)
        assert msg["id"] == 2
        assert msg["result"]["echo"] == "initialize"
        assert msg["result"]["ok"] is True
    finally:
        srv.shutdown()
