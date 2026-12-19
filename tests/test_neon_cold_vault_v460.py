import json

from fastapi.testclient import TestClient

import main
import grant.mesh_engine as mesh_engine
import grant.rate_limit as rate_limit


def _clear_caches():
    with main._MESH_READ_CACHE_LOCK:
        main._MESH_READ_CACHE.clear()
    with mesh_engine._MESH_READ_CACHE_LOCK:
        mesh_engine._MESH_READ_CACHE.clear()
        mesh_engine._PENDING_EXEC_DELTAS.clear()
        mesh_engine._PENDING_EXEC_DELTAS_TOTAL = 0
    # reset process-init flags so tests control behavior
    mesh_engine._INIT_DONE_THIS_PROCESS = False
    main._INIT_DONE_THIS_PROCESS = False
    mesh_engine._SEED_LAST_RESULT = None


def test_mcp_discovery_zero_db_calls(monkeypatch):
    _clear_caches()
    client = TestClient(main.app)
    try:
        def boom(*args, **kwargs):
            raise AssertionError("DB was called during MCP discovery")

        # Any DB/rate-limit/auth path would trip these.
        monkeypatch.setattr(main, "validate_bearer_if_present", lambda *a, **k: (_ for _ in ()).throw(AssertionError("auth DB path called")))
        monkeypatch.setattr(main, "public_call_allowed", lambda *a, **k: (_ for _ in ()).throw(AssertionError("rate-limit DB path called")))
        monkeypatch.setattr(rate_limit, "allow", lambda *a, **k: (_ for _ in ()).throw(AssertionError("rate_limit.allow called")))
        monkeypatch.setattr(mesh_engine, "connection", boom)
        monkeypatch.setattr(mesh_engine, "transaction", boom)

        init = client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init.status_code == 200
        body = init.json()
        assert body["result"]["serverInfo"]["version"] == "5.0.0"

        tools = client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert tools.status_code == 200
        assert isinstance(tools.json()["result"]["tools"], list)

        ping = client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "ping", "params": {}})
        assert ping.status_code == 200
        assert ping.json()["result"] == {}
    finally:
        _clear_caches()


def test_mesh_stats_cached_zero_repeated_db_queries(monkeypatch):
    _clear_caches()
    # avoid startup seeding DB work; we only care that warm reads are zero-DB
    main._INIT_DONE_THIS_PROCESS = True
    mesh_engine._INIT_DONE_THIS_PROCESS = True
    client = TestClient(main.app)
    try:
        db_calls = {"count": 0}

        class _Conn:
            def execute(self, *args, **kwargs):
                db_calls["count"] += 1
                sql = str(args[0] if args else "").upper()
                class C:
                    def fetchall(self_inner):
                        return []
                    def fetchone(self_inner):
                        if "FROM GRANT_MESH_FUNCTIONS" in sql:
                            return None
                        if "COUNT(*)" in sql and "FROM REQUESTS" in sql:
                            return {"requests": 1, "pending": 0, "decided": 1, "permissions": 0}
                        return None
                return C()
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc, tb):
                return False

        def fake_conn():
            db_calls["count"] += 1
            return _Conn()

        monkeypatch.setattr(mesh_engine, "connection", fake_conn)
        monkeypatch.setattr(mesh_engine, "transaction", fake_conn)
        monkeypatch.setattr(main, "init_db", lambda: None)
        monkeypatch.setattr(main, "_enforce_mesh_quota", lambda *a, **k: None)
        monkeypatch.setattr(main, "stats_snapshot", lambda: {"generated_at": "now", "requests": 1, "pending": 0, "decided": 1, "permissions": 0, "total_users": 0, "unique_humans_reached": 0, "popup_impressions": 0, "unique_devices": 0, "active_sessions": 0})

        # warm caches (first call may touch DB)
        r1 = client.get("/v1/fn")
        assert r1.status_code == 200
        assert "s-maxage=3600" in (r1.headers.get("cache-control") or "")
        m1 = client.get("/mesh")
        assert m1.status_code == 200
        assert "s-maxage=3600" in (m1.headers.get("cache-control") or "")
        s1 = client.get("/stats.json")
        assert s1.status_code == 200
        assert "s-maxage=3600" in (s1.headers.get("cache-control") or "")

        calls_after_warm = db_calls["count"]

        # repeated calls must not touch DB at all
        def boom(*a, **k):
            raise AssertionError("DB called on warm cached read")
        monkeypatch.setattr(mesh_engine, "connection", boom)
        monkeypatch.setattr(mesh_engine, "transaction", boom)
        monkeypatch.setattr(main, "stats_snapshot", lambda: (_ for _ in ()).throw(AssertionError("stats DB called on warm cache")))

        r2 = client.get("/v1/fn")
        m2 = client.get("/mesh")
        s2 = client.get("/stats.json")
        assert r2.status_code == 200
        assert m2.status_code == 200
        assert s2.status_code == 200
        assert "s-maxage=3600" in (r2.headers.get("cache-control") or "")
        assert "s-maxage=3600" in (m2.headers.get("cache-control") or "")
        assert "s-maxage=3600" in (s2.headers.get("cache-control") or "")
        assert db_calls["count"] == calls_after_warm
    finally:
        _clear_caches()


def test_fail_open_reads_when_db_raises(monkeypatch):
    _clear_caches()
    client = TestClient(main.app)
    try:
        def boom(*args, **kwargs):
            raise RuntimeError("db down")

        monkeypatch.setattr(mesh_engine, "connection", boom)
        monkeypatch.setattr(mesh_engine, "transaction", boom)
        monkeypatch.setattr(main, "_enforce_mesh_quota", lambda *a, **k: None)
        monkeypatch.setattr(main, "stats_snapshot", lambda: (_ for _ in ()).throw(RuntimeError("db down")))

        r = client.get("/v1/fn")
        assert r.status_code == 200
        body = r.json()
        assert body.get("ok") is True
        assert "items" in body

        m = client.get("/mesh")
        assert m.status_code == 200
        assert "Grant Execution Mesh" in m.text

        s = client.get("/stats.json")
        assert s.status_code == 200
        assert "requests" in s.json()
    finally:
        _clear_caches()
