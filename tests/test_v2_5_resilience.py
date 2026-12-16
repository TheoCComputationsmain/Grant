"""Grant v2.5: five live pop-ups, rewind resilience, and deterministic policy study."""
import json
import os
import tempfile
import uuid
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / "grant_v25_test.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "v25-test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "v25-telemetry-test-token-not-for-production")

import pytest
from fastapi.testclient import TestClient

import main
from grant import db as dbmod
from grant import policy_compiler


@pytest.fixture(scope="module")
def api():
    # The 500-error contract is part of this suite, so do not re-raise exceptions.
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def anonymous_ip(monkeypatch):
    """Give every demo test a fresh privacy-safe identity."""

    def hashed(_request):
        return "v25-" + uuid.uuid4().hex

    monkeypatch.setattr(main.telemetry, "ip_hash", hashed)
    return hashed


def bearer(org: str, tier: str) -> dict[str, str]:
    main.get_plan(org)
    with main.transaction() as conn:
        main.create_org_record(conn, org, f"{org} v2.5 test")
        conn.execute(
            "UPDATE plans SET tier = ?, status = 'active', trial_tier = '', "
            "trial_ends_at = '', plan_expires_at = '' WHERE org_id = ?",
            (tier, org),
        )
        conn.execute("UPDATE organizations SET plan_tier = ? WHERE id = ?", (tier, org))
        _, raw = main.mint_api_key(conn, org, f"user_{org}", "v2.5 test key")
    return {"Authorization": f"Bearer {raw}"}


def rewind_payload(summary: str, *, pii: bool = False) -> dict:
    return {
        "service_type": "approval",
        "source_id": "req_v25_demo",
        "action": "refund_order",
        "summary": summary,
        "workspace": "v25_rewind",
        "scope": {"order_id": "ord_42", "amount": 48},
        "before": {"status": "pending", "amount": 48},
        "after": {"status": "refunded", "amount": 48},
        "tool_schema": {
            "type": "object",
            "properties": {
                "amount": {"type": "number", "minimum": 0, "maximum": 60},
                "actions_per_hour": {"type": "integer", "minimum": 0, "maximum": 12},
            },
        },
        "reversibility_minutes": 10,
        "ttl_minutes": 30,
        "reason": "v25_resilience_test",
        **(
            {
                "scope": {"email": "hidden-person@example.test", "api_key": "sk-raw-secret"},
                "before": {"email": "hidden-person@example.test"},
                "after": {"api_key": "sk-raw-secret"},
            }
            if pii
            else {}
        ),
    }


def test_home_and_try_surface_all_five_service_popups(api):
    home = api.get("/")
    assert home.status_code == 200
    for marker in (
        "Human-in-the-Loop Approvals",
        "Atomic Multi-Agent Escrow",
        "Affect &amp; Anti-Manipulation Guardrails",
        "Scoped Delegation Chains",
        "Rewind Ctrl+Z",
        "Mesh Safety &amp; Settlement Modules",
        "/api/mcp",
        "/openapi.json",
        "Test pop-up",
    ):
        assert marker in home.text
    assert "pip install grant-consent" not in home.text

    try_page = api.get("/try")
    assert try_page.status_code == 200
    assert try_page.headers["cache-control"].startswith("public")
    for service in ("approval", "escrow", "affect", "delegation", "rewind"):
        assert f'data-try-tab="{service}"' in try_page.text
        assert f'action="/v1/try/{service}"' in try_page.text


@pytest.mark.parametrize(
    ("service", "marker"),
    [
        ("approval", "Approve once"),
        ("escrow", "Commit All Atomically"),
        ("affect", "Authorize Tone"),
        ("delegation", "Delegation Escalation"),
        ("rewind", "1-Tap Ctrl+Z Rewind"),
    ],
)
def test_no_account_popups_are_live_and_service_specific(api, anonymous_ip, service, marker):
    created = api.post(f"/v1/try/{service}", follow_redirects=False)
    assert created.status_code == 303, created.text
    location = created.headers["location"]
    assert location.startswith("/approve/")

    page = api.get(location)
    assert page.status_code == 200
    assert marker in page.text
    assert "Protected by Grant" in page.text


def test_approval_idempotency_key_replays_original_response(api, anonymous_ip):
    key = "v25-approval-" + uuid.uuid4().hex
    body = {
        "agent": "v25-agent",
        "action": "refund_order",
        "summary": "Refund one scoped demo order",
        "scope": {"order_id": "ord_42"},
        "workspace": "v25_idem",
    }
    first = api.post("/v1/approvals", json=body, headers={"Idempotency-Key": key})
    second = api.post("/v1/approvals", json=body, headers={"Idempotency-Key": key})
    assert first.status_code in {201, 202}
    assert second.status_code == first.status_code
    assert second.json()["id"] == first.json()["id"]


def test_escrow_idempotency_key_replays_original_bundle(api, anonymous_ip):
    key = "v25-escrow-" + uuid.uuid4().hex
    body = {
        "title": "Atomic v25 bundle",
        "workspace": "v25_escrow_idem",
        "steps": [
            {
                "agent": "planner",
                "action": "freeze_plan",
                "summary": "Freeze the plan",
                "scope_hash": "a" * 64,
            }
        ],
    }
    headers = {**bearer("v25_escrow_idem", "pro"), "Idempotency-Key": key}
    first = api.post("/v1/escrow/bundles", json=body, headers=headers)
    second = api.post("/v1/escrow/bundles", json=body, headers=headers)
    assert first.status_code == 201
    assert second.status_code == 201
    assert second.json()["bundle_id"] == first.json()["bundle_id"]


def test_rewind_preview_undo_and_auto_repair_are_idempotent(api, anonymous_ip):
    preview_key = "v25-preview-" + uuid.uuid4().hex
    auth = bearer("v25_rewind", "pro")
    first = api.post(
        "/v1/rewind/preview",
        json=rewind_payload("Rewind the demo refund"),
        headers={**auth, "Idempotency-Key": preview_key},
    )
    second = api.post(
        "/v1/rewind/preview",
        json=rewind_payload("Rewind the demo refund"),
        headers={**auth, "Idempotency-Key": preview_key},
    )
    assert first.status_code == 201
    assert second.status_code == 201
    receipt_id = first.json()["receipt_id"]
    assert receipt_id.startswith("rwd_")
    assert second.json()["receipt_id"] == receipt_id

    undo_key = "v25-undo-" + uuid.uuid4().hex
    undo = api.post(
        f"/v1/rewind/{receipt_id}/undo", headers={**auth, "Idempotency-Key": undo_key}
    )
    replay = api.post(
        f"/v1/rewind/{receipt_id}/undo", headers={**auth, "Idempotency-Key": undo_key}
    )
    assert undo.status_code == 201
    assert replay.status_code == 201
    assert replay.json() == undo.json()
    assert undo.json()["status"] == "rewound"
    assert undo.json()["signed_receipt"]

    repair_key = "v25-repair-" + uuid.uuid4().hex
    repair = api.post(
        f"/v1/rewind/{receipt_id}/auto-repair",
        headers={**auth, "Idempotency-Key": repair_key},
    )
    replay = api.post(
        f"/v1/rewind/{receipt_id}/auto-repair",
        headers={**auth, "Idempotency-Key": repair_key},
    )
    assert repair.status_code == 201
    assert replay.json() == repair.json()
    plan = repair.json()["repair_plan"]
    assert plan["deterministic"] is True
    assert {item["id"] for item in plan["repair_plan"]} >= {
        "cap_spend",
        "cap_velocity",
        "require_human",
    }

    conflict = api.post(
        f"/v1/rewind/{receipt_id}/undo",
        headers={"Idempotency-Key": "v25-undo-" + uuid.uuid4().hex},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"] == "conflict"


def test_rewind_never_returns_raw_arguments_or_pii(api, anonymous_ip):
    created = api.post("/v1/rewind/preview", json=rewind_payload("Redacted undo", pii=True), headers=bearer("v25_rewind", "pro"))
    assert created.status_code == 201
    body = created.json()
    assert "hidden-person@example.test" not in json.dumps(body)
    assert "sk-raw-secret" not in json.dumps(body)
    assert body["diff"]["before"] != body["diff"]["after"]
    assert body["reversibility_minutes"] == 10
    assert body["seconds_remaining"] > 0


def test_oversized_payload_is_rejected_with_structured_413(api):
    response = api.post(
        "/v1/approvals",
        content=b"x" * (main.MAX_REQUEST_BYTES + 1),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    body = response.json()
    assert body["error"] == "payload_too_large"
    assert body["status"] == 413
    assert body["request_id"]


@pytest.mark.parametrize(
    ("path", "method"),
    [
        ("/v1/rewind/preview", "post"),
        ("/v1/rewind/rwd_missing/undo", "post"),
        ("/v1/policy/compile", "post"),
    ],
)
def test_structured_errors_have_no_tracebacks(api, anonymous_ip, path, method):
    response = getattr(api, method)(path, json={}, headers={"Authorization": "Bearer gr_live_invalid"})
    assert response.status_code in {401, 404, 422}
    body = response.json()
    assert body["error"] in {"unauthorized", "not_found", "validation_error"}
    assert body["status"] == response.status_code
    assert "Traceback" not in response.text
    assert "gr_live_invalid" not in response.text


def test_validation_errors_never_echo_submitted_values(api, anonymous_ip):
    response = api.post(
        "/v1/rewind/preview",
        json={
            **rewind_payload("Invalid rewind"),
            "service_type": "not-a-service",
            "summary": "person@example.test must not be echoed",
        },
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"] == "validation_error"
    assert "person@example.test" not in json.dumps(body)


def test_unhandled_exception_is_a_clean_structured_500(api, anonymous_ip, monkeypatch):
    def explode(*_args, **_kwargs):
        raise RuntimeError("database-password-must-not-leak")

    monkeypatch.setattr(main, "compile_workspace_policy", explode)
    response = api.post("/v1/policy/compile", json={"tool_schema": {}})
    assert response.status_code == 500
    body = response.json()
    assert body["error"] == "internal_error"
    assert body["status"] == 500
    assert "database-password-must-not-leak" not in response.text
    assert "Traceback" not in response.text


def test_deterministic_compiler_is_fast_and_zero_network(monkeypatch, api):
    import socket
    from urllib import request as urlrequest

    def no_network(*_args, **_kwargs):
        raise AssertionError("policy compiler attempted network access")

    schema = {
        "type": "object",
        "properties": {
            "amount": {"type": "number", "minimum": 0, "maximum": 60},
            "actions_per_hour": {"type": "integer", "minimum": 0, "maximum": 12},
        },
    }
    history = {"approvals": 4, "rejections": 1}
    # Patch only high-level network entry points. Patching socket.socket would
    # also break the asyncio self-pipe used by the ASGI TestClient portal.
    with monkeypatch.context() as network_guard:
        network_guard.setattr(socket, "create_connection", no_network)
        network_guard.setattr(urlrequest, "urlopen", no_network)
        first = policy_compiler.compile_policy(schema, history, workspace="v25_policy")
        second = policy_compiler.compile_policy(schema, history, workspace="v25_policy")
    # Bounded and deterministic: far below the 1.5s serverless budget even on a
    # cold, loaded Windows runner. (Observed variance is single-digit ms.)
    assert first["compile_ms"] < 50.0
    assert {key: value for key, value in first.items() if key != "compile_ms"} == {
        key: value for key, value in second.items() if key != "compile_ms"
    }
    assert first["caps"]["max_spend_per_action"] == 54.0
    assert first["caps"]["max_actions_per_hour"] == 10
    assert first["repair_plan"]
    assert first["deterministic"] is True

    # The HTTP route uses aggregate workspace counts instead of caller history.
    expected = policy_compiler.compile_policy(
        schema,
        main.telemetry.workspace_policy_history("v25_policy"),
        workspace="v25_policy",
    )
    route = api.post(
        "/v1/policy/compile",
        json={"tool_schema": schema, "workspace": "v25_policy"},
    )
    assert route.status_code == 200, route.text
    assert route.json()["policy_id"] == expected["policy_id"]
    assert route.json()["schema_fingerprint"] == expected["schema_fingerprint"]


def test_neon_transient_failures_are_retried_with_backoff(monkeypatch):
    attempts = {"count": 0}

    class OperationalError(Exception):
        pass

    class FakePsycopg:
        @staticmethod
        def connect(*_args, **_kwargs):
            attempts["count"] += 1
            if attempts["count"] < 3:
                raise OperationalError("Neon is waking up")
            return "connection-ready"

    monkeypatch.setattr(dbmod, "_RETRY_ATTEMPTS", 3)
    monkeypatch.setattr(dbmod.time, "sleep", lambda _seconds: None)
    assert dbmod._connect_postgres(FakePsycopg, object()) == "connection-ready"
    assert attempts["count"] == 3

    class FatalError(Exception):
        pass

    class FatalPsycopg:
        @staticmethod
        def connect(*_args, **_kwargs):
            attempts["count"] += 100
            raise FatalError("bad credentials")

    with pytest.raises(FatalError):
        dbmod._connect_postgres(FatalPsycopg, object())
    assert attempts["count"] == 103


def test_durable_resilience_limiter_falls_back_to_privacy_safe_db():
    identity = "v25-" + uuid.uuid4().hex
    bucket = "v25_fallback"
    assert dbmod.pool_stats()["retries"] >= 1
    assert main.telemetry.resilience_rate_allowed(identity, bucket, 1) is True
    assert main.telemetry.resilience_rate_allowed(identity, bucket, 1) is False


def test_public_read_endpoints_are_cached(api):
    openapi = api.get("/openapi.json")
    assert openapi.status_code == 200
    assert openapi.headers["cache-control"].startswith("public")
    assert openapi.json()["info"]["version"] == "4.8.0"

    ready = api.get("/health/ready")
    assert ready.status_code == 200
    assert ready.headers["cache-control"].startswith("public")
    assert ready.json()["api_version"] == "4.8.0"
    assert "pool" in ready.json()

    spec = api.post("/v1/robotics/verify-offline-spec")
    assert spec.status_code == 200
    assert spec.headers["cache-control"].startswith("public")


def test_v25_metadata_and_mcp_tools_are_published(api):
    paths = api.get("/openapi.json").json()["paths"]
    for path in (
        "/v1/policy/compile",
        "/v1/rewind/preview",
        "/v1/rewind/{receipt_id}",
        "/v1/rewind/{receipt_id}/undo",
        "/v1/rewind/{receipt_id}/auto-repair",
        "/v1/handoffs/sign",
        "/v1/handoffs/verify",
        "/v1/handoffs/records/{record_id}",
    ):
        assert path in paths
    document = api.get("/openapi.json").json()
    assert document["x-grant"]["max_request_bytes"] == 64 * 1024
    assert "/v1/rewind/preview" in document["x-grant"]["idempotency_paths"]

    root = Path(__file__).resolve().parents[1]
    server = json.loads((root / "server.json").read_text(encoding="utf-8"))
    assert server["version"] == "4.8.0"
    assert len(server["description"]) <= 100
    assert 'version = "4.8.0"' in (root / "pyproject.toml").read_text(encoding="utf-8")

    listing = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = {tool["name"] for tool in listing.json()["result"]["tools"]}
    assert {
        "compile_policy",
        "preview_rewind",
        "undo_rewind",
        "emit_auto_repair",
        "sign_agent_handoff",
        "verify_agent_handoff",
    } <= tools


def test_signed_agent_identity_and_handoff_receipts_round_trip(api):
    org = "v25h_" + uuid.uuid4().hex[:8]
    auth = bearer(org, "pro")
    signed = api.post(
        "/v1/handoffs/sign",
        json={
            "from_agent": "planner-agent",
            "to_agent": "research-subagent",
            "allowed_actions": ["search_docs", "summarize"],
            "max_spend_usd": 2.0,
            "ttl_minutes": 30,
            "scope": {"ticket": "SECRET-HANDOFF-SCOPE", "amount": 2},
            "workspace": org,
        },
        headers=auth,
    )
    assert signed.status_code == 201, signed.text
    receipt = signed.json()
    for required in (
        "agent_identity_id",
        "handoff_receipt_id",
        "from_agent",
        "to_agent",
        "scope_digest",
        "hmac_signature",
        "handoff_receipt",
    ):
        assert receipt.get(required), required
    assert receipt["agent_identity_id"].startswith("agi_")
    assert receipt["handoff_receipt_id"].startswith("hnd_")
    assert len(receipt["scope_digest"]) == 64
    assert "SECRET-HANDOFF-SCOPE" not in signed.text

    verified = api.post(
        "/v1/handoffs/verify",
        json={
            "handoff_receipt": receipt["handoff_receipt"],
            "to_agent": "research-subagent",
            "action": "summarize",
            "spend_usd": 1.0,
        },
    )
    assert verified.status_code == 200, verified.text
    proof = verified.json()
    assert proof["verified"] is True
    assert proof["decision"] == "allow"
    assert proof["agent_identity_id"] == receipt["agent_identity_id"]
    assert proof["handoff_receipt_id"] == receipt["handoff_receipt_id"]
    assert proof["scope_digest"] == receipt["scope_digest"]
    assert proof["hmac_signature"] == receipt["hmac_signature"]
    assert "SECRET-HANDOFF-SCOPE" not in verified.text

    denied = api.post(
        "/v1/handoffs/verify",
        json={
            "handoff_receipt": receipt["handoff_receipt"],
            "to_agent": "research-subagent",
            "action": "wire_transfer",
            "spend_usd": 1.0,
        },
    )
    assert denied.status_code == 403, denied.text
    assert denied.json()["verified"] is False
    assert "action_not_allowed" in denied.json()["reasons"]

    tampered = api.post(
        "/v1/handoffs/verify",
        json={"handoff_receipt": receipt["handoff_receipt"] + "x"},
    )
    assert tampered.status_code == 400


def test_mcp_signs_and_verifies_handoff_receipts(api, anonymous_ip):
    org = "v25hm_" + uuid.uuid4().hex[:8]
    auth = bearer(org, "pro")

    def call(name: str, arguments: dict, rpc_id: int) -> dict:
        response = api.post(
            "/api/mcp",
            json={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            headers=auth,
        )
        assert response.status_code == 200, response.text
        return response.json()

    signed = call(
        "sign_agent_handoff",
        {
            "from_agent": "triage-agent",
            "to_agent": "billing-agent",
            "allowed_actions": ["issue_credit"],
            "max_spend_usd": 25.0,
            "ttl_minutes": 15,
            "scope": {"customer": "cus_42"},
            "workspace": org,
        },
        1,
    )
    assert "error" not in signed, signed
    receipt = signed["result"]
    assert receipt["handoff_receipt_id"].startswith("hnd_")
    assert receipt["hmac_signature"]

    verified = call(
        "verify_agent_handoff",
        {
            "handoff_receipt": receipt["handoff_receipt"],
            "to_agent": "billing-agent",
            "action": "issue_credit",
            "spend_usd": 10.0,
        },
        2,
    )
    assert "error" not in verified, verified
    assert verified["result"]["verified"] is True
    assert verified["result"]["scope_digest"] == receipt["scope_digest"]


def test_mcp_can_emit_auto_repair_blueprint(api, anonymous_ip):
    def call(name: str, arguments: dict, rpc_id: int) -> dict:
        response = api.post(
            "/api/mcp",
            json={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
        )
        assert response.status_code == 200, response.text
        return response.json()

    preview = call("preview_rewind", rewind_payload("MCP rewind preview"), 1)
    assert "error" not in preview, preview
    receipt_id = preview["result"]["receipt_id"]
    repair = call("emit_auto_repair", {"receipt_id": receipt_id}, 2)
    assert "error" not in repair, repair
    assert repair["result"]["repair_plan"]["repair_plan"]
    assert repair["result"]["signed_receipt"]


def test_all_time_service_totals_update_immediately_with_no_store(
    api, anonymous_ip, monkeypatch
):
    token = "v25-telemetry-" + uuid.uuid4().hex
    monkeypatch.setattr(main, "OPS_TOKEN", token)
    ops_headers = {"x-grant-ops-token": token}

    before_stats = api.get("/stats.json")
    before_ops = api.get("/ops.json", headers=ops_headers)
    assert before_stats.status_code == 200
    assert before_ops.status_code == 200
    assert "s-maxage=3600" in before_stats.headers["cache-control"]
    assert "s-maxage=3600" in before_ops.headers["cache-control"]
    stats_before = before_stats.json()
    ops_before = before_ops.json()

    org = "v25_" + uuid.uuid4().hex[:8]
    auth = bearer(org, "pro")

    approval = api.post(
        "/v1/approvals",
        json={
            "agent": "telemetry-agent",
            "action": "send_note",
            "summary": "All-time telemetry approval",
            "scope": {"note": "summary"},
            "workspace": org,
        },
    )
    assert approval.status_code in {201, 202}, approval.text

    escrow = api.post(
        "/v1/escrow/bundles",
        json={
            "title": "Telemetry escrow",
            "workspace": org,
            "steps": [
                {
                    "agent": "planner",
                    "action": "freeze_plan",
                    "summary": "Freeze one plan",
                    "scope_hash": "telemetry-plan",
                }
            ],
        },
        headers=auth,
    )
    assert escrow.status_code == 201, escrow.text

    affect = api.post(
        "/v1/affect/state",
        json={
            "agent": "support-agent",
            "tone": "de-escalating",
            "intensity": 0.4,
            "context_summary": "Telemetry affect state",
            "workspace": org,
        },
        headers=auth,
    )
    assert affect.status_code == 200, affect.text

    delegation = api.post(
        "/v1/delegation/mint",
        json={
            "parent_agent": "planner-agent",
            "child_agent": "research-subagent",
            "allowed_actions": ["search_docs"],
            "max_spend_usd": 2.0,
            "max_depth": 1,
            "ttl_minutes": 30,
            "workspace": org,
        },
        headers=auth,
    )
    assert delegation.status_code == 201, delegation.text

    rewind_body = rewind_payload("All-time telemetry rewind")
    rewind_body["workspace"] = org
    rewind = api.post(
        "/v1/rewind/preview", json=rewind_body, headers=auth
    )
    assert rewind.status_code == 201, rewind.text

    # v4.8.0 cold-vault: stats is cached in-process; clear for fresh aggregate read.
    with main._MESH_READ_CACHE_LOCK:
        main._MESH_READ_CACHE.pop("stats_json", None)
        main._MESH_READ_CACHE.pop("stats_json:stale", None)
    after_stats = api.get("/stats.json")
    after_ops = api.get("/ops.json", headers=ops_headers)
    assert "s-maxage=3600" in after_stats.headers["cache-control"]
    assert "s-maxage=3600" in after_ops.headers["cache-control"]
    stats_after = after_stats.json()
    ops_after = after_ops.json()

    # One approval row, one bundle + one step, one affect row, one delegation
    # row, and one rewind ledger + preview event: no synthetic traffic.
    expected_delta = {
        "approvals": 1,
        "escrow": 2,
        "affect": 1,
        "delegation": 1,
        "rewind": 2,
    }
    for body_before, body_after in ((stats_before, stats_after), (ops_before, ops_after)):
        assert body_after["all_time"] is True
        assert body_after["window"] == "all_time"
        for key, delta in expected_delta.items():
            assert body_after[key] == body_before[key] + delta, key
        assert body_after["combined_total"] == (
            body_before["combined_total"] + sum(expected_delta.values())
        )
        assert body_after["total_all_time"] == body_after["combined_total"]
        assert body_after["services"]["escrow"]["source_tables"] == [
            "escrow_bundles",
            "escrow_steps",
        ]
        assert body_after["services"]["rewind"]["source_tables"] == [
            "rewind_ledgers",
            "rewind_events",
        ]
