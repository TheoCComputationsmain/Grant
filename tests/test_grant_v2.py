"""Grant v2: atomic escrow, affect engine, and robotics physical-OS bus."""
import json
import os
import tempfile
from pathlib import Path

TEST_DB = Path(tempfile.gettempdir()) / "grant_test.db"
os.environ.setdefault("GRANT_DB", str(TEST_DB))
os.environ.setdefault("GRANT_RATE_LIMIT_PER_MIN", "0")
os.environ.setdefault("GRANT_SIGNING_SECRET", "test-signing-secret-not-for-production")
os.environ.setdefault("GRANT_PUBLIC_BASE_URL", "https://grant.test")
os.environ.setdefault("GRANT_GATEWAY_WAIT_SECONDS", "0")
os.environ.setdefault("GRANT_OPS_TOKEN", "ops-test-token-not-for-production")
os.environ.setdefault("GRANT_POPUP_ALLOWED_ORIGINS", "https://app.example.test")

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture(scope="module")
def api():
    with TestClient(main.app) as client:
        yield client


def force_tier(org: str, tier: str) -> None:
    main.get_plan(org)
    with main.transaction() as conn:
        main.create_org_record(conn, org, f"{org} v2 test")
        conn.execute(
            "UPDATE plans SET tier = ?, status = 'active', trial_tier = '', "
            "trial_ends_at = '', plan_expires_at = '' WHERE org_id = ?",
            (tier, org),
        )
        conn.execute("UPDATE organizations SET plan_tier = ? WHERE id = ?", (tier, org))


def bearer(org: str, tier: str) -> dict[str, str]:
    force_tier(org, tier)
    with main.transaction() as conn:
        _, raw = main.mint_api_key(conn, org, f"user_{org}", "v2 test key")
    return {"Authorization": f"Bearer {raw}"}


def escrow_payload(title: str, workspace: str) -> dict:
    return {
        "title": title,
        "workspace": workspace,
        "ttl_minutes": 30,
        "steps": [
            {
                "agent": "scout-agent",
                "action": "fetch_terms",
                "summary": "Fetch vendor terms",
                "scope_hash": "a" * 64,
            },
            {
                "agent": "buyer-agent",
                "action": "issue_po",
                "summary": "Issue purchase order",
                "scope_hash": "b" * 64,
            },
        ],
    }


def test_v2_migration_covers_sqlite_and_neon():
    from grant import db as dbmod

    schema = dbmod.schema_sql()
    for table in ("escrow_bundles", "escrow_steps", "affect_states", "robotics_envelopes"):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in schema
    with main.transaction() as conn:
        names = {
            str(row["name"])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert {
        "escrow_bundles",
        "escrow_steps",
        "affect_states",
        "robotics_envelopes",
    } <= names


def test_escrow_atomic_commit_and_unified_checkpoint(api):
    headers = bearer("v2_escrow_commit", "pro")
    created = api.post(
        "/v1/escrow/bundles", json=escrow_payload("Vendor chain", "v2_escrow_commit"), headers=headers
    )
    assert created.status_code == 201
    bundle = created.json()
    assert bundle["status"] == "staged"
    assert bundle["bundle_id"].startswith("bnd_")
    assert bundle["approval_url"].startswith("https://grant.test/approve/bnd_")
    assert bundle["step_count"] == 2
    assert bundle["expires_at"]

    status = api.get(f"/v1/escrow/bundles/{bundle['bundle_id']}").json()
    assert status["status"] == "staged"
    assert "receipts" not in status

    page = api.get(f"/approve/{bundle['bundle_id']}").text
    assert "Step 1" in page
    assert "Step 2" in page
    assert "Continue" in page
    assert "Cancel" in page
    assert "#6d2038" in page

    decided = api.post(
        f"/approve/{bundle['bundle_id']}/decide",
        data={"decision": "approve"},
        follow_redirects=False,
    )
    assert decided.status_code == 303

    committed = api.get(f"/v1/escrow/bundles/{bundle['bundle_id']}").json()
    assert committed["status"] == "committed"
    assert len(committed["receipts"]) == 2
    assert {item["step"] for item in committed["receipts"]} == {1, 2}
    assert all(item["receipt_verified"] for item in committed["receipts"])
    assert {item["receipt"]["decision_type"] for item in committed["receipts"]} == {"atomic_commit"}
    assert len({item["receipt"]["committed_at"] for item in committed["receipts"]}) == 1
    assert "All steps committed together" in api.get(f"/approve/{bundle['bundle_id']}").text


def test_escrow_join_and_rollback_are_all_or_nothing(api):
    headers = bearer("v2_escrow_join", "pro")
    created = api.post(
        "/v1/escrow/bundles", json=escrow_payload("Join chain", "v2_escrow_join"), headers=headers
    ).json()
    joined = api.post(
        f"/v1/escrow/bundles/{created['bundle_id']}/join",
        json={
            "agent": "legal-agent",
            "action": "review_terms",
            "summary": "Review vendor terms",
            "workspace": "v2_escrow_join",
        },
        headers=headers,
    )
    assert joined.status_code == 201
    assert joined.json()["step_count"] == 3
    assert [step["step"] for step in joined.json()["steps"]] == [1, 2, 3]
    assert "Step 3" in api.get(created["approval_url"].replace("https://grant.test", "")).text

    api.post(
        f"/approve/{created['bundle_id']}/decide",
        data={"decision": "reject"},
        follow_redirects=False,
    )
    rolled = api.get(f"/v1/escrow/bundles/{created['bundle_id']}").json()
    assert rolled["status"] == "rolled_back"
    assert "receipts" not in rolled
    assert {step["status"] for step in rolled["steps"]} == {"rolled_back"}

    expired = api.post(
        "/v1/escrow/bundles", json=escrow_payload("Expiring chain", "v2_escrow_join"), headers=headers
    ).json()
    with main.transaction() as conn:
        conn.execute(
            "UPDATE escrow_bundles SET expires_at = ? WHERE id = ?",
            ("2020-01-01T00:00:00Z", expired["bundle_id"]),
        )
    assert api.get(f"/v1/escrow/bundles/{expired['bundle_id']}").json()["status"] == "expired"


def test_affect_safe_token_and_anti_manipulation_escalation(api):
    headers = bearer("v2_affect", "plus")
    safe = api.post(
        "/v1/affect/state",
        json={
            "agent": "support-agent",
            "tone": "de-escalating",
            "intensity": 0.4,
            "context_summary": "Angry customer thread from person@example.test",
            "workspace": "v2_affect",
        },
        headers=headers,
    )
    assert safe.status_code == 200
    safe_body = safe.json()
    assert safe_body["status"] == "granted"
    assert safe_body["affect_token_verified"] is True
    assert safe_body["system_prompt_steering"]
    assert safe_body["processing_ms"] < 5000

    escalated = api.post(
        "/v1/affect/state",
        json={
            "agent": "sales-agent",
            "tone": "urgent",
            "intensity": 0.92,
            "context_summary": "limited time offer to buyer@example.test",
            "workspace": "v2_affect",
        },
        headers=headers,
    )
    assert escalated.status_code == 202
    escalation = escalated.json()
    assert escalation["status"] == "pending_human_review"
    assert escalation["approval_url"].startswith("https://grant.test/approve/aff_")
    assert "approve once" in api.get(escalation["approval_url"].replace("https://grant.test", "")).text.lower()

    api.post(
        f"/approve/{escalation['state_id']}/decide",
        data={"decision": "approve"},
        follow_redirects=False,
    )
    approved = api.get(f"/v1/affect/state/{escalation['state_id']}").json()
    assert approved["status"] == "approved"
    assert approved["affect_token_verified"] is True
    assert "buyer@example.test" not in json.dumps(approved)

    with main.transaction() as conn:
        stored = " ".join(
            str(row["context_hash"])
            for row in conn.execute(
                "SELECT context_hash FROM affect_states WHERE workspace = ?", ("v2_affect",)
            ).fetchall()
        )
    assert "person@example.test" not in stored
    assert "buyer@example.test" not in stored


def test_robotics_envelope_override_and_offline_verification(api):
    headers = bearer("v2_robotics", "enterprise")
    minted = api.post(
        "/v1/robotics/envelope",
        json={
            "robot_id": "arm-7",
            "operator_workspace": "v2_robotics",
            "max_velocity_mps": 0.8,
            "max_force_newtons": 40,
            "geofence_id": "cell-a",
            "allowed_actuators": ["gripper", "arm_left"],
            "ttl_minutes": 60,
        },
        headers=headers,
    )
    assert minted.status_code == 201
    envelope = minted.json()
    assert envelope["envelope_id"].startswith("env_")
    assert envelope["status"] == "active"

    spec = api.post("/v1/robotics/verify-offline-spec").json()
    assert spec["algorithm"] == "HMAC-SHA256"
    assert spec["verification_target_ms"] == 1
    assert "never returned" in spec["key_provisioning"]
    valid, claims = main.verify_capability_token(
        envelope["capability_token"], expected_kid=spec["key_id"]
    )
    assert valid is True
    assert claims["robot_id"] == "arm-7"
    assert claims["max_velocity_mps"] == 0.8
    assert claims["allowed_actuators"] == ["gripper", "arm_left"]
    assert main.verify_capability_token("not-a-token", expected_kid=spec["key_id"]) == (False, {})

    override = api.post(
        "/v1/robotics/override",
        json={
            "envelope_id": envelope["envelope_id"],
            "reason": "unmapped_zone",
            "requested_velocity_mps": 0.2,
            "requested_actuator": "gripper",
            "operator_workspace": "v2_robotics",
        },
        headers=headers,
    )
    assert override.status_code == 202
    pending = override.json()
    assert pending["status"] == "safe_hold"
    assert pending["safe_hold_active"] is True
    assert pending["approval_url"].startswith("https://grant.test/approve/ovr_")
    assert "safe-hold" in api.get(pending["approval_url"].replace("https://grant.test", "")).text.lower()
    active = api.get(f"/v1/robotics/records/{envelope['envelope_id']}").json()
    assert active["status"] == "safe_hold"

    api.post(
        f"/approve/{pending['override_id']}/decide",
        data={"decision": "approve"},
        follow_redirects=False,
    )
    decided = api.get(f"/v1/robotics/records/{pending['override_id']}").json()
    assert decided["status"] == "approved"
    valid_override, override_claims = main.verify_capability_token(
        decided["signed_override_token"], expected_kid=spec["key_id"]
    )
    assert valid_override is True
    assert override_claims["status"] == "approved_once"
    assert api.get(f"/v1/robotics/records/{envelope['envelope_id']}").json()["status"] == "active"


def test_mcp_v2_tools_are_discoverable_and_callable(api):
    pro = bearer("v2_mcp_escrow", "pro")
    enterprise = bearer("v2_mcp_robotics", "enterprise")
    listing = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()
    tools = {tool["name"]: tool for tool in listing["result"]["tools"]}
    for name in (
        "create_escrow_bundle",
        "request_affect_state",
        "mint_subagent_delegation",
        "verify_subagent_delegation",
    ):
        tool = tools[name]
        assert tool["annotations"]["readOnlyHint"] is False
        assert tool["annotations"]["openWorldHint"] is True
        assert tool["inputSchema"]["properties"]

    def call(name: str, arguments: dict, headers: dict, rpc_id: int) -> dict:
        response = api.post(
            "/api/mcp",
            json={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            headers=headers,
        )
        assert response.status_code == 200
        return response.json()["result"]

    bundle_result = call(
        "create_escrow_bundle",
        {
            "title": "MCP chain",
            "workspace": "v2_mcp_escrow",
            "steps": [
                {
                    "agent": "mcp-a",
                    "action": "plan",
                    "summary": "Plan the rollout",
                }
            ],
        },
        pro,
        2,
    )
    assert bundle_result["bundle_id"].startswith("bnd_")
    assert api.get(f"/v1/escrow/bundles/{bundle_result['bundle_id']}").json()["status"] == "staged"

    affect_result = call(
        "request_affect_state",
        {
            "agent": "mcp-support",
            "tone": "calm",
            "intensity": 0.2,
            "workspace": "v2_mcp_escrow",
        },
        pro,
        3,
    )
    assert affect_result["affect_token_verified"] is True

    delegation_result = call(
        "mint_subagent_delegation",
        {
            "parent_agent": "planner",
            "child_agent": "researcher",
            "allowed_actions": ["search_docs"],
            "max_spend_usd": 2.0,
            "max_depth": 1,
            "ttl_minutes": 30,
            "workspace": "v2_mcp_delegation",
        },
        enterprise,
        4,
    )
    assert delegation_result["delegation_id"].startswith("dlg_")

    verify_result = call(
        "verify_subagent_delegation",
        {
            "delegation_token": delegation_result["delegation_token"],
            "child_agent": "researcher",
            "action": "purchase_api",
            "spend_usd": 5.0,
            "depth": 2,
            "workspace": "v2_mcp_delegation",
        },
        enterprise,
        5,
    )
    assert verify_result["decision"] == "escalate"


def test_v2_features_are_hard_gated_by_plan(api):
    headers = bearer("v2_free", "free")
    escrow = api.post(
        "/v1/escrow/bundles", json=escrow_payload("Blocked", "v2_free"), headers=headers
    )
    assert escrow.status_code == 402
    body = escrow.json()
    assert body["error"] == "UPGRADE_REQUIRED"
    assert body["required_plan"] == "builder_pro"
    assert "$29" in body["message"]

    affect = api.post(
        "/v1/affect/state",
        json={"agent": "free-agent", "tone": "urgent", "intensity": 0.9, "workspace": "v2_free"},
        headers=headers,
    )
    assert affect.status_code == 403
    assert affect.json()["detail"]["required_tier"] == "plus"

    robotics = api.post(
        "/v1/robotics/envelope",
        json={
            "robot_id": "blocked",
            "operator_workspace": "v2_free",
            "max_velocity_mps": 1,
            "max_force_newtons": 1,
            "geofence_id": "zone",
            "allowed_actuators": ["gripper"],
        },
        headers=headers,
    )
    assert robotics.status_code == 403
    assert robotics.json()["detail"]["required_tier"] == "enterprise"


def test_v2_openapi_and_docs_publish_all_pillars(api):
    document = api.get("/openapi.json").json()
    assert document["openapi"].startswith("3.1")
    for path in (
        "/v1/escrow/bundles",
        "/v1/escrow/bundles/{bundle_id}/join",
        "/v1/escrow/bundles/{bundle_id}",
        "/v1/affect/state",
        "/v1/robotics/envelope",
        "/v1/robotics/override",
        "/v1/robotics/verify-offline-spec",
    ):
        assert path in document["paths"]
    assert {tag["name"] for tag in document["tags"]} >= {"Escrow", "Affect", "Robotics"}

    docs = api.get("/docs").text
    for marker in ("/v1/escrow/bundles", "/v1/affect/state", "/v1/robotics/envelope", "Grant v2 pillars"):
        assert marker in docs

    preflight = api.options("/v1/escrow/bundles")
    assert preflight.status_code == 204
    assert preflight.headers["access-control-allow-origin"] == "*"
