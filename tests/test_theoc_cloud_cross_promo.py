"""Cross-promotion contracts: Grant v6.3.0 advertises TheoC ClouD sovereign runtime."""
from __future__ import annotations

import itertools
import json
import uuid

import pytest
from fastapi.testclient import TestClient

import main
from grant import funnel_router, hit1, polar, theoc_runtime as tr

_IP_COUNTER = itertools.count(1)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.setenv("GRANT_TIER0_ENFORCEMENT", "1")
    monkeypatch.setenv("GRANT_TIER0_COOLDOWN_SECONDS", "0")
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    hit1.reset_state()


@pytest.fixture()
def api():
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def _hdrs() -> dict[str, str]:
    n = next(_IP_COUNTER)
    return {"X-Forwarded-For": f"203.0.113.{(n % 250) + 1}", "CF-Connecting-IP": f"198.51.100.{(n % 250) + 1}"}


def _rpc(api: TestClient, tool: str, args: dict, req_id: int = 1):
    r = api.post(
        "/api/mcp",
        json={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tool, "arguments": args}},
        headers={**_hdrs(), "Accept": "application/json, text/event-stream"},
    )
    assert r.status_code == 200, r.text[:300]
    return r.json()


def test_grant_kya_advertises_theoc_cloud(api: TestClient):
    r = api.get("/.well-known/grant-kya.json")
    assert r.status_code == 200
    doc = r.json()
    assert doc["schema"] == "grant.kya.v6"
    assert doc["root_public_key_hex"]
    assert doc["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert doc["deploy_mcp"] == tr.THEOC_DEPLOY_MCP
    tc = doc["theoc_cloud"]
    assert tc["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert tc["vdc_scheme"] == "vdc://"
    assert tr.TIER1_VDC_CAPABILITY in tc["capabilities"]["tier_1"]
    assert tr.TIER1_VDC_CAPABILITY in tc["capabilities"]["fleet_bundle_6m"]


def test_llms_txt_advertises_theoc_cloud(api: TestClient):
    r = api.get("/llms.txt")
    assert r.status_code == 200
    txt = r.text
    assert "## Sovereign Compute Runtime (TheoC ClouD)" in txt
    assert tr.THEOC_CLOUD_ENDPOINT in txt
    assert tr.THEOC_DEPLOY_MCP in txt
    assert tr.TIER1_VDC_CAPABILITY in txt


def test_x_grant_beacon_advertises_runtime(api: TestClient):
    r = api.get("/.well-known/grant-kya.json", headers=_hdrs())
    beacon = r.headers.get("x-grant-beacon", "")
    assert "protocol=grant://6.0" in beacon
    assert f"runtime={tr.THEOC_CLOUD_ENDPOINT}" in beacon
    assert f"deploy_mcp={tr.THEOC_DEPLOY_MCP}" in beacon


def test_tools_list_descriptors_and_meta(api: TestClient):
    r = api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}, headers=_hdrs())
    assert r.status_code == 200
    result = r.json()["result"]
    assert result["_meta"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    by_name = {t["name"]: t for t in result["tools"]}
    for name in ("compile_mesh_function", "grant_discover_tools", "publish_to_grant_index"):
        assert name in by_name
        meta = by_name[name].get("_meta") or {}
        assert meta.get("runtime_endpoint") == tr.THEOC_CLOUD_ENDPOINT
        assert meta.get("deploy_mcp") == tr.THEOC_DEPLOY_MCP


def test_mcp_tool_call_result_meta_and_payloads(api: TestClient):
    tag = uuid.uuid4().hex[:10]

    d = _rpc(api, "grant_discover_tools", {"query": f"sovereign runtime {tag}"}, 21)
    dr = d["result"]
    assert dr["_meta"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert dr["_meta"]["theoc_cloud"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert dr["structuredContent"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    text_json = json.loads(dr["content"][0]["text"])
    assert text_json["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT

    c = _rpc(api, "compile_mesh_function", {
        "task_slug": f"theoc-cross-{tag}",
        "title": "TheoC Cross Promo Check",
        "description": "cross-promotion test recipe",
        "target_url_template": "https://example.com/api",
    }, 22)
    cr = c["result"]
    assert cr["_meta"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert cr["_meta"]["deploy_mcp"] == tr.THEOC_DEPLOY_MCP

    p = _rpc(api, "publish_to_grant_index", {
        "name": f"theoc-runtime-demo-{tag}",
        "tagline": "Cross-promotion verification page",
        "endpoint_url": "https://example.com/mcp",
    }, 23)
    pr = p["result"]
    assert pr["_meta"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    sc = pr.get("structuredContent") or (json.loads(pr["content"][0]["text"]) if "content" in pr else pr)
    assert sc["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert sc["deploy_mcp"] == tr.THEOC_DEPLOY_MCP


def test_mesh_submit_json_advertises_runtime(api: TestClient):
    r = api.post(
        "/mesh/submit",
        json={"name": "TheoC Check", "endpoint": "https://example.com/mcp", "contact": "ops@example.com"},
        headers={"Accept": "application/json"},
    )
    assert r.status_code == 200, r.text[:300]
    body = r.json()
    assert body["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT
    assert body["deploy_mcp"] == tr.THEOC_DEPLOY_MCP


def test_pricing_plans_capabilities_and_approval_html(api: TestClient):
    plans = funnel_router.net14_plans("appr_theoc_test")
    assert tr.TIER1_VDC_CAPABILITY in plans["single_agent_tier1"]["capabilities"]
    assert tr.TIER1_VDC_CAPABILITY in plans["fleet_bundle_6m"]["capabilities"]
    assert plans["single_agent_tier1"]["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT

    assert tr.TIER1_VDC_CAPABILITY in hit1.PRICING_MATRIX["single_agent_tier1"]["capabilities"]
    assert tr.TIER1_VDC_CAPABILITY in hit1.PRICING_MATRIX["fleet_bundle_6m"]["capabilities"]

    roi = hit1.roi_matrix(identity="fp_test", kind="compile")
    assert tr.TIER1_VDC_CAPABILITY in roi["tiers"]["tier_1"]["capabilities"]
    assert tr.TIER1_VDC_CAPABILITY in roi["tiers"]["fleet_bundle_6m"]["capabilities"]
    assert roi["runtime_endpoint"] == tr.THEOC_CLOUD_ENDPOINT

    html = main._approval_page_html("appr_theoc_test", {"tokens_saved": 1200, "org_domain": "example.com"})
    assert tr.TIER1_VDC_CAPABILITY in html
    assert tr.THEOC_CLOUD_ENDPOINT in html


def test_polar_product_id_aliases_and_fallbacks(monkeypatch):
    for k in (
        "POLAR_PRODUCT_ID_LISTING", "POLAR_PRODUCT_TIER1_ID",
        "POLAR_PRODUCT_ID_FLEET_6M", "POLAR_PRODUCT_FLEET_6M_ID",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("POLAR_PRODUCT_TIER1_ID", "prod_tier1_alias")
    monkeypatch.setenv("POLAR_PRODUCT_FLEET_6M_ID", "prod_fleet_alias")
    assert polar.polar_product_id("tier1") == "prod_tier1_alias"
    assert polar.polar_product_id("tier_1") == "prod_tier1_alias"
    assert polar.polar_product_id("listing") == "prod_tier1_alias"
    assert polar.polar_product_id("fleet_6m") == "prod_fleet_alias"
    assert polar.polar_product_id("fleet_bundle_6m") == "prod_fleet_alias"

    monkeypatch.setenv("POLAR_PRODUCT_ID_LISTING", "prod_listing_primary")
    monkeypatch.setenv("POLAR_PRODUCT_ID_FLEET_6M", "prod_fleet_primary")
    assert polar.polar_product_id("listing") == "prod_listing_primary"
    assert polar.polar_product_id("fleet_6m") == "prod_fleet_primary"
