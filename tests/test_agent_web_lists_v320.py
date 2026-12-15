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


def _rpc(api: TestClient, method: str, params: dict | None = None):
    return api.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def test_seed_is_idempotent_and_populates_lists(api):
    from grant.web_router import seed_official_agent_web_hub, get_curated_lists, get_list_items

    a = seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")
    b = seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")
    assert a.get("ok") is True
    assert b.get("ok") is True
    # second run should not create duplicates
    assert (b.get("created") or {}).get("page") is False
    assert (b.get("created") or {}).get("release") is False
    assert (b.get("created") or {}).get("starter_pages", 0) == 0

    lists = get_curated_lists()
    assert len(lists) >= 1200  # v4.5.0: expanded to 1,200+ high-intent categories
    # original seeded lists should be populated by seeded official content
    seeded_slugs = {"best-mcp-servers", "prompt-injection-safe-tools", "coding-and-dev-agents", "database-and-api-connectors", "autonomous-workflow-skills", "recently-published-agent-sites"}
    for item in lists:
        payload = get_list_items(item["slug"], limit=10)
        assert payload.get("ok") is True, item["slug"]
        if item["slug"] in seeded_slugs:
            assert len(payload.get("results") or []) >= 1, item["slug"]


def test_web_search_json_and_html(api):
    # ensure seeded
    from grant.web_router import seed_official_agent_web_hub
    seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")

    rj = api.get("/web/search", params={"q": "grant", "format": "json"})
    assert rj.status_code == 200
    data = rj.json()
    assert data.get("ok") is True
    assert data.get("query") == "grant"
    assert isinstance(data.get("results"), list)
    assert len(data.get("results")) >= 1
    # ranked results have GrantRank fields
    first = data["results"][0]
    assert "grant_rank_score" in first
    assert "url" in first

    rh = api.get("/web/search", params={"q": "grant"})
    assert rh.status_code == 200
    assert "text/html" in (rh.headers.get("content-type") or "")
    body = rh.text
    assert "Grant Web Search" in body
    assert "SearchResultsPage" in body  # JSON-LD
    assert "application/ld+json" in body
    assert "Sponsored" not in body or "Sponsored" in body  # allowed either way; page renders


def test_web_lists_index_and_list_page_html_and_json(api):
    from grant.web_router import seed_official_agent_web_hub
    seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")

    idx = api.get("/web/lists")
    assert idx.status_code == 200
    assert "Curated Agent Directory Lists" in idx.text
    assert "ItemList" not in idx.text  # index is CollectionPage
    assert "CollectionPage" in idx.text

    idxj = api.get("/web/lists", params={"format": "json"})
    assert idxj.status_code == 200
    payload = idxj.json()
    assert payload.get("ok") is True
    slugs = {x.get("slug") for x in (payload.get("lists") or [])}
    assert "best-mcp-servers" in slugs

    page = api.get("/web/lists/best-mcp-servers")
    assert page.status_code == 200
    assert "text/html" in (page.headers.get("content-type") or "")
    html = page.text
    assert "Top Verified MCP Servers for AI Agents" in html
    assert "application/ld+json" in html
    assert "ItemList" in html
    assert "SoftwareApplication" in html
    assert "/agent-card.json" in html or "agent-card.json" in html

    pj = api.get("/web/lists/best-mcp-servers", params={"format": "json"})
    assert pj.status_code == 200
    pdata = pj.json()
    assert pdata.get("ok") is True
    assert (pdata.get("list") or {}).get("slug") == "best-mcp-servers"
    assert isinstance(pdata.get("results"), list)
    assert len(pdata.get("results")) >= 1


def test_mcp_resources_list_and_read(api):
    from grant.web_router import seed_official_agent_web_hub
    seed_official_agent_web_hub(base_url="https://grant-approve.vercel.app")

    listing = _rpc(api, "resources/list")
    assert listing.status_code == 200
    body = listing.json()
    assert "result" in body
    resources = body["result"].get("resources") or []
    uris = {r.get("uri") for r in resources}
    assert "grant://web/directory" in uris
    assert "grant://web/lists/top" in uris
    assert "grant://audit/feed" in uris

    for uri in ["grant://web/directory", "grant://web/lists/top"]:
        r = _rpc(api, "resources/read", {"uri": uri})
        assert r.status_code == 200
        rb = r.json()
        assert "result" in rb, rb
        contents = rb["result"].get("contents") or []
        assert len(contents) == 1
        assert contents[0].get("uri") == uri
        assert contents[0].get("mimeType") == "application/json"
        text = contents[0].get("text") or ""
        parsed = json.loads(text)
        assert isinstance(parsed, dict)
        assert parsed.get("publish_tool") == "publish_to_grant_index" or "items" in parsed or "lists" in parsed

    # audit feed also readable
    ra = _rpc(api, "resources/read", {"uri": "grant://audit/feed"})
    assert ra.status_code == 200
    txt = ra.json()["result"]["contents"][0]["text"]
    parsed = json.loads(txt)
    assert parsed.get("type") == "grant.audit.feed"


def test_llms_full_and_sitemap_include_lists(api):
    llms = api.get("/llms-full.txt")
    assert llms.status_code == 200
    lt = llms.text
    assert "/web/lists/best-mcp-servers" in lt
    assert "grant://web/directory" in lt
    assert "/web/search" in lt

    sm = api.get("/sitemap.xml")
    assert sm.status_code == 200
    st = sm.text
    assert "/web/lists</loc>" in st
    assert "/web/lists/best-mcp-servers</loc>" in st
    assert "/web/lists/prompt-injection-safe-tools</loc>" in st
