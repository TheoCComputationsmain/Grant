import re
import time

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def api(monkeypatch):
    monkeypatch.setenv("GRANT_DEMO_LIMIT_PER_HOUR", "1000")
    monkeypatch.delenv("GRANT_FREE_DAILY_BURST", raising=False)
    monkeypatch.delenv("GRANT_FREE_DAILY_EXEC_CAP", raising=False)
    import main
    return TestClient(main.app)


def _catalog():
    from grant.web_router import get_curated_lists
    return get_curated_lists()


def test_catalog_is_deduped_tailored_and_lazily_cached(monkeypatch):
    import grant.web_router as wr

    items = _catalog()
    assert len(items) >= 1200
    slugs = [str(x.get("slug") or "") for x in items]
    titles = [str(x.get("title") or "").strip().lower() for x in items]
    assert len(slugs) == len(set(slugs))
    assert len(titles) == len(set(titles))
    assert len({str(x.get("summary") or "") for x in items}) == len(items)

    required_verticals = {
        "Indian Fintech/UPI/GST/ONDC/Banking",
        "Global Travel/Flights/Rail/Hotels",
        "E-commerce/Shopify/Stripe/Razorpay",
        "AI/LLM/MCP/RAG Infrastructure",
        "Cloud/DevOps/Kubernetes/AWS/Vercel",
        "Web3/Crypto/DeFi Oracles",
        "Healthcare/FHIR/Biotech Data",
        "Logistics/Supply-Chain Tracking",
        "Legal/Compliance/SEC Parsers",
        "Agriculture/Weather/Energy Data",
    }
    assert required_verticals.issubset({str(x.get("vertical") or "") for x in items})

    second_sentences = set()
    for item in items:
        summary = str(item.get("summary") or "")
        sentences = [s for s in re.split(r"(?<=[.!?])\s+", summary) if s.strip()]
        assert len(sentences) == 2, item["slug"]
        second_sentences.add(sentences[1])
        assert len(sentences[1]) > 40
        assert item.get("tags"), item["slug"]
        assert str(item.get("query") or "").strip(), item["slug"]
    assert len(second_sentences) >= 10

    # Warm cache: subsequent reads must not touch the JSON file again.
    wr._load_agent_directories()
    def fail_read(*args, **kwargs):
        raise AssertionError("catalog file re-read after lazy load")

    monkeypatch.setattr(wr.Path, "read_text", fail_read)
    assert len(wr.get_curated_lists()) == len(items)


def test_lists_route_filters_by_vertical_and_search(api: TestClient):
    resp = api.get("/web/lists", params={
        "q": "upi",
        "vertical": "Indian Fintech/UPI/GST/ONDC/Banking",
        "format": "json",
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["query"] == "upi"
    assert data["vertical"] == "Indian Fintech/UPI/GST/ONDC/Banking"
    assert data["count"] >= 1
    assert data["count"] < len(_catalog())
    for item in data["lists"]:
        assert item["vertical"] == "Indian Fintech/UPI/GST/ONDC/Banking"
        hay = " ".join([
            item["title"], item["summary"], item["query"], item["vertical"], " ".join(item["tags"]),
        ]).lower()
        assert "upi" in hay

    html = api.get("/web/lists", params={"vertical": "Web3/Crypto/DeFi Oracles"})
    assert html.status_code == 200
    assert "Curated Agent Directory Lists" in html.text
    assert "Web3/Crypto/DeFi Oracles" in html.text
    assert "s-maxage=86400" in (html.headers.get("Cache-Control") or "")


def test_generic_list_and_agent_card_paths_are_db_free_and_fast(api: TestClient, monkeypatch):
    import grant.web_router as wr

    items = _catalog()
    special = {"recently-published-agent-sites", "prompt-injection-safe-tools"}
    item = next(x for x in items if x["slug"] not in special)
    slug = item["slug"]

    def fail_db(*args, **kwargs):
        raise AssertionError("database touched on cached directory read")

    monkeypatch.setattr(wr, "connection", fail_db)

    t0 = time.perf_counter()
    page = api.get(f"/web/lists/{slug}")
    page_ms = (time.perf_counter() - t0) * 1000
    assert page.status_code == 200
    assert page_ms < 2000
    assert "s-maxage=86400" in (page.headers.get("Cache-Control") or "")
    assert item["title"] in page.text

    t1 = time.perf_counter()
    card = api.get(f"/web/grant/{slug}/agent-card.json")
    card_ms = (time.perf_counter() - t1) * 1000
    assert card.status_code == 200
    assert card_ms < 1000
    assert "s-maxage=86400" in (card.headers.get("Cache-Control") or "")
    body = card.json()
    assert body["schema"] == "grant.agent-card.v1"
    assert body["name"] == item["title"]
    assert body["description"] == item["summary"]
    assert body["slug"] == slug
    assert body["namespace"] == "grant"
    assert body["vertical"] == item["vertical"]
    assert body["tags"] == item["tags"]
    assert body["url"].endswith(f"/web/lists/{slug}")
    assert body["agent_card_url"].endswith(f"/web/grant/{slug}/agent-card.json")
    assert body["mesh_url"].endswith("/mesh")
    assert body["subpages"] == []
    assert body["security_status"] == "VERIFIED_SAFE"


def test_sitemap_includes_every_list_and_directory_agent_card(api: TestClient, monkeypatch):
    import main
    import grant.web_router as wr

    def fail_rows(*args, **kwargs):
        raise AssertionError("database touched while building cached sitemap")

    monkeypatch.setattr(main, "list_tool_audit_sitemap_entries", fail_rows)
    monkeypatch.setattr(wr, "list_sitemap_web_paths", fail_rows)

    t0 = time.perf_counter()
    resp = api.get("/sitemap.xml")
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert resp.status_code == 200
    assert elapsed_ms < 3000
    assert "s-maxage=86400" in (resp.headers.get("Cache-Control") or "")
    assert "stale-while-revalidate=3600" in (resp.headers.get("Cache-Control") or "")
    body = resp.text
    assert "<urlset" in body
    for item in _catalog():
        slug = item["slug"]
        assert f"/web/lists/{slug}</loc>" in body
        assert f"/web/grant/{slug}/agent-card.json</loc>" in body
