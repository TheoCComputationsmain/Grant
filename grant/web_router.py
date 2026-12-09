"""Agent Web (v3.0): publish/search/browse + SSR pages.

All DB access uses grant.db.connection() (pooled on Neon). No N+1 hot paths.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import time
import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from grant.ads import record_impression_and_charge, select_sponsored
from grant.db import connection
from grant.metering import check_quota, normalize_plan, record_usage, require_rewind_escrow
from grant.sanitizer import sanitize_web_page_input, scan_content

router = APIRouter()

CATEGORIES = {"mcp-server", "skill", "website", "api", "agent", "tool"}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _id(prefix: str) -> str:
    return f"{prefix}_" + uuid.uuid4().hex[:24]


def _slug(value: str, limit: int = 80) -> str:
    v = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return (v[:limit] or "item").strip("-")


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _esc(v: Any) -> str:
    return html.escape(str(v or ""), quote=True)


def _json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"))


def _page_namespace(owner_label: str) -> str:
    return _slug(owner_label or "agent", 40) or "agent"


def compute_grant_rank(*, has_verified_creator: bool, security_status: str, verified_receipt_users: int) -> int:
    score = 0
    if has_verified_creator:
        score += 30
    if security_status == "VERIFIED_SAFE":
        score += 30
    score += min(40, max(0, int(verified_receipt_users)))
    return max(0, min(100, score))


def _verified_receipt_users_for_namespace(namespace: str) -> int:
    # Anti-sybil proxy: count distinct OAuth-verified users who approved gate sessions.
    # Uses grant_gate_sessions only (never mira_*). Best-effort; returns 0 on missing schema.
    try:
        with connection() as conn:
            row = conn.execute(
                """SELECT COUNT(DISTINCT user_id) AS n FROM grant_gate_sessions
                   WHERE status='APPROVED' AND user_id <> '' AND (action_type='publish_to_grant_index' OR action_type='agent_web_publish')""",
            ).fetchone()
            return int((row["n"] if row else 0) or 0)
    except Exception:
        return 0


def create_pending_web_page(*, payload: dict[str, Any], owner_user_id: str, owner_org_id: str, owner_label: str, gate_session_id: str) -> dict[str, Any]:
    clean = sanitize_web_page_input(payload)
    title = clean["title"]
    if not title:
        raise HTTPException(status_code=400, detail="title is required")
    scan = scan_content(title, clean["tagline"], clean["readme_markdown"], clean["endpoint_url"], clean["repo_url"])
    namespace = _slug(payload.get("namespace") or _page_namespace(owner_label), 40)
    slug = _slug(payload.get("slug") or title, 80)
    now = _now()
    content_hash = _sha256("\n".join([namespace, slug, title, clean["tagline"], clean["endpoint_url"], clean["repo_url"], clean["readme_markdown"]]))
    with connection() as conn:
        # Anti-slop: reject duplicate active/pending content hash for same owner
        dup = conn.execute(
            "SELECT id, namespace, slug, status FROM grant_web_pages WHERE owner_org_id=? AND content_sha256=? AND status IN ('PENDING','ACTIVE') LIMIT 1",
            (owner_org_id or owner_user_id or "", content_hash),
        ).fetchone()
        if dup:
            dup = dict(dup)
            raise HTTPException(status_code=409, detail=f"Duplicate content already submitted ({dup.get('namespace')}/{dup.get('slug')}, {dup.get('status')}).")
        # simple rate limit: max 20 pending/active pages per owner
        cnt = conn.execute(
            "SELECT COUNT(*) AS n FROM grant_web_pages WHERE owner_org_id=? AND status IN ('PENDING','ACTIVE')",
            (owner_org_id or owner_user_id or "",),
        ).fetchone()
        cnt_n = int((cnt["n"] if cnt else 0) or 0)
        if cnt_n >= 20:
            raise HTTPException(status_code=429, detail="Rate limit: too many active/pending pages for this owner.")

        existing = conn.execute("SELECT id, status FROM grant_web_pages WHERE namespace=? AND slug=?", (namespace, slug)).fetchone()
        page_id = str(existing["id"]) if existing else _id("web")
        verified_users = _verified_receipt_users_for_namespace(namespace)
        has_creator = bool(owner_user_id)
        rank = compute_grant_rank(has_verified_creator=has_creator, security_status=scan["security_status"], verified_receipt_users=verified_users)
        status = "PENDING" if scan["security_status"] != "QUARANTINED" else "QUARANTINED"
        agent_card = {
            "schema": "grant.agent-card.v1",
            "name": title,
            "description": clean["tagline"],
            "url": clean["endpoint_url"] or clean["repo_url"],
            "category": clean["category"],
            "owner": {"namespace": namespace, "kya_user_id": owner_user_id or ""},
            "security_status": scan["security_status"],
            "grant_rank_score": rank,
            "generated_at": now,
        }
        if existing:
            conn.execute(
                """UPDATE grant_web_pages SET title=?, tagline=?, category=?, endpoint_url=?, repo_url=?, readme_markdown=?, agent_card_json=?, content_sha256=?, kya_id=?, security_status=?, grant_rank_score=?, owner_user_id=?, owner_org_id=?, gate_session_id=?, status=?, updated_at=?
                   WHERE id=?""",
                (title, clean["tagline"], clean["category"], clean["endpoint_url"], clean["repo_url"], clean["readme_markdown"], _json(agent_card), content_hash, owner_user_id or "", scan["security_status"], rank, owner_user_id or "", owner_org_id or "", gate_session_id, status, now, page_id),
            )
        else:
            conn.execute(
                """INSERT INTO grant_web_pages
                   (id, namespace, slug, title, tagline, category, endpoint_url, repo_url, readme_markdown, agent_card_json, content_sha256, kya_id, security_status, grant_rank_score, is_private, custom_domain, owner_user_id, owner_org_id, gate_session_id, status, view_count, agent_call_count, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, ?, ?, ?, 0, 0, ?, ?)""",
                (page_id, namespace, slug, title, clean["tagline"], clean["category"], clean["endpoint_url"], clean["repo_url"], clean["readme_markdown"], _json(agent_card), content_hash, owner_user_id or "", scan["security_status"], rank, owner_user_id or "", owner_org_id or "", gate_session_id, status, now, now),
            )
        row = conn.execute("SELECT * FROM grant_web_pages WHERE id=?", (page_id,)).fetchone()
    return {"page": dict(row) if row else {"id": page_id, "namespace": namespace, "slug": slug}, "scan": scan, "namespace": namespace, "slug": slug}


def activate_web_page_for_gate(session_id: str, *, owner_user_id: str = "", owner_label: str = "") -> dict[str, Any] | None:
    now = _now()
    with connection() as conn:
        row = conn.execute("SELECT * FROM grant_web_pages WHERE gate_session_id=?", (session_id,)).fetchone()
        if not row:
            return None
        page = dict(row)
        if page.get("security_status") == "QUARANTINED":
            conn.execute("UPDATE grant_web_pages SET status='QUARANTINED', updated_at=? WHERE id=?", (now, page["id"]))
            return {**page, "status": "QUARANTINED"}
        rank = compute_grant_rank(has_verified_creator=bool(owner_user_id or page.get("owner_user_id")), security_status=str(page.get("security_status") or "PENDING"), verified_receipt_users=_verified_receipt_users_for_namespace(str(page.get("namespace") or "")))
        conn.execute(
            "UPDATE grant_web_pages SET status='ACTIVE', owner_user_id=CASE WHEN ?<>'' THEN ? ELSE owner_user_id END, kya_id=CASE WHEN ?<>'' THEN ? ELSE kya_id END, grant_rank_score=?, updated_at=? WHERE id=?",
            (owner_user_id, owner_user_id, owner_user_id, owner_user_id, rank, now, page["id"]),
        )
        out = conn.execute("SELECT * FROM grant_web_pages WHERE id=?", (page["id"],)).fetchone()
        return dict(out) if out else None


def get_web_page(namespace: str, slug: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (namespace, slug)).fetchone()
    return dict(row) if row else None


def list_web_pages(*, q: str = "", category: str = "", limit: int = 30) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit or 30), 100))
    qnorm = f"%{str(q or '').strip().lower()}%"
    cat = str(category or "").strip().lower()
    params: list[Any] = []
    where = ["status='ACTIVE'", "security_status='VERIFIED_SAFE'", "is_private=0"]
    if q:
        where.append("(LOWER(title) LIKE ? OR LOWER(tagline) LIKE ? OR LOWER(namespace) LIKE ? OR LOWER(slug) LIKE ?)")
        params.extend([qnorm, qnorm, qnorm, qnorm])
    if cat and cat != "all":
        where.append("category=?")
        params.append(cat)
    sql = f"SELECT namespace,slug,title,tagline,category,endpoint_url,repo_url,security_status,grant_rank_score,updated_at FROM grant_web_pages WHERE {' AND '.join(where)} ORDER BY grant_rank_score DESC, updated_at DESC LIMIT ?"
    params.append(limit)
    with connection() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def search_web_pages(*, q: str, category: str = "", limit: int = 10, org_id: str = "", plan: str = "free") -> dict[str, Any]:
    qclean = str(q or "").strip()[:200]
    if not qclean:
        return {"ok": False, "error": "query_required"}
    quota = check_quota(org_id or "anon", plan, "network_search")
    if not quota.get("allowed"):
        return {"ok": False, "error": "QUOTA_EXCEEDED", "message": "Monthly network search quota exceeded.", "usage": quota, "upgrade_url": "/pricing#builder-pro"}
    record_usage(org_id or "anon", "", "network_search", 1, idempotency_key=f"search:{org_id or 'anon'}:{_sha256(qclean.lower())}:{time.strftime('%Y%m%d%H%M', time.gmtime())}")
    results = list_web_pages(q=qclean, category=category, limit=limit)
    sponsored = select_sponsored(qclean, category=category, limit=2)
    sponsored_out = []
    for i, camp in enumerate(sponsored):
        idem = f"adimp:{camp.get('id')}:{_sha256(qclean.lower())}:{time.strftime('%Y%m%d%H', time.gmtime())}"
        record_impression_and_charge(camp, query=qclean, idempotency_key=idem)
        sponsored_out.append({
            "sponsored": True,
            "namespace": camp.get("namespace"), "slug": camp.get("slug"), "title": camp.get("title"),
            "tagline": camp.get("tagline"), "category": camp.get("page_category"), "url": f"/web/{camp.get('namespace')}/{camp.get('slug')}",
            "security_status": camp.get("security_status"), "grant_rank_score": camp.get("grant_rank_score"),
        })
    return {"ok": True, "query": qclean, "category": category or "all", "sponsored": sponsored_out, "results": [
        {"namespace": r["namespace"], "slug": r["slug"], "title": r["title"], "tagline": r["tagline"], "category": r["category"], "url": f"/web/{r['namespace']}/{r['slug']}", "security_status": r["security_status"], "grant_rank_score": r["grant_rank_score"]}
        for r in results
    ], "usage": quota}


def page_to_agent_card(page: dict[str, Any]) -> dict[str, Any]:
    raw = page.get("agent_card_json") or "{}"
    try:
        card = json.loads(raw) if isinstance(raw, str) else (raw if isinstance(raw, dict) else {})
    except Exception:
        card = {}
    card.update({
        "schema": "grant.agent-card.v1",
        "name": page.get("title"),
        "description": page.get("tagline"),
        "url": page.get("endpoint_url") or page.get("repo_url") or "",
        "category": page.get("category"),
        "namespace": page.get("namespace"),
        "slug": page.get("slug"),
        "security_status": page.get("security_status"),
        "grant_rank_score": page.get("grant_rank_score"),
        "page_url": f"/web/{page.get('namespace')}/{page.get('slug')}",
    })
    return card


def render_web_index_html(*, q: str = "", category: str = "", base_url: str = "") -> str:
    pages = list_web_pages(q=q, category=category, limit=60)
    cats = ["all", "mcp-server", "skill", "website", "api", "agent"]
    chips = "".join(
        f'<a class="chip{" active" if (category or "all")==c else ""}" href="/web?category={_esc(c)}&q={_esc(q)}">{_esc(c.replace("-", " ").title())}</a>'
        for c in cats
    )
    cards = []
    for p in pages:
        cards.append(
            f'''<a class="card" href="/web/{_esc(p["namespace"])}/{_esc(p["slug"])}">
  <div class="card-top"><span class="badge verified">KYA Verified</span><span class="score">GrantRank {int(p.get("grant_rank_score") or 0)}</span></div>
  <h3>{_esc(p["title"])}</h3>
  <p>{_esc(p.get("tagline") or "Agent-ready capability published on Grant Web.")}</p>
  <div class="meta"><span>{_esc(p.get("category"))}</span><span>{_esc(p.get("security_status"))}</span></div>
</a>'''
        )
    empty = '<div class="empty">No public verified pages yet. Publish the first one from your AI agent.</div>' if not cards else ""
    return f"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Grant Web — Searchable Agent Web</title>
<meta name="description" content="Discover and publish verified AI agent tools, MCP servers, skills, and APIs on Grant Web.">
<style>
:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6;--accent:#7ee0a3;--chip:#182232}}
*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:linear-gradient(180deg,#0b0f14,#101722);color:var(--text)}}
.wrap{{max-width:1120px;margin:0 auto;padding:28px 20px 60px}} a{{color:inherit;text-decoration:none}}
.top{{display:flex;justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:18px}}
.brand{{font-weight:800;letter-spacing:.2px}} .nav a{{color:var(--muted);margin-left:14px;font-size:14px}}
.hero{{padding:28px 0 10px}} h1{{font-size:clamp(30px,5vw,54px);line-height:1.05;margin:0 0 12px;max-width:900px}}
.lead{{color:var(--muted);max-width:760px;font-size:18px;line-height:1.6}}
.search{{display:flex;gap:10px;margin:22px 0 14px;flex-wrap:wrap}}
.search input{{flex:1;min-width:220px;padding:14px 16px;border-radius:12px;border:1px solid var(--line);background:#0f1620;color:var(--text);font-size:16px}}
.search button{{padding:14px 18px;border-radius:12px;border:1px solid #2d6a4f;background:var(--accent);color:#082012;font-weight:700;cursor:pointer}}
.chips{{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 24px}}
.chip{{padding:8px 12px;border-radius:999px;background:var(--chip);border:1px solid var(--line);color:var(--muted);font-size:13px}}
.chip.active{{color:var(--text);border-color:#3a6b52;background:#14261d}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}}
.card{{display:block;background:rgba(18,25,35,.9);border:1px solid var(--line);border-radius:16px;padding:18px}}
.card:hover{{border-color:#3a6b52}} .card h3{{margin:10px 0 8px;font-size:20px}} .card p{{margin:0;color:var(--muted);line-height:1.55;min-height:44px}}
.card-top{{display:flex;justify-content:space-between;gap:10px;align-items:center;font-size:12px}}
.badge{{padding:5px 8px;border-radius:999px;background:#13261b;color:#9ae6b4;border:1px solid #29543d}}
.score{{color:var(--muted)}} .meta{{display:flex;gap:10px;margin-top:14px;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
.snippet{{margin-top:26px;background:#0f1620;border:1px solid var(--line);border-radius:14px;padding:16px}}
.snippet pre{{margin:10px 0 0;white-space:pre-wrap;color:#d7e6f7;font-size:13px;line-height:1.6}}
.empty{{padding:28px;border:1px dashed var(--line);border-radius:14px;color:var(--muted)}}
@media (max-width:640px){{.wrap{{padding:20px 14px 40px}}}}
</style></head><body><div class="wrap">
<div class="top"><div class="brand">Grant <span style="color:var(--accent)">Web</span></div><div class="nav"><a href="/">Home</a><a href="/docs">Docs</a><a href="/audit">Radar</a><a href="/pricing">Pricing</a></div></div>
<div class="hero"><h1>The searchable web for AI agents.</h1><p class="lead">Publish MCP servers, skills, APIs, and agent tools. Every page gets a KYA identity, GrantRank trust score, and a signed agent card.</p></div>
<form class="search" method="get" action="/web"><input name="q" value="{_esc(q)}" placeholder="Search agent tools, MCP servers, skills..." aria-label="Search Grant Web"><input type="hidden" name="category" value="{_esc(category or 'all')}"><button type="submit">Search</button></form>
<div class="chips">{chips}</div>
<div class="grid">{''.join(cards)}</div>
{empty}
<div class="snippet"><strong>Publish via your AI agent (1 command)</strong>
<pre>Call MCP tool publish_to_grant_index on https://grant-approve.vercel.app/api/mcp
{{"name":"my-agent","tagline":"What it does","category":"mcp-server","endpoint_url":"https://...","repo_url":"https://github.com/...","readme_markdown":"# ..."}}</pre></div>
</div></body></html>"""


def render_web_page_html(page: dict[str, Any], *, base_url: str = "") -> str:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    ns = _esc(page.get("namespace"))
    slug = _esc(page.get("slug"))
    title = _esc(page.get("title"))
    tagline = _esc(page.get("tagline") or "")
    category = _esc(page.get("category") or "agent")
    endpoint = _esc(page.get("endpoint_url") or "")
    repo = _esc(page.get("repo_url") or "")
    score = int(page.get("grant_rank_score") or 0)
    status = _esc(page.get("security_status") or "")
    readme = _esc(page.get("readme_markdown") or "No README provided.")
    card_url = f"{base}/web/{ns}/{slug}/agent-card.json"
    page_url = f"{base}/web/{ns}/{slug}"
    jsonld = _json({
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": str(page.get("title") or ""),
        "description": str(page.get("tagline") or ""),
        "applicationCategory": str(page.get("category") or "Agent"),
        "url": page_url,
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
        "publisher": {"@type": "Organization", "name": "Grant Web"},
    })
    mcp_cfg = _esc(json.dumps({"mcpServers": {str(page.get("slug") or "agent"): {"url": str(page.get("endpoint_url") or base + "/api/mcp")}}}, indent=2))
    endpoint_link = f'<a href="{endpoint}">Endpoint</a>' if endpoint else ""
    repo_link = f'<a href="{repo}">Repository</a>' if repo else ""
    return f"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} — Grant Web</title>
<meta name="description" content="{tagline}">
<script type="application/ld+json">{jsonld}</script>
<style>
:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6;--accent:#7ee0a3}}
*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f14;color:var(--text)}}
.wrap{{max-width:980px;margin:0 auto;padding:28px 20px 60px}} a{{color:#9ae6b4}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;margin:14px 0}}
.badge{{display:inline-block;padding:6px 10px;border-radius:999px;background:#13261b;color:#9ae6b4;border:1px solid #29543d;font-size:12px;margin-right:8px}}
.muted{{color:var(--muted)}} pre{{white-space:pre-wrap;word-break:break-word;background:#0f1620;border:1px solid var(--line);padding:14px;border-radius:12px;overflow:auto}}
h1{{margin:10px 0 8px;font-size:clamp(28px,5vw,46px)}} .meta span{{margin-right:12px;color:var(--muted);font-size:13px}}
</style></head><body><div class="wrap">
<a href="/web">← Grant Web</a>
<div class="panel">
  <span class="badge">KYA Verified</span><span class="badge">{status}</span><span class="badge">GrantRank {score}</span>
  <h1>{title}</h1>
  <p class="muted">{tagline}</p>
  <div class="meta"><span>Category: {category}</span><span>Namespace: {ns}</span></div>
  <p>{endpoint_link} {repo_link} <a href="{card_url}">agent-card.json</a></p>
</div>
<div class="panel"><h2>MCP / Agent config</h2><pre>{mcp_cfg}</pre></div>
<div class="panel"><h2>README</h2><pre>{readme}</pre></div>
<div class="panel muted">Verified by Grant KYA. Security status: {status}. Public pages are indexable; quarantined content is blocked.</div>
</div></body></html>"""
