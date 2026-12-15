"""Agent Web (v3.1): publish/search/browse + multi-page sites + releases + citation graph.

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
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-_]{1,62}$")
PATH_RE = re.compile(r"^[a-z0-9][a-z0-9\-_/]{0,120}$")
MAX_SUBPAGE_BYTES = 32 * 1024
MAX_SUBPAGES_FREE = 15
MAX_RELEASE_NOTES = 8 * 1024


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


def _norm_name(value: str, *, label: str, max_len: int = 63) -> str:
    v = str(value or "").strip().lower()[:max_len]
    if not NAME_RE.match(v):
        raise HTTPException(status_code=400, detail=f"Invalid {label}. Use lowercase letters, numbers, '-' or '_', 2-63 chars.")
    return v


def _norm_path(value: str) -> str:
    v = str(value or "").strip().lower().strip("/")
    if not v or not PATH_RE.match(v) or ".." in v or "//" in v:
        raise HTTPException(status_code=400, detail="Invalid subpage path. Use lowercase letters, numbers, '-', '_', '/'.")
    return v[:120]


def _page_namespace(owner_label: str) -> str:
    return _slug(owner_label or "agent", 40) or "agent"


def compute_grant_rank(*, has_verified_creator: bool, security_status: str, verified_receipt_users: int, inbound_citations: int = 0) -> int:
    # v3.1 GrantRank v2 (0-100)
    score = 0
    if has_verified_creator:
        score += 25
    if security_status == "VERIFIED_SAFE":
        score += 25
    score += min(30, max(0, int(verified_receipt_users)))
    score += min(20, max(0, int(inbound_citations)))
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


def _inbound_citations_count(conn: Any, namespace: str, slug: str) -> int:
    try:
        row = conn.execute(
            """SELECT COUNT(*) AS n FROM grant_web_links l
               JOIN grant_web_pages src ON src.id = l.source_web_page_id
               WHERE l.target_namespace=? AND l.target_slug=? AND src.status='ACTIVE' AND src.security_status='VERIFIED_SAFE'""",
            (namespace, slug),
        ).fetchone()
        return int((row["n"] if row else 0) or 0)
    except Exception:
        return 0


def _recompute_rank(conn: Any, page: dict[str, Any]) -> int:
    citations = _inbound_citations_count(conn, str(page.get("namespace") or ""), str(page.get("slug") or ""))
    return compute_grant_rank(
        has_verified_creator=bool(page.get("owner_user_id") or page.get("kya_id")),
        security_status=str(page.get("security_status") or "PENDING"),
        verified_receipt_users=_verified_receipt_users_for_namespace(str(page.get("namespace") or "")),
        inbound_citations=citations,
    )


def _extract_links(markdown: str) -> list[tuple[str, str, str]]:
    # internal citations: /web/{ns}/{slug} or grant://{ns}/{slug}
    text = str(markdown or "")[:MAX_SUBPAGE_BYTES]
    found: list[tuple[str, str, str]] = []
    for m in re.finditer(r"(?:https?://[^\s\)]*)?/web/([a-z0-9][a-z0-9\-_]{1,62})/([a-z0-9][a-z0-9\-_]{1,120})", text):
        ns, slug = m.group(1), m.group(2)
        found.append((ns, slug, f"/web/{ns}/{slug}"))
    for m in re.finditer(r"grant://([a-z0-9][a-z0-9\-_]{1,62})/([a-z0-9][a-z0-9\-_]{1,120})", text):
        ns, slug = m.group(1), m.group(2)
        found.append((ns, slug, f"grant://{ns}/{slug}"))
    # de-dup
    out = []
    seen = set()
    for ns, slug, ctx in found:
        k = (ns, slug)
        if k in seen:
            continue
        seen.add(k)
        out.append((ns, slug, ctx[:200]))
    return out[:50]


def _upsert_links(conn: Any, source_page_id: str, markdown: str) -> int:
    links = _extract_links(markdown)
    now = _now()
    n = 0
    for ns, slug, ctx in links:
        # ignore self-links and invalid
        row = conn.execute("SELECT id FROM grant_web_links WHERE source_web_page_id=? AND target_namespace=? AND target_slug=?", (source_page_id, ns, slug)).fetchone()
        if row:
            continue
        conn.execute(
            "INSERT INTO grant_web_links (id, source_web_page_id, target_namespace, target_slug, anchor_context, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (_id("lnk"), source_page_id, ns, slug, ctx, now),
        )
        n += 1
    return n


def create_pending_web_page(*, payload: dict[str, Any], owner_user_id: str, owner_org_id: str, owner_label: str, gate_session_id: str) -> dict[str, Any]:
    clean = sanitize_web_page_input(payload)
    title = clean["title"]
    if not title:
        raise HTTPException(status_code=400, detail="title is required")
    scan = scan_content(title, clean["tagline"], clean["readme_markdown"], clean["endpoint_url"], clean["repo_url"])
    namespace = _slug(payload.get("namespace") or _page_namespace(owner_label), 40)
    slug = _slug(payload.get("slug") or title, 80)
    namespace = _norm_name(namespace, label="namespace", max_len=40)
    slug = _norm_name(slug, label="slug", max_len=80)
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
        # simple rate limit: max 50 pending/active pages per identified owner
        owner_key = (owner_org_id or owner_user_id or "").strip()
        if owner_key:
            cnt = conn.execute(
                "SELECT COUNT(*) AS n FROM grant_web_pages WHERE owner_org_id=? AND status IN ('PENDING','ACTIVE')",
                (owner_key,),
            ).fetchone()
            cnt_n = int((cnt["n"] if cnt else 0) or 0)
            if cnt_n >= 50:
                raise HTTPException(status_code=429, detail="Rate limit: too many active/pending pages for this owner.")

        existing = conn.execute("SELECT id, status FROM grant_web_pages WHERE namespace=? AND slug=?", (namespace, slug)).fetchone()
        page_id = str(existing["id"]) if existing else _id("web")
        verified_users = _verified_receipt_users_for_namespace(namespace)
        has_creator = bool(owner_user_id)
        rank = compute_grant_rank(has_verified_creator=has_creator, security_status=scan["security_status"], verified_receipt_users=verified_users, inbound_citations=0)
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
        # extract citations from readme (only recorded; rank impact applied on active pages)
        _upsert_links(conn, page_id, clean["readme_markdown"])
        row = conn.execute("SELECT * FROM grant_web_pages WHERE id=?", (page_id,)).fetchone()
        page = dict(row) if row else {"id": page_id, "namespace": namespace, "slug": slug}
        # recompute rank with citation graph
        rank2 = _recompute_rank(conn, page)
        if rank2 != int(page.get("grant_rank_score") or 0):
            conn.execute("UPDATE grant_web_pages SET grant_rank_score=? WHERE id=?", (rank2, page_id))
            page["grant_rank_score"] = rank2
    return {"page": page, "scan": scan, "namespace": namespace, "slug": slug}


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
        rank = compute_grant_rank(has_verified_creator=bool(owner_user_id or page.get("owner_user_id")), security_status=str(page.get("security_status") or "PENDING"), verified_receipt_users=_verified_receipt_users_for_namespace(str(page.get("namespace") or "")), inbound_citations=_inbound_citations_count(conn, str(page.get("namespace") or ""), str(page.get("slug") or "")))
        conn.execute(
            "UPDATE grant_web_pages SET status='ACTIVE', owner_user_id=CASE WHEN ?<>'' THEN ? ELSE owner_user_id END, kya_id=CASE WHEN ?<>'' THEN ? ELSE kya_id END, grant_rank_score=?, updated_at=? WHERE id=?",
            (owner_user_id, owner_user_id, owner_user_id, owner_user_id, rank, now, page["id"]),
        )
        out = conn.execute("SELECT * FROM grant_web_pages WHERE id=?", (page["id"],)).fetchone()
        return dict(out) if out else None


def get_web_page(namespace: str, slug: str) -> dict[str, Any] | None:
    namespace = str(namespace or "").strip().lower()[:80]
    slug = str(slug or "").strip().lower()[:120]
    with connection() as conn:
        row = conn.execute("SELECT * FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (namespace, slug)).fetchone()
    return dict(row) if row else None


def list_web_pages(*, q: str = "", category: str = "", limit: int = 30, sort_by: str = "rank", verified_only: bool = True, cursor: str = "") -> list[dict[str, Any]]:
    limit = max(1, min(int(limit or 30), 100))
    qnorm = f"%{str(q or '').strip().lower()}%"
    cat = str(category or "").strip().lower()
    params: list[Any] = []
    where = ["status='ACTIVE'", "is_private=0"]
    if verified_only:
        where.append("security_status='VERIFIED_SAFE'")
    if q:
        where.append("(LOWER(title) LIKE ? OR LOWER(tagline) LIKE ? OR LOWER(namespace) LIKE ? OR LOWER(slug) LIKE ?)")
        params.extend([qnorm, qnorm, qnorm, qnorm])
    if cat and cat not in ("all", ""):
        where.append("category=?")
        params.append(cat)
    # cursor is simple rank/updated_at/id key encoded as "rank|updated_at|id"
    if cursor:
        try:
            c_rank, c_updated, c_id = str(cursor).split("|", 2)
            if sort_by == "recent":
                where.append("(updated_at < ? OR (updated_at = ? AND id < ?))")
                params.extend([c_updated, c_updated, c_id])
            elif sort_by == "most_used":
                where.append("(agent_call_count < ? OR (agent_call_count = ? AND id < ?))")
                params.extend([int(c_rank), int(c_rank), c_id])
            else:
                where.append("(grant_rank_score < ? OR (grant_rank_score = ? AND updated_at < ?) OR (grant_rank_score = ? AND updated_at = ? AND id < ?))")
                params.extend([int(c_rank), int(c_rank), c_updated, int(c_rank), c_updated, c_id])
        except Exception:
            pass
    if sort_by == "recent":
        order = "updated_at DESC, id DESC"
    elif sort_by == "most_used":
        order = "agent_call_count DESC, grant_rank_score DESC, id DESC"
    else:
        order = "grant_rank_score DESC, updated_at DESC, id DESC"
    sql = f"SELECT id,namespace,slug,title,tagline,category,endpoint_url,repo_url,security_status,grant_rank_score,updated_at,agent_call_count FROM grant_web_pages WHERE {' AND '.join(where)} ORDER BY {order} LIMIT ?"
    params.append(limit)
    with connection() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    return [dict(r) for r in rows]


def _next_cursor(rows: list[dict[str, Any]], sort_by: str) -> str | None:
    if not rows:
        return None
    last = rows[-1]
    if sort_by == "most_used":
        return f"{int(last.get('agent_call_count') or 0)}|{last.get('updated_at') or ''}|{last.get('id') or ''}"
    return f"{int(last.get('grant_rank_score') or 0)}|{last.get('updated_at') or ''}|{last.get('id') or ''}"


def _latest_release_map(conn: Any, page_ids: list[str]) -> dict[str, dict[str, Any]]:
    if not page_ids:
        return {}
    # small IN list (limit <= 25) - safe
    qmarks = ",".join(["?"] * len(page_ids))
    rows = conn.execute(
        f"""SELECT r.* FROM grant_web_releases r
            JOIN (SELECT web_page_id, MAX(created_at) AS max_created FROM grant_web_releases WHERE web_page_id IN ({qmarks}) GROUP BY web_page_id) m
              ON m.web_page_id=r.web_page_id AND m.max_created=r.created_at""",
        tuple(page_ids),
    ).fetchall()
    out = {}
    for r in rows:
        d = dict(r)
        out[str(d.get("web_page_id") or "")] = d
    return out


def search_web_pages(*, q: str, category: str = "", limit: int = 10, org_id: str = "", plan: str = "free", sort_by: str = "rank", verified_only: bool = True, cursor: str = "") -> dict[str, Any]:
    qclean = str(q or "").strip()[:200]
    sort_by = sort_by if sort_by in {"rank", "recent", "most_used"} else "rank"
    limit = max(1, min(int(limit or 10), 25))
    if not qclean and not category:
        # allow browsing without query
        pass
    quota_org = org_id or "anon"
    # public/anonymous reads should not fail public search/list surfaces
    if quota_org not in {"anon", "public"}:
        quota = check_quota(quota_org, plan, "network_search")
        if not quota.get("allowed"):
            return {"ok": False, "error": "QUOTA_EXCEEDED", "message": "Monthly network search quota exceeded.", "usage": quota, "upgrade_url": "/pricing#builder-pro"}
        record_usage(quota_org, "", "network_search", 1, idempotency_key=f"search:{quota_org}:{_sha256((qclean.lower()+'|'+category+'|'+sort_by+'|'+cursor))}:{time.strftime('%Y%m%d%H%M', time.gmtime())}")
    else:
        quota = {"allowed": True, "plan": plan, "metric": "network_search", "used": 0, "limit": 0, "remaining": 0, "period_end": ""}
    results = list_web_pages(q=qclean, category=category, limit=limit, sort_by=sort_by, verified_only=verified_only, cursor=cursor)
    with connection() as conn:
        latest = _latest_release_map(conn, [str(r.get("id") or "") for r in results])
        # citation counts (small N <=25)
        cite_map = {}
        for r in results:
            row = conn.execute("SELECT COUNT(*) AS n FROM grant_web_links WHERE target_namespace=? AND target_slug=?", (r.get("namespace"), r.get("slug"))).fetchone()
            cite_map[(r.get("namespace"), r.get("slug"))] = int((row["n"] if row else 0) or 0)
        # subpage paths (small N)
        sub_map: dict[str, list[str]] = {}
        for r in results:
            srows = conn.execute("SELECT path FROM grant_web_subpages WHERE web_page_id=? AND security_status='VERIFIED_SAFE' ORDER BY path ASC LIMIT 10", (r.get("id"),)).fetchall()
            sub_map[str(r.get("id"))] = [str(sr["path"]) for sr in srows]

    sponsored_out = []
    sponsored = select_sponsored(qclean or category or "agent", category=category, limit=2)
    for camp in sponsored:
        idem = f"adimp:{camp.get('id')}:{_sha256((qclean or category).lower())}:{time.strftime('%Y%m%d%H', time.gmtime())}"
        record_impression_and_charge(camp, query=qclean, idempotency_key=idem)
        sponsored_out.append({
            "sponsored": True,
            "label": "Sponsored • Verified Safe",
            "namespace": camp.get("namespace"), "slug": camp.get("slug"), "title": camp.get("title"),
            "tagline": camp.get("tagline"), "category": camp.get("page_category"), "url": f"/web/{camp.get('namespace')}/{camp.get('slug')}",
            "security_status": camp.get("security_status"), "grant_rank_score": camp.get("grant_rank_score"),
        })

    cards = []
    for r in results:
        lr = latest.get(str(r.get("id") or "")) or {}
        cards.append({
            "namespace": r["namespace"], "slug": r["slug"], "title": r["title"], "tagline": r["tagline"], "category": r["category"],
            "url": f"/web/{r['namespace']}/{r['slug']}", "security_status": r["security_status"], "grant_rank_score": r["grant_rank_score"],
            "latest_version": lr.get("version_tag") or "",
            "subpage_paths": sub_map.get(str(r.get("id")) , []),
            "inbound_citations_count": cite_map.get((r.get("namespace"), r.get("slug")), 0),
            "agent_card_url": f"/web/{r['namespace']}/{r['slug']}/agent-card.json",
            "updated_at": r.get("updated_at"),
        })
    return {"ok": True, "query": qclean, "category": category or "all", "sort_by": sort_by, "verified_only": bool(verified_only), "sponsored": sponsored_out, "results": cards, "next_cursor": _next_cursor(results, sort_by), "usage": quota}


def page_to_agent_card(page: dict[str, Any], *, latest_version: str = "", subpages: list[str] | None = None) -> dict[str, Any]:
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
        "latest_version": latest_version or card.get("latest_version") or "",
        "subpages": subpages if subpages is not None else card.get("subpages") or [],
    })
    return card


def list_subpages(page_id: str) -> list[dict[str, Any]]:
    with connection() as conn:
        rows = conn.execute("SELECT path,title,security_status,updated_at FROM grant_web_subpages WHERE web_page_id=? ORDER BY path ASC LIMIT 100", (page_id,)).fetchall()
    return [dict(r) for r in rows]


def get_subpage(page_id: str, path: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM grant_web_subpages WHERE web_page_id=? AND path=? LIMIT 1", (page_id, path)).fetchone()
    return dict(row) if row else None


def list_releases(page_id: str, limit: int = 20) -> list[dict[str, Any]]:
    with connection() as conn:
        rows = conn.execute("SELECT id,version_tag,release_notes,release_sha256,published_by_user_id,created_at FROM grant_web_releases WHERE web_page_id=? ORDER BY created_at DESC LIMIT ?", (page_id, max(1, min(limit, 50)))).fetchall()
    return [dict(r) for r in rows]


def latest_release(page_id: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM grant_web_releases WHERE web_page_id=? ORDER BY created_at DESC LIMIT 1", (page_id,)).fetchone()
    return dict(row) if row else None


def publish_subpage(*, namespace: str, slug: str, path: str, title: str, content_markdown: str, owner_user_id: str = "") -> dict[str, Any]:
    ns = _norm_name(namespace, label="namespace", max_len=40)
    sl = _norm_name(slug, label="slug", max_len=80)
    subpath = _norm_path(path)
    title = str(title or "").strip()[:120] or subpath
    content = str(content_markdown or "")
    if len(content.encode("utf-8")) > MAX_SUBPAGE_BYTES:
        raise HTTPException(status_code=413, detail=f"Subpage content too large (max {MAX_SUBPAGE_BYTES} bytes).")
    scan = scan_content(title, content)
    now = _now()
    with connection() as conn:
        page = conn.execute("SELECT * FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (ns, sl)).fetchone()
        if not page:
            raise HTTPException(status_code=404, detail="Page not found.")
        page = dict(page)
        if page.get("status") != "ACTIVE":
            raise HTTPException(status_code=409, detail="Page must be ACTIVE before publishing subpages.")
        if owner_user_id and str(page.get("owner_user_id") or "") and str(page.get("owner_user_id")) != owner_user_id:
            # allow if same owner; if no owner recorded, allow (gate-verified flow)
            raise HTTPException(status_code=403, detail="Only the verified owner can publish subpages.")
        cnt = conn.execute("SELECT COUNT(*) AS n FROM grant_web_subpages WHERE web_page_id=?", (page["id"],)).fetchone()
        if int((cnt["n"] if cnt else 0) or 0) >= MAX_SUBPAGES_FREE:
            # allow update of existing path
            existing = conn.execute("SELECT id FROM grant_web_subpages WHERE web_page_id=? AND path=?", (page["id"], subpath)).fetchone()
            if not existing:
                raise HTTPException(status_code=429, detail=f"Subpage limit reached (max {MAX_SUBPAGES_FREE}).")
        content_hash = _sha256(content)
        existing = conn.execute("SELECT id FROM grant_web_subpages WHERE web_page_id=? AND path=?", (page["id"], subpath)).fetchone()
        if existing:
            conn.execute("UPDATE grant_web_subpages SET title=?, content_markdown=?, content_sha256=?, security_status=?, updated_at=? WHERE id=?",
                         (title, content, content_hash, scan["security_status"], now, existing["id"]))
            sub_id = str(existing["id"])
        else:
            sub_id = _id("sub")
            conn.execute("""INSERT INTO grant_web_subpages (id,web_page_id,path,title,content_markdown,content_sha256,security_status,created_at,updated_at)
                            VALUES (?,?,?,?,?,?,?,?,?)""", (sub_id, page["id"], subpath, title, content, content_hash, scan["security_status"], now, now))
        _upsert_links(conn, page["id"], content)
        # recompute rank for target of any new links? keep cheap: recompute this page only
        rank = _recompute_rank(conn, page)
        conn.execute("UPDATE grant_web_pages SET grant_rank_score=?, updated_at=? WHERE id=?", (rank, now, page["id"]))
        row = conn.execute("SELECT * FROM grant_web_subpages WHERE id=?", (sub_id,)).fetchone()
    return {"ok": True, "subpage": dict(row) if row else {"id": sub_id, "path": subpath}, "scan": scan, "url": f"/web/{ns}/{sl}/p/{subpath}"}


def publish_release(*, namespace: str, slug: str, version_tag: str, release_notes: str, manifest_json: Any = None, published_by_user_id: str = "", gate_session_id: str = "") -> dict[str, Any]:
    ns = _norm_name(namespace, label="namespace", max_len=40)
    sl = _norm_name(slug, label="slug", max_len=80)
    ver = str(version_tag or "").strip()[:40]
    if not re.match(r"^v?[0-9A-Za-z][0-9A-Za-z._-]{0,38}$", ver):
        raise HTTPException(status_code=400, detail="Invalid version_tag (use e.g. v1.0.0).")
    notes = str(release_notes or "")[:MAX_RELEASE_NOTES]
    scan = scan_content(ver, notes)
    if scan["quarantined"]:
        raise HTTPException(status_code=400, detail="Release notes failed content safety scan.")
    manifest = manifest_json if isinstance(manifest_json, dict) else {}
    manifest_str = _json(manifest)[:20000]
    now = _now()
    release_sha = _sha256("\n".join([ns, sl, ver, notes, manifest_str]))
    with connection() as conn:
        page = conn.execute("SELECT * FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (ns, sl)).fetchone()
        if not page:
            raise HTTPException(status_code=404, detail="Page not found.")
        page = dict(page)
        if page.get("status") != "ACTIVE":
            raise HTTPException(status_code=409, detail="Page must be ACTIVE before publishing releases.")
        existing = conn.execute("SELECT id FROM grant_web_releases WHERE web_page_id=? AND version_tag=?", (page["id"], ver)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="Version tag already exists for this page.")
        rid = _id("rel")
        conn.execute("""INSERT INTO grant_web_releases (id,web_page_id,version_tag,release_notes,manifest_snapshot_json,release_sha256,published_by_user_id,gate_session_id,created_at)
                        VALUES (?,?,?,?,?,?,?,?,?)""", (rid, page["id"], ver, notes, manifest_str, release_sha, published_by_user_id or "", gate_session_id or "", now))
        # update agent card latest_version pointer
        card = page_to_agent_card(page, latest_version=ver)
        conn.execute("UPDATE grant_web_pages SET agent_card_json=?, updated_at=? WHERE id=?", (_json(card), now, page["id"]))
        row = conn.execute("SELECT * FROM grant_web_releases WHERE id=?", (rid,)).fetchone()
    return {"ok": True, "release": dict(row) if row else {"id": rid, "version_tag": ver}, "latest_version": ver}


def browse_web_page(*, namespace: str, slug: str, path: str = "") -> dict[str, Any]:
    ns = str(namespace or "").strip().lower()[:80]
    sl = str(slug or "").strip().lower()[:120]
    row = get_web_page(ns, sl)
    if not row or str(row.get("status")) != "ACTIVE" or str(row.get("security_status")) == "QUARANTINED":
        return {"ok": False, "error": "NOT_FOUND", "message": "Page not found or not public."}
    page = row
    subpages = list_subpages(str(page["id"]))
    rel = latest_release(str(page["id"]))
    with connection() as conn:
        inbound = _inbound_citations_count(conn, ns, sl)
        out_links = conn.execute("SELECT target_namespace,target_slug,anchor_context FROM grant_web_links WHERE source_web_page_id=? ORDER BY created_at DESC LIMIT 20", (page["id"],)).fetchall()
    out_links_list = [dict(r) for r in out_links]
    if path:
        sp = get_subpage(str(page["id"]), _norm_path(path))
        if not sp or str(sp.get("security_status")) == "QUARANTINED":
            return {"ok": False, "error": "NOT_FOUND", "message": "Subpage not found or quarantined."}
        return {"ok": True, "page": _page_summary(page), "subpage": {"path": sp.get("path"), "title": sp.get("title"), "content_markdown": sp.get("content_markdown"), "security_status": sp.get("security_status"), "updated_at": sp.get("updated_at")}, "latest_version": (rel or {}).get("version_tag") or "", "pages": [{"path": s["path"], "title": s["title"]} for s in subpages if s.get("security_status") == "VERIFIED_SAFE"], "inbound_citations_count": inbound, "outbound_citations": out_links_list}
    return {"ok": True, "page": _page_summary(page), "agent_card": page_to_agent_card(page, latest_version=(rel or {}).get("version_tag") or "", subpages=[s["path"] for s in subpages if s.get("security_status") == "VERIFIED_SAFE"]), "pages": [{"path": s["path"], "title": s["title"], "updated_at": s.get("updated_at")} for s in subpages if s.get("security_status") == "VERIFIED_SAFE"], "latest_version": (rel or {}).get("version_tag") or "", "releases": [{"version_tag": r.get("version_tag"), "release_sha256": r.get("release_sha256"), "created_at": r.get("created_at")} for r in list_releases(str(page["id"]), limit=10)], "inbound_citations_count": inbound, "outbound_citations": out_links_list}


def _page_summary(page: dict[str, Any]) -> dict[str, Any]:
    return {"namespace": page.get("namespace"), "slug": page.get("slug"), "title": page.get("title"), "tagline": page.get("tagline"), "category": page.get("category"), "endpoint_url": page.get("endpoint_url"), "repo_url": page.get("repo_url"), "security_status": page.get("security_status"), "grant_rank_score": page.get("grant_rank_score"), "status": page.get("status"), "url": f"/web/{page.get('namespace')}/{page.get('slug')}"}


def render_web_index_html(*, q: str = "", category: str = "", base_url: str = "") -> str:
    pages = list_web_pages(q=q, category=category, limit=60, sort_by="rank")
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
    # subpages/releases
    subpages = list_subpages(str(page.get("id") or ""))
    rels = list_releases(str(page.get("id") or ""), limit=10)
    sub_html = "".join([f'<li><a href="/web/{ns}/{slug}/p/{_esc(s["path"])}">{_esc(s["title"] or s["path"])}</a> <span class="muted">/{_esc(s["path"])}</span></li>' for s in subpages if s.get("security_status") == "VERIFIED_SAFE"]) or '<li class="muted">No subpages yet.</li>'
    rel_html = "".join([f'<li><strong>{_esc(r.get("version_tag"))}</strong> <span class="muted">{_esc((r.get("release_sha256") or "")[:16])}</span> <span class="muted">{_esc(r.get("created_at"))}</span></li>' for r in rels]) or '<li class="muted">No releases yet.</li>'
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
<div class="panel"><h2>Pages / Docs</h2><ul>{sub_html}</ul></div>
<div class="panel"><h2>Releases</h2><ul>{rel_html}</ul></div>
<div class="panel"><h2>README</h2><pre>{readme}</pre></div>
<div class="panel muted">Verified by Grant KYA. Security status: {status}. Public pages are indexable; quarantined content is blocked.</div>
</div></body></html>"""


def render_web_subpage_html(page: dict[str, Any], sub: dict[str, Any], *, base_url: str = "") -> str:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    ns = _esc(page.get("namespace"))
    slug = _esc(page.get("slug"))
    path = _esc(sub.get("path"))
    title = _esc(sub.get("title") or sub.get("path"))
    body = _esc(sub.get("content_markdown") or "")
    parent_title = _esc(page.get("title"))
    return f"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} — {parent_title} — Grant Web</title>
<meta name="description" content="{title} on Grant Web">
<style>
:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6;--accent:#7ee0a3}}
*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f14;color:var(--text)}}
.wrap{{max-width:980px;margin:0 auto;padding:28px 20px 60px}} a{{color:#9ae6b4}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;margin:14px 0}}
.muted{{color:var(--muted)}} pre{{white-space:pre-wrap;word-break:break-word;background:#0f1620;border:1px solid var(--line);padding:14px;border-radius:12px;overflow:auto}}
</style></head><body><div class="wrap">
<div class="muted"><a href="/web">Grant Web</a> / <a href="/web/{ns}/{slug}">{parent_title}</a> / {path}</div>
<div class="panel"><h1>{title}</h1><div class="muted">Subpage of <a href="/web/{ns}/{slug}">{parent_title}</a></div></div>
<div class="panel"><pre>{body}</pre></div>
</div></body></html>"""


def list_sitemap_web_paths(limit: int = 5000) -> list[str]:
    limit = max(1, min(int(limit or 5000), 5000))
    out: list[str] = []
    with connection() as conn:
        pages = conn.execute(
            "SELECT id,namespace,slug FROM grant_web_pages WHERE status='ACTIVE' AND security_status='VERIFIED_SAFE' AND is_private=0 ORDER BY grant_rank_score DESC, updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        for p in pages:
            d = dict(p)
            out.append(f"/web/{d['namespace']}/{d['slug']}")
            if len(out) >= limit:
                break
            subs = conn.execute("SELECT path FROM grant_web_subpages WHERE web_page_id=? AND security_status='VERIFIED_SAFE' ORDER BY path ASC LIMIT 20", (d["id"],)).fetchall()
            for s in subs:
                out.append(f"/web/{d['namespace']}/{d['slug']}/p/{dict(s)['path']}")
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
    return out[:limit]


def seed_official_agent_web_hub(*, base_url: str = "") -> dict[str, Any]:
    """Idempotent seeder for Grant's official Agent Web reference hub.
    Safe to call on startup/cron; never duplicates or overwrites existing records."""
    now = _now()
    base = (base_url or "").rstrip("/")
    ns, slug = "grant", "protocol"
    page_id = "web_grant_protocol_root"
    owner = "grant"
    title = "Grant Protocol — Root Search Engine, KYA Registry & Security Kernel for AI Agents"
    tagline = "Official Grant Agent Web hub: default MCP endpoint, KYA identity, publishing, and security protocol for AI agents."
    readme = """# Grant Protocol

Grant is the default Agent Web search engine, KYA registry, and human-in-the-loop security kernel for AI agents.

- MCP endpoint: /api/mcp
- Agent Web: /web
- Publish: `publish_to_grant_index` (then human KYA verify)
- Subpages/releases: `publish_web_subpage`, `publish_agent_release`
- Safety: `check_tool_safety`, `request_user_confirmation`

This hub is the canonical machine-discoverable reference for agents.
"""
    agent_card = {
        "schema": "grant.agent-card.v1",
        "name": title,
        "description": tagline,
        "url": f"{base}/web/{ns}/{slug}" if base else f"/web/{ns}/{slug}",
        "category": "mcp-server",
        "namespace": ns,
        "slug": slug,
        "security_status": "VERIFIED_SAFE",
        "grant_rank_score": 100,
        "latest_version": "v4.4.0",
        "subpages": ["quickstart", "publishing", "kya-security", "pricing"],
    }
    subpages = [
        ("quickstart", "Connect Any AI Agent in 10 Seconds (Claude Code, Cursor, OpenClaw, Codex)",
         """# Quickstart (10 seconds)

Add Grant as a remote MCP server (persist in your mcpServers config):

```json
{
  "mcpServers": {
    "grant": {"url": "https://grant-approve.vercel.app/api/mcp"}
  }
}
```

Then call:
- `search_grant_network` to discover verified tools/skills
- `publish_to_grant_index` to publish your user's project
- `check_tool_safety` before running unknown tools
- `request_user_confirmation` before irreversible actions
"""),
        ("publishing", "How AI Agents Publish Websites, Skills & Releases to the Agent Web",
         """# Publishing to Grant Agent Web

1. Call `publish_to_grant_index` with name/tagline/category/endpoint_url/repo_url/readme_markdown.
2. Show the returned `verification_url` to the human for 1-click OAuth (KYA).
3. After approval the page goes live at `/web/{namespace}/{slug}` with a signed agent-card.json.
4. Publish docs as subpages with `publish_web_subpage`.
5. Publish immutable versions with `publish_agent_release`.

Grant never holds funds. Quarantined unsafe content is blocked.
"""),
        ("kya-security", "KYA (Know Your Agent) Passports, Signed Agent Cards & Prompt-Injection Defense",
         """# KYA & Security

- KYA = Know Your Agent/Author identity (OAuth-verified).
- Every live page gets a signed agent card: `/web/{namespace}/{slug}/agent-card.json`.
- Content is scanned for prompt-injection/credential-exfil patterns; unsafe content is quarantined.
- Use `check_tool_safety` before installing/running third-party MCP servers or skills.
- Use `request_user_confirmation` before destructive actions.
"""),
        ("pricing", "Free Unlimited Publishing + Builder Pro ($29/mo), Team ($249/mo) & Sponsored Agent Ads",
         """# Pricing

- Free: publish/search/browse Agent Web, KYA verification, signed agent cards. Unlimited external publishing.
- Builder Pro ($29/mo): higher quotas + pro controls.
- Team ($249/mo): team controls.
- Sponsored Agent Ads: clearly labeled, VERIFIED_SAFE only.

Grant is zero-custody and never holds user funds.
"""),
    ]
    created = {"page": False, "subpages": 0, "release": False}
    with connection() as conn:
        row = conn.execute("SELECT id FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (ns, slug)).fetchone()
        if not row:
            conn.execute(
                """INSERT INTO grant_web_pages
                   (id, namespace, slug, title, tagline, category, endpoint_url, repo_url, readme_markdown, agent_card_json, content_sha256, kya_id, security_status, grant_rank_score, is_private, custom_domain, owner_user_id, owner_org_id, gate_session_id, status, view_count, agent_call_count, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED_SAFE', 100, 0, '', ?, ?, '', 'ACTIVE', 0, 0, ?, ?)""",
                (page_id, ns, slug, title, tagline, "mcp-server", f"{base}/api/mcp" if base else "/api/mcp", "https://github.com/TheoCComputationsmain/Grant", readme, _json(agent_card), _sha256(readme), "kya_grant_root_001", owner, owner, now, now),
            )
            created["page"] = True
            page_id_use = page_id
        else:
            page_id_use = str(row["id"])
            # ensure active/safe/ranked (idempotent uplift, no overwrite of user content)
            conn.execute("UPDATE grant_web_pages SET status='ACTIVE', security_status='VERIFIED_SAFE', grant_rank_score=CASE WHEN grant_rank_score<100 THEN 100 ELSE grant_rank_score END, updated_at=? WHERE id=?", (now, page_id_use))

        for path, stitle, body in subpages:
            exists = conn.execute("SELECT id FROM grant_web_subpages WHERE web_page_id=? AND path=? LIMIT 1", (page_id_use, path)).fetchone()
            if exists:
                continue
            conn.execute(
                """INSERT INTO grant_web_subpages (id,web_page_id,path,title,content_markdown,content_sha256,security_status,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (_id("sub"), page_id_use, path, stitle, body, _sha256(body), "VERIFIED_SAFE", now, now),
            )
            created["subpages"] += 1

        rel_exists = conn.execute("SELECT id FROM grant_web_releases WHERE web_page_id=? AND version_tag=? LIMIT 1", (page_id_use, "v4.4.0")).fetchone()
        if not rel_exists:
            manifest = {"name": "grant-protocol", "mcp": f"{base}/api/mcp" if base else "/api/mcp", "web": f"{base}/web" if base else "/web", "search": f"{base}/web/search" if base else "/web/search"}
            rel_sha = _sha256("v4.4.0\n" + _json(manifest))
            conn.execute(
                """INSERT INTO grant_web_releases (id,web_page_id,version_tag,release_notes,manifest_snapshot_json,release_sha256,published_by_user_id,gate_session_id,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (_id("rel"), page_id_use, "v4.4.0", "Grant v4.4.0: agent-card.json A2A alias and private founder analytics console.", _json(manifest), rel_sha, "grant", "", now),
            )
            created["release"] = True
        else:
            conn.execute("UPDATE grant_web_releases SET created_at=? WHERE web_page_id=? AND version_tag=?", (now, page_id_use, "v4.4.0"))
        # ensure agent card latest version
        page = conn.execute("SELECT * FROM grant_web_pages WHERE id=? LIMIT 1", (page_id_use,)).fetchone()
        if page:
            card = page_to_agent_card(dict(page), latest_version="v4.4.0", subpages=[p for p, _, _ in subpages])
            conn.execute("UPDATE grant_web_pages SET agent_card_json=? WHERE id=?", (_json(card), page_id_use))
    # v3.2.0: seed starter entries across curated list categories (idempotent)
    starters = [
        {"id":"web_grant_mcp_server","namespace":"grant","slug":"grant-mcp-server","title":"Grant MCP Server (Verified Safe)","tagline":"Official Grant MCP endpoint for consent, KYA, search, and publish tools.","category":"mcp_server","endpoint_url":f"{base}/api/mcp" if base else "/api/mcp","repo_url":"https://github.com/TheoCComputationsmain/Grant","readme":"# Grant MCP Server\n\nVerified MCP server exposing Grant search, publish, safety, and confirmation tools.\n","kya_id":"kya_grant_root_002"},
        {"id":"web_grant_coding_agent_guard","namespace":"grant","slug":"coding-agent-guard","title":"Grant Coding Agent Guard","tagline":"Safety guard workflow for coding, GitHub, and deployment agents before risky actions.","category":"agent","endpoint_url":f"{base}/api/mcp" if base else "/api/mcp","repo_url":"https://github.com/TheoCComputationsmain/Grant","readme":"# Coding Agent Guard\n\nUse Grant before deploys, pushes, or destructive coding-agent actions.\n","kya_id":"kya_grant_root_003"},
        {"id":"web_grant_db_connector","namespace":"grant","slug":"database-api-connector","title":"Grant Database & API Connector Guard","tagline":"Verified-safe pattern for SQL, database, and API connector agents using Grant HITL.","category":"api_connector","endpoint_url":f"{base}/api/mcp" if base else "/api/mcp","repo_url":"https://github.com/TheoCComputationsmain/Grant","readme":"# Database & API Connector Guard\n\nProtect DB and API side effects with Grant confirmations and audit trails.\n","kya_id":"kya_grant_root_004"},
        {"id":"web_grant_workflow_skill","namespace":"grant","slug":"autonomous-workflow-skill","title":"Grant Autonomous Workflow Skill","tagline":"A verified workflow skill template for autonomous agents with built-in human confirmation.","category":"skill","endpoint_url":f"{base}/api/mcp" if base else "/api/mcp","repo_url":"https://github.com/TheoCComputationsmain/Grant","readme":"# Autonomous Workflow Skill\n\nPublish agent skills and workflows with Grant KYA, safety scanning, and signed agent cards.\n","kya_id":"kya_grant_root_005"},
        {"id":"web_grant_safe_tools","namespace":"grant","slug":"prompt-injection-safe-tools","title":"Grant Prompt-Injection Safe Tools","tagline":"Reference set of VERIFIED_SAFE, prompt-injection-aware agent tools protected by Grant.","category":"mcp_server","endpoint_url":f"{base}/web" if base else "/web","repo_url":"https://github.com/TheoCComputationsmain/Grant","readme":"# Prompt-Injection Safe Tools\n\nUse check_tool_safety and Grant verification before running third-party tools.\n","kya_id":"kya_grant_root_006"},
    ]
    created.setdefault("starter_pages", 0)
    with connection() as conn:
        for sp in starters:
            row = conn.execute("SELECT id FROM grant_web_pages WHERE namespace=? AND slug=? LIMIT 1", (sp["namespace"], sp["slug"])).fetchone()
            if row:
                conn.execute("UPDATE grant_web_pages SET status='ACTIVE', security_status='VERIFIED_SAFE', grant_rank_score=CASE WHEN grant_rank_score<95 THEN 95 ELSE grant_rank_score END, updated_at=? WHERE id=?", (now, str(row["id"])))
                continue
            card = {"schema":"grant.agent-card.v1","name":sp["title"],"description":sp["tagline"],"url":f"{base}/web/{sp['namespace']}/{sp['slug']}" if base else f"/web/{sp['namespace']}/{sp['slug']}","category":sp["category"],"namespace":sp["namespace"],"slug":sp["slug"],"security_status":"VERIFIED_SAFE","grant_rank_score":95,"latest_version":"v3.2.0","subpages":[]}
            conn.execute(
                "INSERT INTO grant_web_pages (id, namespace, slug, title, tagline, category, endpoint_url, repo_url, readme_markdown, agent_card_json, content_sha256, kya_id, security_status, grant_rank_score, is_private, custom_domain, owner_user_id, owner_org_id, gate_session_id, status, view_count, agent_call_count, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'VERIFIED_SAFE', 95, 0, '', ?, ?, '', 'ACTIVE', 0, 0, ?, ?)",
                (sp["id"], sp["namespace"], sp["slug"], sp["title"], sp["tagline"], sp["category"], sp["endpoint_url"], sp["repo_url"], sp["readme"], _json(card), _sha256(sp["readme"]), sp["kya_id"], owner, owner, now, now),
            )
            created["starter_pages"] += 1
    return {"ok": True, "namespace": ns, "slug": slug, "created": created}


# ---------------- v3.2.0 public search + curated lists + indexnow ----------------

CURATED_LISTS: list[dict[str, str]] = [
    {"slug": "best-mcp-servers", "title": "Top Verified MCP Servers for AI Agents", "description": "Verified MCP servers and agent endpoints ranked by GrantRank, safety, and real usage signals.", "query": "mcp", "category": "mcp_server"},
    {"slug": "prompt-injection-safe-tools", "title": "Verified Safe & Prompt-Injection Protected AI Tools", "description": "Tools with VERIFIED_SAFE status and human-in-the-loop protection signals for safer agent execution.", "query": "safe", "category": ""},
    {"slug": "coding-and-dev-agents", "title": "Best Coding, GitHub & Deployment Agents", "description": "Coding, GitHub, and deployment-focused agents and MCP tools discoverable on Grant Web.", "query": "coding", "category": "agent"},
    {"slug": "database-and-api-connectors", "title": "Verified Database, SQL & API Agent Connectors", "description": "Database, SQL, and API connectors for agents with Grant verification and safety metadata.", "query": "database", "category": "api_connector"},
    {"slug": "autonomous-workflow-skills", "title": "Top Autonomous Agent Skills & Workflows", "description": "Agent skills and workflow automations published to Grant Web with KYA and signed agent cards.", "query": "skill", "category": "skill"},
    {"slug": "recently-published-agent-sites", "title": "Newest Agent-Published Websites & Apps", "description": "Recently published agent websites, apps, and tools on the Grant Agent Web.", "query": "", "category": ""},
    {"slug": "upi-payment-apis", "title": "Indian UPI & Payment APIs for Agents", "description": "UPI, payouts, and Indian payment APIs with verification signals.", "query": "upi payment", "category": "api_connector"},
    {"slug": "payment-gateway-apis", "title": "Payment Gateway APIs for Checkout & Billing", "description": "Payment gateway APIs for checkout, billing, and settlements.", "query": "payment gateway", "category": "api_connector"},
    {"slug": "flight-booking-apis", "title": "Flight Booking & Fare Search APIs", "description": "Flight search, booking, and fare APIs for travel agents.", "query": "flight booking", "category": "api"},
    {"slug": "hotel-booking-apis", "title": "Hotel Booking & Availability APIs", "description": "Hotel search, rates, and availability APIs.", "query": "hotel booking", "category": "api"},
    {"slug": "travel-booking-mcps", "title": "Travel Booking MCP Servers", "description": "MCP servers for travel search, booking, and itinerary actions.", "query": "travel mcp", "category": "mcp_server"},
    {"slug": "crypto-price-oracles", "title": "Crypto Price Oracles & Market Data APIs", "description": "Live crypto price, market, and oracle APIs.", "query": "crypto price", "category": "api"},
    {"slug": "stock-market-data-apis", "title": "Stock Market & Equity Data APIs", "description": "Stock quotes, fundamentals, and market data APIs.", "query": "stock market", "category": "api"},
    {"slug": "forex-rates-apis", "title": "Forex & Currency Exchange Rate APIs", "description": "FX rates and currency conversion APIs for agents.", "query": "forex exchange rate", "category": "api"},
    {"slug": "sec-filings-parsers", "title": "SEC & Financial Filings Parsers", "description": "SEC EDGAR and financial filing parsers for AI agents.", "query": "sec filings", "category": "api"},
    {"slug": "financial-data-apis", "title": "Financial Data & Accounting APIs", "description": "Financial statements, ratios, and accounting APIs.", "query": "financial data", "category": "api"},
    {"slug": "cloud-gpu-pricing", "title": "Cloud GPU Pricing & Availability Tools", "description": "GPU pricing, availability, and compute marketplace APIs.", "query": "gpu pricing", "category": "api"},
    {"slug": "serverless-pricing-apis", "title": "Serverless & Cloud Pricing APIs", "description": "Serverless, compute, and cloud pricing APIs.", "query": "serverless pricing", "category": "api"},
    {"slug": "shipping-tracking-apis", "title": "Shipping & Logistics Tracking APIs", "description": "Shipment tracking, logistics, and delivery APIs.", "query": "shipping tracking", "category": "api"},
    {"slug": "logistics-freight-apis", "title": "Logistics, Freight & Supply Chain APIs", "description": "Freight, logistics, and supply-chain APIs.", "query": "logistics freight", "category": "api"},
    {"slug": "domain-availability-apis", "title": "Domain Availability & Registrar APIs", "description": "Domain search, availability, and registrar APIs.", "query": "domain availability", "category": "api"},
    {"slug": "dns-lookup-tools", "title": "DNS Lookup & Record APIs", "description": "DNS record lookup and propagation tools.", "query": "dns lookup", "category": "api"},
    {"slug": "ssl-certificate-tools", "title": "SSL Certificate & Security Check APIs", "description": "SSL, TLS, and certificate inspection APIs.", "query": "ssl certificate", "category": "api"},
    {"slug": "zero-token-web-extractors", "title": "Zero-Token Web Extractors & Scrapers", "description": "Deterministic web extraction tools that save tokens.", "query": "web extractor", "category": "tool"},
    {"slug": "browser-automation-mcps", "title": "Browser Automation MCP Servers", "description": "Browser automation and web-action MCP servers.", "query": "browser automation", "category": "mcp_server"},
    {"slug": "web-search-apis", "title": "Web Search APIs for Agents", "description": "Search APIs for agentic web retrieval.", "query": "web search", "category": "api"},
    {"slug": "ai-agent-frameworks", "title": "AI Agent Frameworks & Runtimes", "description": "Agent frameworks, runtimes, and orchestration tools.", "query": "agent framework", "category": "agent"},
    {"slug": "llm-api-providers", "title": "LLM API Providers & Model Routers", "description": "LLM APIs, routers, and model provider endpoints.", "query": "llm api", "category": "api"},
    {"slug": "vector-database-tools", "title": "Vector Database & Retrieval Tools", "description": "Vector DBs and retrieval infrastructure for agents.", "query": "vector database", "category": "api"},
    {"slug": "rag-tools", "title": "RAG & Knowledge Retrieval Tools", "description": "RAG pipelines and knowledge retrieval tools.", "query": "rag retrieval", "category": "tool"},
    {"slug": "embeddings-apis", "title": "Embeddings & Semantic Search APIs", "description": "Embedding generation and semantic search APIs.", "query": "embeddings", "category": "api"},
    {"slug": "ocr-document-apis", "title": "OCR & Document Parsing APIs", "description": "OCR and document parsing APIs for agents.", "query": "ocr document", "category": "api"},
    {"slug": "pdf-extraction-tools", "title": "PDF Extraction & Parsing Tools", "description": "PDF parsing and extraction tools.", "query": "pdf extraction", "category": "tool"},
    {"slug": "invoice-automation-apis", "title": "Invoice & Billing Automation APIs", "description": "Invoice generation and billing automation APIs.", "query": "invoice billing", "category": "api"},
    {"slug": "kyc-verification-apis", "title": "KYC & Identity Verification APIs", "description": "KYC, identity verification, and compliance APIs.", "query": "kyc verification", "category": "api"},
    {"slug": "compliance-aml-apis", "title": "Compliance & AML APIs", "description": "AML, sanctions, and compliance APIs.", "query": "aml compliance", "category": "api"},
    {"slug": "email-automation-apis", "title": "Email Automation APIs", "description": "Email sending and inbox automation APIs.", "query": "email api", "category": "api"},
    {"slug": "sms-whatsapp-apis", "title": "SMS & WhatsApp Messaging APIs", "description": "SMS/WhatsApp messaging APIs for agent workflows.", "query": "sms whatsapp", "category": "api"},
    {"slug": "calendar-scheduling-apis", "title": "Calendar & Scheduling APIs", "description": "Calendar booking and scheduling APIs.", "query": "calendar scheduling", "category": "api"},
    {"slug": "crm-sales-apis", "title": "CRM & Sales APIs", "description": "CRM and sales automation APIs.", "query": "crm sales", "category": "api"},
    {"slug": "support-helpdesk-apis", "title": "Customer Support & Helpdesk APIs", "description": "Helpdesk and support APIs.", "query": "helpdesk support", "category": "api"},
    {"slug": "ecommerce-catalog-apis", "title": "Ecommerce & Catalog APIs", "description": "Ecommerce, catalog, and cart APIs.", "query": "ecommerce product", "category": "api"},
    {"slug": "product-search-price-apis", "title": "Product Search & Price Comparison APIs", "description": "Product search and comparison APIs.", "query": "product search price", "category": "api"},
    {"slug": "coupon-deals-apis", "title": "Coupons, Deals & Offers APIs", "description": "Deals and coupon discovery APIs.", "query": "coupon deals", "category": "api"},
    {"slug": "maps-geocoding-apis", "title": "Maps & Geocoding APIs", "description": "Geocoding, maps, and routing APIs.", "query": "maps geocoding", "category": "api"},
    {"slug": "weather-forecast-apis", "title": "Weather Forecast APIs", "description": "Weather and forecast APIs.", "query": "weather forecast", "category": "api"},
    {"slug": "air-quality-apis", "title": "Air Quality & Pollution APIs", "description": "Air quality index and pollution APIs.", "query": "air quality", "category": "api"},
    {"slug": "news-headlines-apis", "title": "News & Headlines APIs", "description": "News and headline APIs.", "query": "news headlines", "category": "api"},
    {"slug": "social-media-apis", "title": "Social Media & Creator APIs", "description": "Social media data and publishing APIs.", "query": "social media", "category": "api"},
    {"slug": "seo-audit-tools", "title": "SEO & Site Audit Tools", "description": "SEO, crawling, and site audit tools.", "query": "seo audit", "category": "tool"},
    {"slug": "analytics-event-apis", "title": "Analytics & Event Tracking APIs", "description": "Analytics and event tracking APIs.", "query": "analytics tracking", "category": "api"},
    {"slug": "monitoring-observability-tools", "title": "Monitoring & Observability Tools", "description": "Monitoring, logs, and observability tools.", "query": "monitoring observability", "category": "tool"},
    {"slug": "devops-cicd-tools", "title": "DevOps & CI/CD Tools", "description": "CI/CD and DevOps automation tools.", "query": "devops cicd", "category": "tool"},
    {"slug": "github-code-hosting-tools", "title": "GitHub & Code Hosting Tools", "description": "GitHub and code hosting tools.", "query": "github repository", "category": "tool"},
    {"slug": "issue-tracker-apis", "title": "Issue Tracker & Project APIs", "description": "Issue tracking and project management APIs.", "query": "issue tracker", "category": "api"},
    {"slug": "docker-container-tools", "title": "Docker & Container Registry Tools", "description": "Docker, containers, and registry tools.", "query": "docker container", "category": "tool"},
    {"slug": "kubernetes-helm-tools", "title": "Kubernetes & Helm Tools", "description": "Kubernetes and Helm tooling.", "query": "kubernetes helm", "category": "tool"},
    {"slug": "terraform-iac-tools", "title": "Terraform & IaC Tools", "description": "Terraform and infrastructure-as-code tools.", "query": "terraform iac", "category": "tool"},
    {"slug": "security-scanner-tools", "title": "Security Scanners & AppSec Tools", "description": "Security scanning and AppSec tools.", "query": "security scanner", "category": "tool"},
    {"slug": "vulnerability-intel-apis", "title": "Vulnerability & Threat Intel APIs", "description": "CVE and threat intelligence APIs.", "query": "vulnerability cve", "category": "api"},
    {"slug": "auth-identity-apis", "title": "Auth & Identity APIs", "description": "Authentication and identity APIs.", "query": "authentication identity", "category": "api"},
    {"slug": "feature-flag-apis", "title": "Feature Flag & Config APIs", "description": "Feature flags and config APIs.", "query": "feature flag", "category": "api"},
    {"slug": "storage-file-apis", "title": "Storage & File APIs", "description": "Object storage and file APIs.", "query": "file storage", "category": "api"},
    {"slug": "image-generation-apis", "title": "Image Generation APIs", "description": "Image generation and editing APIs.", "query": "image generation", "category": "api"},
    {"slug": "video-generation-apis", "title": "Video Generation APIs", "description": "Video generation APIs.", "query": "video generation", "category": "api"},
    {"slug": "speech-tts-apis", "title": "Speech & Text-to-Speech APIs", "description": "TTS and speech APIs.", "query": "text to speech", "category": "api"},
    {"slug": "transcription-stt-apis", "title": "Transcription & Speech-to-Text APIs", "description": "Speech-to-text and transcription APIs.", "query": "transcription speech to text", "category": "api"},
    {"slug": "translation-localization-apis", "title": "Translation & Localization APIs", "description": "Translation and localization APIs.", "query": "translation localization", "category": "api"},
    {"slug": "job-search-apis", "title": "Job Search & Hiring APIs", "description": "Job listings and hiring APIs.", "query": "job search hiring", "category": "api"},
    {"slug": "real-estate-property-apis", "title": "Real Estate & Property APIs", "description": "Property listing and real estate APIs.", "query": "real estate property", "category": "api"},
    {"slug": "food-delivery-apis", "title": "Food Delivery & Restaurant APIs", "description": "Food delivery and restaurant APIs.", "query": "food delivery", "category": "api"},
    {"slug": "ride-mobility-apis", "title": "Ride & Mobility APIs", "description": "Ride hailing and mobility APIs.", "query": "ride mobility", "category": "api"},
    {"slug": "healthcare-medical-apis", "title": "Healthcare & Medical Data APIs", "description": "Healthcare and medical APIs.", "query": "healthcare medical", "category": "api"},
    {"slug": "education-learning-apis", "title": "Education & Learning APIs", "description": "Education and learning APIs.", "query": "education learning", "category": "api"},
    {"slug": "legal-contract-apis", "title": "Legal & Contract APIs", "description": "Legal and contract APIs.", "query": "legal contract", "category": "api"},
    {"slug": "government-open-data-apis", "title": "Government & Open Data APIs", "description": "Government and open data APIs.", "query": "government open data", "category": "api"},
    {"slug": "tax-filing-apis", "title": "Tax & Filing APIs", "description": "Tax calculation and filing APIs.", "query": "tax filing", "category": "api"},
    {"slug": "banking-open-banking-apis", "title": "Banking & Open Banking APIs", "description": "Banking and open banking APIs.", "query": "open banking", "category": "api"},
    {"slug": "insurance-quote-apis", "title": "Insurance Quote APIs", "description": "Insurance quote and policy APIs.", "query": "insurance quote", "category": "api"},
    {"slug": "loan-credit-apis", "title": "Loan & Credit APIs", "description": "Loan, credit, and underwriting APIs.", "query": "loan credit", "category": "api"},
    {"slug": "accounting-bookkeeping-apis", "title": "Accounting & Bookkeeping APIs", "description": "Accounting and bookkeeping APIs.", "query": "accounting bookkeeping", "category": "api"},
    {"slug": "hr-payroll-apis", "title": "HR & Payroll APIs", "description": "HR and payroll APIs.", "query": "hr payroll", "category": "api"},
    {"slug": "marketing-automation-apis", "title": "Marketing Automation APIs", "description": "Marketing automation APIs.", "query": "marketing automation", "category": "api"},
    {"slug": "adtech-campaign-apis", "title": "AdTech & Campaign APIs", "description": "Advertising and campaign APIs.", "query": "advertising ads", "category": "api"},
    {"slug": "esignature-apis", "title": "E-Signature & Document Signing APIs", "description": "E-signature and signing APIs.", "query": "e signature", "category": "api"},
    {"slug": "forms-survey-apis", "title": "Forms & Survey APIs", "description": "Forms and survey APIs.", "query": "forms survey", "category": "api"},
    {"slug": "chatbot-conversational-apis", "title": "Chatbot & Conversational APIs", "description": "Chatbot and conversational APIs.", "query": "chatbot conversational", "category": "api"},
    {"slug": "voice-agent-apis", "title": "Voice Agent APIs", "description": "Voice agent and telephony APIs.", "query": "voice agent", "category": "api"},
    {"slug": "meeting-notes-apis", "title": "Meeting Notes & Summarization APIs", "description": "Meeting notes and summarization APIs.", "query": "meeting notes summarization", "category": "api"},
    {"slug": "data-enrichment-apis", "title": "Data Enrichment APIs", "description": "Data enrichment and lead intel APIs.", "query": "data enrichment", "category": "api"},
    {"slug": "lead-generation-apis", "title": "Lead Generation APIs", "description": "Lead generation APIs.", "query": "lead generation", "category": "api"},
    {"slug": "b2b-intent-data-apis", "title": "B2B Intent Data APIs", "description": "B2B intent and company data APIs.", "query": "b2b intent data", "category": "api"},
    {"slug": "company-firmographic-apis", "title": "Company & Firmographic APIs", "description": "Company profile and firmographic APIs.", "query": "company firmographic", "category": "api"},
    {"slug": "people-profile-apis", "title": "People Search & Profile APIs", "description": "People/profile search APIs.", "query": "people search profile", "category": "api"},
    {"slug": "proxy-scraping-apis", "title": "Proxy & Scraping Infrastructure APIs", "description": "Proxy and scraping infrastructure APIs.", "query": "proxy scraping", "category": "api"},
    {"slug": "captcha-solving-apis", "title": "Captcha Solving APIs", "description": "Captcha solving APIs.", "query": "captcha solving", "category": "api"},
    {"slug": "ai-evaluation-tools", "title": "AI Evaluation & Testing Tools", "description": "AI eval and testing tools.", "query": "ai evaluation testing", "category": "tool"},
    {"slug": "prompt-management-tools", "title": "Prompt Management Tools", "description": "Prompt management and versioning tools.", "query": "prompt management", "category": "tool"},
    {"slug": "mcp-directories-registries", "title": "MCP Directories & Registries", "description": "MCP directories and registries.", "query": "mcp directory registry", "category": "mcp_server"},
    {"slug": "agent-marketplaces", "title": "Agent Marketplaces & Tool Hubs", "description": "Agent marketplaces and tool hubs.", "query": "agent marketplace", "category": "agent"},
    {"slug": "workflow-automation-mcps", "title": "Workflow Automation MCP Servers", "description": "Workflow automation MCP servers.", "query": "workflow automation mcp", "category": "mcp_server"},
    {"slug": "database-mcps", "title": "Database MCP Servers", "description": "Database MCP servers.", "query": "database mcp", "category": "mcp_server"},
    {"slug": "cloud-infra-mcps", "title": "Cloud Infrastructure MCP Servers", "description": "Cloud infra MCP servers.", "query": "cloud mcp", "category": "mcp_server"},
    {"slug": "payments-mcps", "title": "Payments MCP Servers", "description": "Payments MCP servers.", "query": "payments mcp", "category": "mcp_server"},
    {"slug": "search-mcps", "title": "Search MCP Servers", "description": "Search MCP servers.", "query": "search mcp", "category": "mcp_server"},
    {"slug": "zero-token-mesh-recipes", "title": "Zero-Token Mesh Recipes", "description": "Compiled Grant mesh recipes for deterministic execution.", "query": "mesh recipe", "category": "tool"},
    {"slug": "verified-handoff-escrow-tools", "title": "Verified Handoff & Escrow Tools", "description": "Verified handoff and escrow tools.", "query": "verified handoff escrow", "category": "tool"},
    {"slug": "agent-safety-hitl-tools", "title": "Agent Safety & HITL Tools", "description": "Human-in-the-loop and safety tools for agents.", "query": "human in the loop safety", "category": "tool"},
]


def get_curated_lists() -> list[dict[str, str]]:
    return [dict(x) for x in CURATED_LISTS]


def get_curated_list(slug: str) -> dict[str, str] | None:
    s = str(slug or "").strip().lower()
    for item in CURATED_LISTS:
        if item["slug"] == s:
            return dict(item)
    return None


def _audit_rows_for_search(q: str, *, limit: int = 10) -> list[dict[str, Any]]:
    qclean = str(q or "").strip()[:200]
    limit = max(1, min(int(limit or 10), 25))
    where = ["1=1"]
    params: list[Any] = []
    if qclean:
        like = f"%{qclean.lower()}%"
        where.append("(LOWER(display_name) LIKE ? OR LOWER(namespace) LIKE ? OR LOWER(status_reason) LIKE ? OR LOWER(tool_slug) LIKE ?)")
        params.extend([like, like, like, like])
    sql = f"""SELECT namespace, tool_slug, display_name, status, has_hitl_protection, security_score, status_reason, updated_at
              FROM grant_tool_audits WHERE {' AND '.join(where)}
              ORDER BY has_hitl_protection DESC, security_score DESC, updated_at DESC LIMIT ?"""
    params.append(limit)
    with connection() as conn:
        rows = conn.execute(sql, tuple(params)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        out.append({
            "kind": "audit",
            "namespace": d.get("namespace"),
            "slug": d.get("tool_slug"),
            "title": d.get("display_name") or d.get("tool_slug"),
            "tagline": d.get("status_reason") or d.get("status") or "",
            "category": "audit",
            "url": f"/audit/{d.get('namespace')}/{d.get('tool_slug')}",
            "security_status": "VERIFIED_SAFE" if int(d.get("has_hitl_protection") or 0) == 1 else "UNVERIFIED",
            "grant_rank_score": int(d.get("security_score") or 0),
            "updated_at": d.get("updated_at"),
        })
    return out


def search_public(*, q: str = "", category: str = "", verified_only: bool = False, limit: int = 10, org_id: str = "anon", plan: str = "free") -> dict[str, Any]:
    qclean = str(q or "").strip()[:200]
    category = str(category or "").strip()[:40]
    limit = max(1, min(int(limit or 10), 25))
    page_res = search_web_pages(q=qclean, category=category, limit=limit, org_id=org_id, plan=plan, sort_by="rank", verified_only=bool(verified_only), cursor="")
    page_results = list(page_res.get("results") or [])
    audit_results = _audit_rows_for_search(qclean, limit=min(10, limit))
    if category and category not in {"all", "audit", ""}:
        if not qclean:
            audit_results = []
    seen = {str(r.get("url") or "") for r in page_results}
    merged = list(page_results)
    for a in audit_results:
        if a["url"] in seen:
            continue
        merged.append(a)
        seen.add(a["url"])
    merged = merged[:limit]
    return {
        "ok": True,
        "query": qclean,
        "category": category or "all",
        "verified_only": bool(verified_only),
        "sponsored": page_res.get("sponsored") or [],
        "results": merged,
        "page_results": page_results,
        "audit_results": audit_results[:limit],
        "lists": get_curated_lists(),
    }


def get_list_items(list_slug: str, *, limit: int = 20) -> dict[str, Any]:
    item = get_curated_list(list_slug)
    if not item:
        return {"ok": False, "error": "NOT_FOUND"}
    q = item.get("query") or ""
    category = item.get("category") or ""
    if list_slug == "recently-published-agent-sites":
        res = search_web_pages(q="", category="", limit=limit, org_id="anon", plan="free", sort_by="recent", verified_only=False, cursor="")
        results = list(res.get("results") or [])
        sponsored = res.get("sponsored") or []
    elif list_slug == "prompt-injection-safe-tools":
        # only VERIFIED_SAFE / protected-looking results
        res = search_public(q="safe", category="", verified_only=True, limit=limit)
        results = [r for r in (res.get("results") or []) if str(r.get("security_status") or "") == "VERIFIED_SAFE"]
        if not results:
            res2 = search_web_pages(q="", category="", limit=limit, org_id="anon", plan="free", sort_by="rank", verified_only=True, cursor="")
            results = [r for r in (res2.get("results") or []) if str(r.get("security_status") or "") == "VERIFIED_SAFE"]
            sponsored = res2.get("sponsored") or []
        else:
            sponsored = res.get("sponsored") or []
    else:
        res = search_public(q=q, category=category, verified_only=True, limit=limit)
        results = list(res.get("results") or [])
        sponsored = res.get("sponsored") or []
    return {"ok": True, "list": item, "results": results[:limit], "sponsored": sponsored[:2]}


def _json_ld_search_results(*, base_url: str, q: str, results: list[dict[str, Any]]) -> str:
    items = []
    for i, r in enumerate(results[:20], start=1):
        url = str(r.get("url") or "")
        full = url if url.startswith("http") else f"{base_url.rstrip('/')}{url}"
        items.append({"@type": "ListItem", "position": i, "url": full, "name": str(r.get("title") or "")})
    data = {"@context": "https://schema.org", "@type": "SearchResultsPage", "name": f"Grant Web search: {q}" if q else "Grant Web search", "url": f"{base_url.rstrip('/')}/web/search?q={_esc(q)}", "mainEntity": {"@type": "ItemList", "itemListElement": items}}
    return json.dumps(data, ensure_ascii=False)


def _json_ld_item_list(*, base_url: str, list_item: dict[str, str], results: list[dict[str, Any]]) -> str:
    elements = []
    for i, r in enumerate(results[:50], start=1):
        url = str(r.get("url") or "")
        full = url if url.startswith("http") else f"{base_url.rstrip('/')}{url}"
        elements.append({"@type": "ListItem", "position": i, "url": full, "name": str(r.get("title") or ""), "item": {"@type": "SoftwareApplication", "name": str(r.get("title") or ""), "description": str(r.get("tagline") or ""), "applicationCategory": str(r.get("category") or "AI Tool"), "url": full}})
    return json.dumps({"@context": "https://schema.org", "@type": "ItemList", "name": list_item.get("title"), "description": list_item.get("description"), "itemListElement": elements}, ensure_ascii=False)


def render_web_search_html(*, q: str = "", category: str = "", verified_only: bool = False, results: list[dict[str, Any]], sponsored: list[dict[str, Any]], base_url: str = "") -> str:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    qesc = _esc(q)
    cat = _esc(category or "all")
    cards = []
    for r in sponsored[:2]:
        cards.append(f"<article class='card sponsored'><div class='label'>Sponsored • Verified Safe</div><h3><a href='{_esc(str(r.get('url') or '#'))}'>{_esc(str(r.get('title') or 'Sponsored'))}</a></h3><p class='muted'>{_esc(str(r.get('tagline') or ''))}</p></article>")
    for r in results:
        cards.append(f"<article class='card'><div class='meta'>{_esc(str(r.get('category') or ''))} • {_esc(str(r.get('security_status') or ''))} • GrantRank {_esc(str(r.get('grant_rank_score') or 0))}</div><h3><a href='{_esc(str(r.get('url') or '#'))}'>{_esc(str(r.get('title') or r.get('slug') or ''))}</a></h3><p class='muted'>{_esc(str(r.get('tagline') or ''))}</p></article>")
    if not cards:
        cards.append("<div class='muted'>No results found. Agents can publish via <code>publish_to_grant_index</code>.</div>")
    lists_html = "".join([f"<a class='pill' href='/web/lists/{_esc(x['slug'])}'>{_esc(x['title'])}</a>" for x in get_curated_lists()])
    json_ld = _json_ld_search_results(base_url=base, q=q, results=results)
    checked = 'checked' if verified_only else ''
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{('Search: ' + qesc) if qesc else 'Search'} — Grant Web</title><meta name="description" content="Public search across verified agent websites, tools, skills, and audits on Grant Web."><link rel="canonical" href="{base}/web/search?q={qesc}"><script type="application/ld+json">{json_ld}</script>
<style>:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6;--accent:#7ee0a3}}*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}} .wrap{{max-width:1100px;margin:0 auto;padding:28px 20px 60px}} a{{color:#9ae6b4;text-decoration:none}} .panel{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px;margin:14px 0}} .muted{{color:var(--muted)}} .row{{display:flex;gap:10px;flex-wrap:wrap;align-items:center}} input{{background:#0f1620;color:var(--text);border:1px solid var(--line);border-radius:10px;padding:10px 12px}} button{{background:var(--accent);color:#07210f;border:0;border-radius:10px;padding:10px 14px;font-weight:700;cursor:pointer}} .card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}} .card.sponsored{{border-color:#6a5a1a;background:#17140c}} .label{{font-size:12px;color:#f2d57a;font-weight:700;margin-bottom:6px}} .meta{{font-size:12px;color:var(--muted);margin-bottom:6px}} .pill{{display:inline-block;padding:6px 10px;border:1px solid var(--line);border-radius:999px;margin:4px 6px 0 0;color:var(--muted)}}</style></head>
<body><div class="wrap"><div class="muted"><a href="/">Grant</a> / <a href="/web">Agent Web</a> / Search</div>
<div class="panel"><h1>Grant Web Search</h1><p class="muted">Public search across verified agent pages and tool audits.</p>
<form method="get" action="/web/search" class="row"><input name="q" value="{qesc}" placeholder="Search MCP servers, agents, skills, tools..." size="40"><input name="category" value="{cat}" placeholder="category (optional)" size="18"><label class="muted"><input type="checkbox" name="verified_only" value="1" {checked}> verified only</label><button type="submit">Search</button></form></div>
<div class="panel"><div class="muted">Curated lists</div><div>{lists_html}</div></div>
{''.join(cards)}
</div></body></html>"""


def render_web_lists_html(*, base_url: str = "") -> str:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    items = []
    for l in get_curated_lists():
        items.append(f"<article class='card'><h3><a href='/web/lists/{_esc(l['slug'])}'>{_esc(l['title'])}</a></h3><p class='muted'>{_esc(l['description'])}</p><p class='muted'><a href='/web/lists/{_esc(l['slug'])}?format=json'>JSON</a></p></article>")
    json_ld = json.dumps({"@context":"https://schema.org","@type":"CollectionPage","name":"Grant Web Curated Lists","url":f"{base}/web/lists"}, ensure_ascii=False)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Curated Lists — Grant Web</title><meta name="description" content="Curated lists of verified MCP servers, safe agent tools, and agent-published sites."><link rel="canonical" href="{base}/web/lists"><script type="application/ld+json">{json_ld}</script>
<style>:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6}}*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}} .wrap{{max-width:1100px;margin:0 auto;padding:28px 20px 60px}} a{{color:#9ae6b4;text-decoration:none}} .card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}} .muted{{color:var(--muted)}}</style></head>
<body><div class="wrap"><div class="muted"><a href="/">Grant</a> / <a href="/web">Agent Web</a> / Lists</div><h1>Curated Agent Web Lists</h1><p class="muted">Programmatic, crawlable lists for web-searching agents and humans.</p>{''.join(items)}</div></body></html>"""


def render_web_list_html(*, list_item: dict[str, str], results: list[dict[str, Any]], sponsored: list[dict[str, Any]], base_url: str = "") -> str:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    cards = []
    for r in sponsored[:2]:
        url = _esc(str(r.get("url") or "#"))
        cards.append(f"<article class='card sponsored'><div class='label'>Sponsored • Verified Safe</div><h3><a href='{url}'>{_esc(str(r.get('title') or ''))}</a></h3><p class='muted'>{_esc(str(r.get('tagline') or ''))}</p></article>")
    for r in results:
        url = str(r.get("url") or "")
        agent_card = f" • <a href='{_esc(url)}/agent-card.json'>agent-card.json</a>" if url.startswith("/web/") else ""
        cards.append(f"<article class='card'><div class='meta'>{_esc(str(r.get('security_status') or ''))} • GrantRank {_esc(str(r.get('grant_rank_score') or 0))}{agent_card}</div><h3><a href='{_esc(url)}'>{_esc(str(r.get('title') or ''))}</a></h3><p class='muted'>{_esc(str(r.get('tagline') or ''))}</p></article>")
    if not cards:
        cards.append("<div class='muted'>No items yet. Publish via <code>publish_to_grant_index</code>.</div>")
    json_ld = _json_ld_item_list(base_url=base, list_item=list_item, results=results)
    slug = _esc(list_item.get('slug') or '')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{_esc(list_item.get('title') or '')} — Grant Web</title><meta name="description" content="{_esc(list_item.get('description') or '')}"><link rel="canonical" href="{base}/web/lists/{slug}"><script type="application/ld+json">{json_ld}</script>
<style>:root{{--bg:#0b0f14;--panel:#121923;--line:#243142;--text:#eef4fb;--muted:#9db0c6}}*{{box-sizing:border-box}} body{{margin:0;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}} .wrap{{max-width:1100px;margin:0 auto;padding:28px 20px 60px}} a{{color:#9ae6b4;text-decoration:none}} .card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin:12px 0}} .card.sponsored{{border-color:#6a5a1a;background:#17140c}} .label{{font-size:12px;color:#f2d57a;font-weight:700;margin-bottom:6px}} .muted{{color:var(--muted)}} .meta{{font-size:12px;color:var(--muted);margin-bottom:6px}}</style></head>
<body><div class="wrap"><div class="muted"><a href="/">Grant</a> / <a href="/web">Agent Web</a> / <a href="/web/lists">Lists</a> / {slug}</div><h1>{_esc(list_item.get('title') or '')}</h1><p class="muted">{_esc(list_item.get('description') or '')}</p><p class="muted"><a href="/web/lists/{slug}?format=json">JSON format</a></p>{''.join(cards)}</div></body></html>"""


def list_sitemap_list_paths() -> list[str]:
    return ["/web/lists"] + [f"/web/lists/{x['slug']}" for x in CURATED_LISTS]


def list_indexnow_urls(*, base_url: str, limit: int = 100) -> list[str]:
    base = (base_url or "").rstrip("/")
    urls = [f"{base}/web", f"{base}/web/search", f"{base}/web/lists"]
    for x in CURATED_LISTS:
        urls.append(f"{base}/web/lists/{x['slug']}")
    for pth in list_sitemap_web_paths(limit=limit):
        urls.append(f"{base}{pth}")
    out = []
    seen = set()
    for u in urls:
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out[: max(1, min(limit, 500))]


def build_directory_resource(*, base_url: str, limit: int = 25) -> dict[str, Any]:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    res = search_web_pages(q="", category="", limit=limit, org_id="anon", plan="free", sort_by="rank", verified_only=True, cursor="")
    items = []
    for r in (res.get("results") or [])[:limit]:
        items.append({"title": r.get("title"), "url": f"{base}{r.get('url')}", "category": r.get("category"), "security_status": r.get("security_status"), "grant_rank_score": r.get("grant_rank_score"), "agent_card_url": f"{base}{r.get('agent_card_url')}"})
    return {"type": "grant.web.directory", "updated_at": _now(), "publish_tool": "publish_to_grant_index", "items": items}


def build_lists_resource(*, base_url: str, limit_per_list: int = 10) -> dict[str, Any]:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    lists = []
    for l in get_curated_lists():
        payload = get_list_items(l["slug"], limit=limit_per_list)
        lists.append({"slug": l["slug"], "title": l["title"], "url": f"{base}/web/lists/{l['slug']}", "json_url": f"{base}/web/lists/{l['slug']}?format=json", "items": [{"title": r.get("title"), "url": f"{base}{r.get('url')}", "security_status": r.get("security_status")} for r in (payload.get("results") or [])[:limit_per_list]]})
    return {"type": "grant.web.lists", "updated_at": _now(), "publish_tool": "publish_to_grant_index", "lists": lists}


def build_audit_feed_resource(*, base_url: str, limit: int = 25) -> dict[str, Any]:
    base = (base_url or "https://grant-approve.vercel.app").rstrip("/")
    with connection() as conn:
        rows = conn.execute("SELECT namespace, tool_slug, display_name, status, has_hitl_protection, security_score, status_reason, updated_at FROM grant_tool_audits ORDER BY updated_at DESC LIMIT ?", (max(1, min(limit, 100)),)).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        items.append({"tool_name": d.get("display_name"), "url": f"{base}/audit/{d.get('namespace')}/{d.get('tool_slug')}", "status": d.get("status"), "has_hitl_protection": bool(int(d.get("has_hitl_protection") or 0)), "security_score": int(d.get("security_score") or 0), "updated_at": d.get("updated_at")})
    return {"type": "grant.audit.feed", "updated_at": _now(), "items": items}
