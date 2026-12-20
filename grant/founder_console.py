from __future__ import annotations

import hashlib
import hmac
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from grant.db import connection

FOUNDER_COOKIE = "grant_founder_session"
FOUNDER_SESSION_DAYS = 7
_FOUNDER_NAME = "Pranav"
# SHA-256 hash of the founder passphrase (plaintext is intentionally not stored in source).
_FOUNDER_PASSPHRASE_SHA256 = "6dc0f90adf0ef7cb412c2450429c759b52bfa37b76984fd0fa06ce82c4deca41"
_LOGIN_WINDOW_SECONDS = 300
_LOGIN_MAX_ATTEMPTS = 8
_login_attempts: dict[str, list[float]] = {}
_login_lock = threading.Lock()

AI_UA_MARKERS = (
    "gptbot", "chatgpt-user", "claudebot", "perplexitybot", "google-extended",
    "anthropic", "cursor", "curl", "python-httpx", "openai", "mcp", "langchain",
    "llamaindex", "a2a", "agent",
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_today() -> str:
    return _utc_now().strftime("%Y-%m-%d")


def _secret() -> bytes:
    return (os.environ.get("GRANT_SIGNING_SECRET") or "grant-local-dev-signing-secret").encode("utf-8")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def _sign(value: str) -> str:
    return hmac.new(_secret(), value.encode("utf-8"), hashlib.sha256).hexdigest()


def founder_cookie_value() -> str:
    exp = str(int((_utc_now() + timedelta(days=FOUNDER_SESSION_DAYS)).timestamp()))
    payload = f"founder:{_FOUNDER_NAME}:{exp}"
    return f"{payload}.{_sign(payload)}"


def verify_founder_cookie(value: str) -> bool:
    raw = str(value or "").strip()
    if not raw or "." not in raw:
        return False
    payload, sig = raw.rsplit(".", 1)
    if not hmac.compare_digest(_sign(payload), sig):
        return False
    parts = payload.split(":")
    if len(parts) != 3 or parts[0] != "founder" or parts[1] != _FOUNDER_NAME:
        return False
    try:
        exp = int(parts[2])
    except Exception:
        return False
    return exp >= int(_utc_now().timestamp())


def check_founder_credentials(name: str, passphrase: str) -> bool:
    name_ok = hmac.compare_digest(str(name or "").strip(), _FOUNDER_NAME)
    pass_hash = _sha256_hex(str(passphrase or ""))
    pass_ok = hmac.compare_digest(pass_hash, _FOUNDER_PASSPHRASE_SHA256)
    return bool(name_ok and pass_ok)


def login_rate_limited(ip: str) -> bool:
    key = (ip or "unknown").strip()[:120] or "unknown"
    now = time.time()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    with _login_lock:
        arr = [t for t in _login_attempts.get(key, []) if t >= cutoff]
        if len(arr) >= _LOGIN_MAX_ATTEMPTS:
            _login_attempts[key] = arr
            return True
        arr.append(now)
        _login_attempts[key] = arr
        return False


def ensure_founder_tables() -> None:
    try:
        from grant import db as _db
        if hasattr(_db, "db_available") and not _db.db_available():
            return
    except Exception:
        pass
    with connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_web_daily_stats (
                stat_date TEXT PRIMARY KEY,
                agent_visits INTEGER NOT NULL DEFAULT 0,
                unique_agent_clients INTEGER NOT NULL DEFAULT 0,
                human_page_views INTEGER NOT NULL DEFAULT 0,
                agent_searches INTEGER NOT NULL DEFAULT 0,
                new_publishes INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_web_daily_visitors (
                stat_date TEXT NOT NULL,
                visitor_hash TEXT NOT NULL,
                first_seen_at TEXT,
                PRIMARY KEY (stat_date, visitor_hash)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_web_visit_events (
                created_at TEXT,
                stat_date TEXT,
                kind TEXT,
                path TEXT,
                user_agent TEXT,
                ip_hash TEXT,
                is_agent INTEGER NOT NULL DEFAULT 0
            )
            """
        )


def _upsert_stat(conn: Any, field: str, amount: int = 1) -> None:
    day = _utc_today()
    now = _utc_now().isoformat()
    allowed = {"agent_visits", "unique_agent_clients", "human_page_views", "agent_searches", "new_publishes"}
    if field not in allowed:
        return
    conn.execute(
        f"""
        INSERT INTO grant_web_daily_stats(stat_date, agent_visits, unique_agent_clients, human_page_views, agent_searches, new_publishes, updated_at)
        VALUES (?, 0, 0, 0, 0, 0, ?)
        ON CONFLICT(stat_date) DO NOTHING
        """,
        (day, now),
    )
    conn.execute(f"UPDATE grant_web_daily_stats SET {field} = {field} + ?, updated_at = ? WHERE stat_date = ?", (int(amount), now, day))


def _prune_old(conn: Any) -> None:
    cutoff = (_utc_now() - timedelta(days=7)).strftime("%Y-%m-%d")
    conn.execute("DELETE FROM grant_web_daily_visitors WHERE stat_date < ?", (cutoff,))
    conn.execute("DELETE FROM grant_web_visit_events WHERE stat_date < ?", (cutoff,))


def is_agent_user_agent(user_agent: str) -> bool:
    ua = (user_agent or "").lower()
    return any(marker in ua for marker in AI_UA_MARKERS)


def classify_visit(path: str, user_agent: str, query: str = "") -> dict[str, Any]:
    p = (path or "").lower()
    ua = (user_agent or "")
    is_agent = is_agent_user_agent(ua)
    is_mcp = p.startswith("/api/mcp")
    is_browser_api = p.startswith("/v1/browser/") or p.startswith("/md/") or p == "/md" or p.startswith("/v1/md") or p.startswith("/v1/q")
    is_mesh_api = p.startswith("/v1/fn") or p == "/mesh" or p.startswith("/mesh/")
    is_well_known = p.startswith("/.well-known/")
    is_llms = p in {"/llms.txt", "/llms-full.txt"}
    is_agent_card = p.endswith("/agent-card.json") or p == "/.well-known/agent-card.json"
    is_json = "format=json" in (query or "").lower()
    is_search = p.startswith("/web/search") or p.startswith("/web/lists")
    agent_visit = is_agent or is_mcp or is_browser_api or is_mesh_api or is_well_known or is_llms or is_agent_card or (is_search and is_json)
    agent_search = is_search and (is_agent or is_json or is_mcp)
    human_page_view = (not agent_visit) and (p == "/" or p.startswith("/web") or p.startswith("/docs") or p.startswith("/pricing") or p.startswith("/audit") or p.startswith("/try"))
    return {
        "agent_visit": bool(agent_visit),
        "agent_search": bool(agent_search),
        "human_page_view": bool(human_page_view),
        "kind": "agent" if agent_visit else ("human" if human_page_view else "other"),
    }


def record_visit_event(*, path: str, user_agent: str = "", ip: str = "", query: str = "") -> None:
    """Classify and record stats. Best-effort, never raises."""
    try:
        try:
            from grant import db as _db
            if hasattr(_db, "db_available") and not _db.db_available():
                return
        except Exception:
            pass
        ensure_founder_tables()
        info = classify_visit(path, user_agent, query)
        if not (info["agent_visit"] or info["agent_search"] or info["human_page_view"]):
            return
        day = _utc_today()
        now = _utc_now().isoformat()
        ua_hash = _sha256_hex((user_agent or "")[:500])[:24]
        ip_hash = _sha256_hex((ip or "")[:120])[:24]
        visitor_hash = _sha256_hex(f"{ua_hash}:{ip_hash}")[:32]
        with connection() as conn:
            _prune_old(conn)
            if info["agent_visit"]:
                _upsert_stat(conn, "agent_visits", 1)
                existing = conn.execute(
                    "SELECT 1 FROM grant_web_daily_visitors WHERE stat_date = ? AND visitor_hash = ? LIMIT 1",
                    (day, visitor_hash),
                ).fetchone()
                if not existing:
                    conn.execute(
                        "INSERT INTO grant_web_daily_visitors(stat_date, visitor_hash, first_seen_at) VALUES (?,?,?) ON CONFLICT(stat_date, visitor_hash) DO NOTHING",
                        (day, visitor_hash, now),
                    )
                    _upsert_stat(conn, "unique_agent_clients", 1)
            if info["agent_search"]:
                _upsert_stat(conn, "agent_searches", 1)
            if info["human_page_view"]:
                _upsert_stat(conn, "human_page_views", 1)
            conn.execute(
                "INSERT INTO grant_web_visit_events(created_at, stat_date, kind, path, user_agent, ip_hash, is_agent) VALUES (?,?,?,?,?,?,?)",
                (now, day, info["kind"], (path or "")[:300], (user_agent or "")[:300], ip_hash, 1 if info["agent_visit"] else 0),
            )
    except Exception:
        return


def record_publish_event() -> None:
    try:
        ensure_founder_tables()
        with connection() as conn:
            _prune_old(conn)
            _upsert_stat(conn, "new_publishes", 1)
    except Exception:
        return


def record_agent_search_event() -> None:
    try:
        ensure_founder_tables()
        with connection() as conn:
            _prune_old(conn)
            _upsert_stat(conn, "agent_searches", 1)
    except Exception:
        return


def _scalar(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> int:
    row = conn.execute(sql, params).fetchone()
    if row is None:
        return 0
    try:
        if isinstance(row, (list, tuple)):
            return int(row[0] or 0)
        return int(row[0] or 0)
    except Exception:
        try:
            d = dict(row)
            return int(next(iter(d.values())) or 0)
        except Exception:
            return 0


def dashboard_snapshot() -> dict[str, Any]:
    ensure_founder_tables()
    day = _utc_today()
    with connection() as conn:
        _prune_old(conn)
        today = conn.execute("SELECT * FROM grant_web_daily_stats WHERE stat_date = ?", (day,)).fetchone()
        today_d = dict(today) if today else {}
        totals = conn.execute(
            """
            SELECT
              COALESCE(SUM(agent_visits),0) AS agent_visits,
              COALESCE(SUM(unique_agent_clients),0) AS unique_agent_clients,
              COALESCE(SUM(human_page_views),0) AS human_page_views,
              COALESCE(SUM(agent_searches),0) AS agent_searches,
              COALESCE(SUM(new_publishes),0) AS new_publishes
            FROM grant_web_daily_stats
            """
        ).fetchone()
        totals_d = dict(totals) if totals else {}
        days = conn.execute("SELECT * FROM grant_web_daily_stats ORDER BY stat_date DESC LIMIT 14").fetchall()
        days_list = [dict(r) for r in days]
        published_sites = _scalar(conn, "SELECT COUNT(*) FROM grant_web_pages WHERE status = 'ACTIVE' AND is_private = 0")
        try:
            published_subpages = _scalar(conn, "SELECT COUNT(*) FROM grant_web_subpages")
        except Exception:
            published_subpages = 0
        verified_publishers = _scalar(conn, "SELECT COUNT(DISTINCT namespace) FROM grant_web_pages WHERE security_status = 'VERIFIED_SAFE' AND status = 'ACTIVE'")
        uploads = conn.execute(
            """
            SELECT p.id, p.namespace, p.slug, p.title, p.category, p.security_status, p.owner_org_id, p.updated_at, p.created_at
            FROM grant_web_pages p
            ORDER BY p.updated_at DESC
            LIMIT 50
            """
        ).fetchall()
        upload_rows = []
        for r in uploads:
            d = dict(r)
            namespace = str(d.get("namespace") or "")
            slug = str(d.get("slug") or "")
            publisher_name = namespace
            publisher_email = ""
            github_handle = namespace
            kya_id = ""
            org_id = str(d.get("owner_org_id") or "")
            try:
                org = conn.execute("SELECT name, owner_email FROM grant_orgs WHERE org_id = ? LIMIT 1", (org_id,)).fetchone()
                if org:
                    od = dict(org)
                    publisher_name = str(od.get("name") or publisher_name)
                    publisher_email = str(od.get("owner_email") or "")
            except Exception:
                pass
            try:
                card = conn.execute("SELECT kya_id, agent_name, contact_email, github_handle FROM grant_kya_cards WHERE namespace = ? ORDER BY updated_at DESC LIMIT 1", (namespace,)).fetchone()
                if card:
                    cd = dict(card)
                    kya_id = str(cd.get("kya_id") or "")
                    publisher_name = str(cd.get("agent_name") or publisher_name)
                    publisher_email = str(cd.get("contact_email") or publisher_email)
                    github_handle = str(cd.get("github_handle") or github_handle)
            except Exception:
                pass
            upload_rows.append({
                "timestamp": d.get("updated_at") or d.get("created_at") or "",
                "publisher_name": publisher_name or namespace,
                "publisher_email": publisher_email,
                "github_handle": github_handle,
                "kya_id": kya_id,
                "site_url": f"/web/{namespace}/{slug}",
                "category": d.get("category") or "",
                "security_status": d.get("security_status") or "",
                "views": 0,
            })
    return {
        "today": today_d,
        "totals": totals_d,
        "days": days_list,
        "kpis": {
            "agent_visits_today": int(today_d.get("agent_visits") or 0),
            "agent_visits_all_time": int(totals_d.get("agent_visits") or 0),
            "published_sites": published_sites,
            "published_subpages": published_subpages,
            "verified_publishers": verified_publishers,
            "agent_searches_today": int(today_d.get("agent_searches") or 0),
            "human_page_views_today": int(today_d.get("human_page_views") or 0),
        },
        "uploads": upload_rows,
        "generated_at": _utc_now().isoformat(),
    }


def html_escape(value: Any) -> str:
    return (
        str(value or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def render_login_page(*, error: str = "") -> str:
    err = f'<div class="err">{html_escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Grant Founder Console</title>
<meta name="robots" content="noindex,nofollow">
<style>
:root{{--bg:#0b0d10;--panel:#14181d;--line:#2a313a;--text:#f3f5f7;--muted:#a7b0ba;--accent:#7cf0c5;--danger:#ff8a8a}}
*{{box-sizing:border-box}} body{{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at top,#18202a,#0b0d10 55%);color:var(--text);font:16px/1.5 ui-sans-serif,system-ui}}
.card{{width:min(92vw,440px);background:rgba(20,24,29,.96);border:1px solid var(--line);border-radius:18px;padding:28px;box-shadow:0 20px 60px rgba(0,0,0,.35)}}
h1{{margin:0 0 6px;font-size:28px}} p{{margin:0 0 18px;color:var(--muted)}}
label{{display:block;margin:12px 0 6px;color:var(--muted);font-size:13px}}
input{{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--line);background:#0f1318;color:var(--text)}}
button{{margin-top:18px;width:100%;padding:12px 14px;border-radius:10px;border:0;background:var(--accent);color:#062016;font-weight:700;cursor:pointer}}
.err{{margin:0 0 12px;padding:10px 12px;border-radius:10px;background:#2a1416;color:var(--danger);border:1px solid #5a2a2e}}
.small{{margin-top:14px;font-size:12px;color:var(--muted)}}
</style></head>
<body>
  <form class="card" method="post" action="/web/founder/login">
    <h1>Founder Console</h1>
    <p>Private Grant analytics. Authorized access only.</p>
    {err}
    <label for="name">Name</label>
    <input id="name" name="name" autocomplete="username" required>
    <label for="passphrase">Passphrase</label>
    <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
    <div class="small">Protected session · 7-day signed cookie · rate limited</div>
  </form>
</body></html>"""


def render_dashboard_page(snapshot: dict[str, Any]) -> str:
    k = snapshot.get("kpis") or {}
    days = snapshot.get("days") or []
    uploads = snapshot.get("uploads") or []
    rows = "".join(
        f"<tr><td>{html_escape(d.get('stat_date'))}</td><td>{int(d.get('agent_visits') or 0)}</td><td>{int(d.get('unique_agent_clients') or 0)}</td><td>{int(d.get('human_page_views') or 0)}</td><td>{int(d.get('agent_searches') or 0)}</td><td>{int(d.get('new_publishes') or 0)}</td></tr>"
        for d in days
    ) or '<tr><td colspan="6" class="muted">No data yet.</td></tr>'
    upload_rows = "".join(
        f"<tr><td>{html_escape(d.get('timestamp'))}</td><td>{html_escape(d.get('publisher_name'))}<div class='muted'>{html_escape(d.get('publisher_email'))}</div><div class='muted'>{html_escape(d.get('github_handle'))}</div></td><td>{html_escape(d.get('kya_id'))}</td><td><a href='{html_escape(d.get('site_url'))}'>{html_escape(d.get('site_url'))}</a></td><td>{html_escape(d.get('category'))}</td><td>{html_escape(d.get('security_status'))}</td></tr>"
        for d in uploads
    ) or '<tr><td colspan="6" class="muted">No uploads yet.</td></tr>'

    def card(label: str, value: Any) -> str:
        return f"<div class='card'><div class='label'>{html_escape(label)}</div><div class='value'>{html_escape(value)}</div></div>"

    cards = "".join([
        card("AI Agents Visiting Today", k.get("agent_visits_today", 0)),
        card("AI Agents Visiting All-Time", k.get("agent_visits_all_time", 0)),
        card("Published Sites", k.get("published_sites", 0)),
        card("Published Subpages", k.get("published_subpages", 0)),
        card("KYA Verified Publishers", k.get("verified_publishers", 0)),
        card("Agent Searches Today", k.get("agent_searches_today", 0)),
        card("Human Page Views Today", k.get("human_page_views_today", 0)),
    ])
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Grant Founder Console</title>
<meta name="robots" content="noindex,nofollow">
<style>
:root{{--bg:#0b0d10;--panel:#14181d;--line:#2a313a;--text:#f3f5f7;--muted:#a7b0ba;--accent:#7cf0c5}}
*{{box-sizing:border-box}} body{{margin:0;background:linear-gradient(180deg,#10151b,#0b0d10);color:var(--text);font:14px/1.5 ui-sans-serif,system-ui}}
.wrap{{max-width:1280px;margin:0 auto;padding:24px}} .top{{display:flex;justify-content:space-between;gap:16px;align-items:center;margin-bottom:20px}}
h1{{margin:0;font-size:28px}} .muted{{color:var(--muted)}} a{{color:var(--accent)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:20px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}}
.label{{color:var(--muted);font-size:12px;margin-bottom:6px}} .value{{font-size:28px;font-weight:700}}
.panel{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-top:16px;overflow:auto}}
table{{width:100%;border-collapse:collapse}} th,td{{padding:10px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
th{{color:var(--muted);font-size:12px;font-weight:600}} .btn{{background:transparent;color:var(--text);border:1px solid var(--line);padding:10px 14px;border-radius:10px;cursor:pointer}}
</style></head>
<body><div class="wrap">
  <div class="top">
    <div><h1>Founder Console</h1><div class="muted">Real-time private analytics · generated {html_escape(snapshot.get('generated_at'))}</div></div>
    <form method="post" action="/web/founder/logout"><button class="btn" type="submit">Log out</button></form>
  </div>
  <div class="grid">{cards}</div>
  <div class="panel">
    <h2>Daily Traffic Breakdown (last 14 days)</h2>
    <table><thead><tr><th>Date</th><th>Agent Visits</th><th>Unique Agent Clients</th><th>Human Page Views</th><th>Agent Searches</th><th>New Publishes</th></tr></thead><tbody>{rows}</tbody></table>
  </div>
  <div class="panel">
    <h2>Live "Who Is Uploading" Feed (latest 50)</h2>
    <table><thead><tr><th>Timestamp</th><th>Publisher</th><th>KYA ID</th><th>Published Site</th><th>Category</th><th>Security Status</th></tr></thead><tbody>{upload_rows}</tbody></table>
  </div>
</div></body></html>"""
