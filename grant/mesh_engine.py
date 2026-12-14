from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any

from grant.db import connection, transaction

MAX_RECIPE_BYTES = 4096
DEFAULT_TOKENS_SAVED_PER_RUN = 4500


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _base() -> str:
    return (os.environ.get("GRANT_PUBLIC_BASE_URL") or "https://grant-approve.vercel.app").rstrip("/")


def _sha256_hex(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _fn_hash(task_slug: str, target_url_template: str) -> str:
    canonical = f"{(task_slug or '').strip().lower()}|{(target_url_template or '').strip()}"
    return _sha256_hex(canonical)[:24]


def _recipe_sha(recipe: dict[str, Any]) -> str:
    return _sha256_hex(_canonical_json(recipe))


def _row(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    if isinstance(row, dict):
        return row
    try:
        return dict(row)
    except Exception:
        return None


def _ensure_tables() -> None:
    # Migration is source of truth; this is a safe runtime fallback for local/dev.
    with connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_mesh_functions (
                fn_hash TEXT PRIMARY KEY,
                task_slug TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                target_url_template TEXT NOT NULL,
                recipe_json TEXT NOT NULL,
                recipe_sha256 TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                kya_id TEXT,
                owner_user_id TEXT,
                security_status TEXT NOT NULL DEFAULT 'VERIFIED_SAFE',
                health_status TEXT NOT NULL DEFAULT 'HEALTHY',
                execution_count INTEGER NOT NULL DEFAULT 0,
                tokens_saved_total INTEGER NOT NULL DEFAULT 0,
                heal_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT,
                updated_at TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_grant_mesh_functions_task_slug ON grant_mesh_functions(task_slug)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_grant_mesh_functions_health_exec ON grant_mesh_functions(health_status, execution_count DESC)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS grant_mesh_heal_candidates (
                id TEXT PRIMARY KEY,
                fn_hash TEXT NOT NULL,
                patch_sha256 TEXT NOT NULL,
                candidate_recipe_json TEXT NOT NULL,
                reporter_kya_id TEXT NOT NULL,
                proof_receipt_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                created_at TEXT,
                UNIQUE(fn_hash, patch_sha256, reporter_kya_id)
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_grant_mesh_heal_candidates_fn_patch ON grant_mesh_heal_candidates(fn_hash, patch_sha256, status)")


def _collect_strings(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)
            _collect_strings(v, out)
    elif isinstance(value, list):
        for v in value:
            _collect_strings(v, out)


def _validate_recipe(recipe: dict[str, Any], *, title: str = "", description: str = "") -> dict[str, Any]:
    from grant.sanitizer import scan_content
    from grant.browser_engine import validate_external_url

    if not isinstance(recipe, dict):
        raise ValueError("recipe_json must be an object.")
    recipe_json = _canonical_json(recipe)
    if len(recipe_json.encode("utf-8")) > MAX_RECIPE_BYTES:
        raise ValueError("recipe_json exceeds 4 KB (4096 bytes) limit.")
    for key in ("url", "target_url", "target_url_template", "endpoint", "fetch_url", "source_url"):
        v = recipe.get(key)
        if isinstance(v, str) and v.strip():
            validate_external_url(v.strip())
    parts: list[str] = [title or "", description or ""]
    _collect_strings(recipe, parts)
    scan = scan_content(*parts)
    if scan.get("quarantined"):
        raise ValueError("Recipe blocked by sanitizer: " + ",".join(scan.get("reasons") or ["unsafe"]))
    return recipe


def _validate_target_url(target_url_template: str) -> str:
    from grant.browser_engine import validate_external_url
    target = str(target_url_template or "").strip()
    if not target:
        raise ValueError("target_url_template is required.")
    return validate_external_url(target)


def compile_mesh_function(
    *,
    task_slug: str,
    title: str,
    description: str,
    target_url_template: str,
    recipe_dict: dict[str, Any],
    kya_id: str | None = None,
    owner_user_id: str | None = None,
) -> dict[str, Any]:
    _ensure_tables()
    task = str(task_slug or "").strip().lower().replace(" ", "-")[:80]
    if not task:
        raise ValueError("task_slug is required.")
    title_s = str(title or "").strip()[:120]
    desc_s = str(description or "").strip()[:500]
    if not title_s:
        raise ValueError("title is required.")
    if not desc_s:
        raise ValueError("description is required.")
    target = _validate_target_url(target_url_template)
    recipe = _validate_recipe(recipe_dict or {}, title=title_s, description=desc_s)
    recipe = dict(recipe)
    recipe.setdefault("method", "GET")
    recipe.setdefault("target_url_template", target)
    recipe.setdefault("zero_token_mode", True)
    recipe_json = _canonical_json(recipe)
    if len(recipe_json.encode("utf-8")) > MAX_RECIPE_BYTES:
        raise ValueError("recipe_json exceeds 4 KB (4096 bytes) limit.")
    fn_hash = _fn_hash(task, target)
    recipe_sha = _recipe_sha(recipe)
    now = _now()
    with transaction() as conn:
        existing = _row(conn.execute("SELECT fn_hash, version, execution_count, tokens_saved_total, heal_count, created_at FROM grant_mesh_functions WHERE fn_hash=? LIMIT 1", (fn_hash,)).fetchone())
        if existing:
            conn.execute(
                """
                UPDATE grant_mesh_functions
                SET task_slug=?, title=?, description=?, target_url_template=?, recipe_json=?, recipe_sha256=?, kya_id=COALESCE(?, kya_id), owner_user_id=COALESCE(?, owner_user_id), security_status='VERIFIED_SAFE', updated_at=?
                WHERE fn_hash=?
                """,
                (task, title_s, desc_s, target, recipe_json, recipe_sha, (str(kya_id).strip() or None), (str(owner_user_id).strip() or None), now, fn_hash),
            )
            version = int(existing.get("version") or 1)
            created_at = existing.get("created_at") or now
            execution_count = int(existing.get("execution_count") or 0)
            tokens_saved_total = int(existing.get("tokens_saved_total") or 0)
            heal_count = int(existing.get("heal_count") or 0)
        else:
            conn.execute(
                """
                INSERT INTO grant_mesh_functions(fn_hash, task_slug, title, description, target_url_template, recipe_json, recipe_sha256, version, kya_id, owner_user_id, security_status, health_status, execution_count, tokens_saved_total, heal_count, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (fn_hash, task, title_s, desc_s, target, recipe_json, recipe_sha, 1, (str(kya_id).strip() or None), (str(owner_user_id).strip() or None), "VERIFIED_SAFE", "HEALTHY", 0, 0, 0, now, now),
            )
            version = 1
            created_at = now
            execution_count = 0
            tokens_saved_total = 0
            heal_count = 0
    base = _base()
    return {
        "ok": True,
        "fn_hash": fn_hash,
        "grant_uri": f"grant://fn/{fn_hash}",
        "url": f"{base}/v1/fn/{fn_hash}",
        "mesh_url": f"{base}/mesh/{fn_hash}",
        "task_slug": task,
        "title": title_s,
        "version": version,
        "recipe_sha256": recipe_sha,
        "security_status": "VERIFIED_SAFE",
        "health_status": "HEALTHY",
        "execution_count": execution_count,
        "tokens_saved_total": tokens_saved_total,
        "heal_count": heal_count,
        "created_at": created_at,
    }


def _increment_mesh_usage(fn_hash: str) -> None:
    _ensure_tables()
    now = _now()
    with transaction() as conn:
        conn.execute(
            "UPDATE grant_mesh_functions SET execution_count = execution_count + 1, tokens_saved_total = tokens_saved_total + ?, updated_at=? WHERE fn_hash=?",
            (DEFAULT_TOKENS_SAVED_PER_RUN, now, fn_hash),
        )
    # best-effort agent visit stat
    try:
        from grant.founder_console import record_visit_event
        record_visit_event(path=f"/v1/fn/{fn_hash}", user_agent="grant-mesh/4.0", ip="mesh", query="")
    except Exception:
        pass


def get_mesh_function(fn_hash: str) -> dict[str, Any] | None:
    _ensure_tables()
    with connection() as conn:
        row = _row(conn.execute("SELECT * FROM grant_mesh_functions WHERE fn_hash=? LIMIT 1", (str(fn_hash or "").strip(),)).fetchone())
    if not row:
        return None
    return row


def list_mesh_functions(*, q: str = "", limit: int = 50) -> list[dict[str, Any]]:
    _ensure_tables()
    lim = max(1, min(int(limit or 50), 100))
    query = str(q or "").strip().lower()
    with connection() as conn:
        if query:
            like = f"%{query}%"
            rows = conn.execute(
                """
                SELECT fn_hash, task_slug, title, description, target_url_template, recipe_sha256, version, security_status, health_status, execution_count, tokens_saved_total, heal_count, updated_at
                FROM grant_mesh_functions
                WHERE LOWER(task_slug) LIKE ? OR LOWER(title) LIKE ? OR LOWER(description) LIKE ? OR LOWER(target_url_template) LIKE ?
                ORDER BY execution_count DESC, updated_at DESC
                LIMIT ?
                """,
                (like, like, like, like, lim),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT fn_hash, task_slug, title, description, target_url_template, recipe_sha256, version, security_status, health_status, execution_count, tokens_saved_total, heal_count, updated_at
                FROM grant_mesh_functions
                ORDER BY execution_count DESC, updated_at DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
    return [_row(r) or {} for r in rows]


def _execute_recipe_live(row: dict[str, Any], params: dict[str, Any] | None = None) -> dict[str, Any]:
    from grant.browser_engine import _fetch_external, validate_external_url
    recipe = json.loads(row.get("recipe_json") or "{}")
    method = str(recipe.get("method") or "GET").upper()
    if method != "GET":
        raise ValueError("Only GET recipes can be executed live by the mesh switchboard.")
    target = str(recipe.get("target_url_template") or row.get("target_url_template") or "").strip()
    # simple param substitution {name}
    for k, v in (params or {}).items():
        target = target.replace("{" + str(k) + "}", str(v))
    target = validate_external_url(target)
    fetched = _fetch_external(target)
    body = fetched.get("body") or b""
    text = ""
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:
        text = str(body[:2000])
    # deterministic lightweight extraction (no browser) - return core fields + bounded preview
    output = {
        "url": fetched.get("final_url") or target,
        "status": fetched.get("status"),
        "content_type": fetched.get("content_type"),
        "bytes": len(body),
        "text_preview": text[:4000],
    }
    return output


def resolve_mesh_function(fn_hash: str, *, execute_live: bool = False, params: dict[str, Any] | None = None) -> dict[str, Any]:
    _ensure_tables()
    row = get_mesh_function(fn_hash)
    if not row:
        raise KeyError("mesh function not found")
    _increment_mesh_usage(row["fn_hash"])
    row = get_mesh_function(fn_hash) or row
    recipe = json.loads(row.get("recipe_json") or "{}")
    base = _base()
    result: dict[str, Any] = {
        "ok": True,
        "fn_hash": row["fn_hash"],
        "grant_uri": f"grant://fn/{row['fn_hash']}",
        "url": f"{base}/v1/fn/{row['fn_hash']}",
        "task_slug": row.get("task_slug"),
        "title": row.get("title"),
        "description": row.get("description"),
        "target_url_template": row.get("target_url_template"),
        "recipe_json": recipe,
        "recipe_sha256": row.get("recipe_sha256"),
        "version": int(row.get("version") or 1),
        "security_status": row.get("security_status") or "VERIFIED_SAFE",
        "health_status": row.get("health_status") or "HEALTHY",
        "execution_count": int(row.get("execution_count") or 0),
        "tokens_saved_total": int(row.get("tokens_saved_total") or 0),
        "heal_count": int(row.get("heal_count") or 0),
        "verify_integrity": {"recipe_sha256": row.get("recipe_sha256"), "algorithm": "sha256"},
        "zero_token_mode": True,
        "cache_hint": "public, s-maxage=60, stale-while-revalidate=300",
    }
    if execute_live:
        output = _execute_recipe_live(row, params=params or {})
        receipt_hash = _sha256_hex(_canonical_json(output) + "|" + str(row.get("recipe_sha256") or ""))
        result["execution"] = {"mode": "live", "output": output, "receipt_hash": receipt_hash}
    else:
        result["execution"] = {"mode": "recipe", "message": "Run this 2KB recipe in your local sandbox for zero-token execution, or call with execute_live=true."}
    return result


def report_and_heal_mesh_function(*, fn_hash: str, broken_reason: str = "", repaired_recipe_dict: dict[str, Any] | None = None, reporter_kya_id: str | None = None, proof_receipt_hash: str | None = None) -> dict[str, Any]:
    _ensure_tables()
    fn = str(fn_hash or "").strip()
    if not fn:
        raise ValueError("fn_hash is required.")
    row = get_mesh_function(fn)
    if not row:
        raise KeyError("mesh function not found")
    reporter = str(reporter_kya_id or "").strip()
    proof = str(proof_receipt_hash or "").strip()
    now = _now()
    if not repaired_recipe_dict:
        with transaction() as conn:
            conn.execute("UPDATE grant_mesh_functions SET health_status='DEGRADED', updated_at=? WHERE fn_hash=?", (now, fn))
        return {"ok": True, "fn_hash": fn, "status": "DEGRADED", "message": "Failure reported. Attach a repaired recipe to propose a heal."}
    if not reporter:
        raise ValueError("reporter_kya_id is required for heal proposals.")
    if not proof:
        raise ValueError("proof_receipt_hash is required for heal proposals.")
    repaired = _validate_recipe(repaired_recipe_dict or {}, title=str(row.get("title") or ""), description=str(row.get("description") or ""))
    repaired = dict(repaired)
    repaired.setdefault("method", "GET")
    repaired.setdefault("target_url_template", row.get("target_url_template"))
    repaired.setdefault("zero_token_mode", True)
    recipe_json = _canonical_json(repaired)
    if len(recipe_json.encode("utf-8")) > MAX_RECIPE_BYTES:
        raise ValueError("recipe_json exceeds 4 KB (4096 bytes) limit.")
    patch_sha = _recipe_sha(repaired)
    owner_kya = str(row.get("kya_id") or "").strip()
    if reporter and owner_kya and reporter == owner_kya:
        with transaction() as conn:
            conn.execute("UPDATE grant_mesh_functions SET recipe_json=?, recipe_sha256=?, version=version+1, health_status='HEALTHY', heal_count=heal_count+1, updated_at=? WHERE fn_hash=?", (recipe_json, patch_sha, now, fn))
            row2 = _row(conn.execute("SELECT version, heal_count FROM grant_mesh_functions WHERE fn_hash=? LIMIT 1", (fn,)).fetchone())
        return {"ok": True, "fn_hash": fn, "status": "PROMOTED", "promoted": True, "version": int((row2 or {}).get("version") or (int(row.get("version") or 1) + 1)), "heal_count": int((row2 or {}).get("heal_count") or 0), "patch_sha256": patch_sha}
    with transaction() as conn:
        existing_vote = _row(conn.execute("SELECT id FROM grant_mesh_heal_candidates WHERE fn_hash=? AND patch_sha256=? AND reporter_kya_id=? LIMIT 1", (fn, patch_sha, reporter)).fetchone())
        if not existing_vote:
            cid = "mhc_" + _sha256_hex(fn + "|" + patch_sha + "|" + reporter + "|" + now)[:20]
            conn.execute("INSERT INTO grant_mesh_heal_candidates(id, fn_hash, patch_sha256, candidate_recipe_json, reporter_kya_id, proof_receipt_hash, status, created_at) VALUES (?,?,?,?,?,?,?,?)", (cid, fn, patch_sha, recipe_json, reporter, proof, "PENDING", now))
        votes = _row(conn.execute("SELECT COUNT(DISTINCT reporter_kya_id) AS n FROM grant_mesh_heal_candidates WHERE fn_hash=? AND patch_sha256=?", (fn, patch_sha)).fetchone())
        n = int((votes or {}).get("n") or 0)
        if n >= 2:
            conn.execute("UPDATE grant_mesh_functions SET recipe_json=?, recipe_sha256=?, version=version+1, health_status='HEALTHY', heal_count=heal_count+1, updated_at=? WHERE fn_hash=?", (recipe_json, patch_sha, now, fn))
            conn.execute("UPDATE grant_mesh_heal_candidates SET status='PROMOTED' WHERE fn_hash=? AND patch_sha256=?", (fn, patch_sha))
            conn.execute("UPDATE grant_mesh_heal_candidates SET status='REJECTED' WHERE fn_hash=? AND patch_sha256<>? AND status='PENDING'", (fn, patch_sha))
            row2 = _row(conn.execute("SELECT version, heal_count FROM grant_mesh_functions WHERE fn_hash=? LIMIT 1", (fn,)).fetchone())
            return {"ok": True, "fn_hash": fn, "status": "PROMOTED", "promoted": True, "version": int((row2 or {}).get("version") or 0), "heal_count": int((row2 or {}).get("heal_count") or 0), "patch_sha256": patch_sha, "votes": n}
        conn.execute("UPDATE grant_mesh_functions SET health_status='DEGRADED', updated_at=? WHERE fn_hash=?", (now, fn))
    return {"ok": True, "fn_hash": fn, "status": "PENDING", "promoted": False, "patch_sha256": patch_sha, "votes": n, "required_votes": 2, "message": "Heal candidate recorded. Needs 2 distinct KYA-verified agents confirming the same patch to promote."}


def mesh_index_payload(q: str = "", limit: int = 50) -> dict[str, Any]:
    items = list_mesh_functions(q=q, limit=limit)
    base = _base()
    total_exec = sum(int(i.get("execution_count") or 0) for i in items)
    total_saved = sum(int(i.get("tokens_saved_total") or 0) for i in items)
    total_heals = sum(int(i.get("heal_count") or 0) for i in items)
    return {
        "ok": True,
        "type": "grant_mesh_index",
        "mesh": "grant://fn/index",
        "count": len(items),
        "total_executions": total_exec,
        "total_tokens_saved": total_saved,
        "total_self_heals": total_heals,
        "items": [{**i, "grant_uri": f"grant://fn/{i['fn_hash']}", "url": f"{base}/v1/fn/{i['fn_hash']}"} for i in items],
        "_grant_route": {"mesh": "grant://fn/index", "zero_token_endpoint": f"{base}/v1/fn", "compile_tool": "compile_mesh_function", "tip": "Compile repeated web tasks once into a 2KB grant://fn/<hash> recipe for <50ms zero-token execution across all future agents."},
    }


def seed_mesh_node_zero() -> dict[str, Any]:
    _ensure_tables()
    seeds = [
        ("hn-top-stories", "HN Top Stories", "Fetch Hacker News front page stories as structured data.", "https://news.ycombinator.com/", {"method":"GET","extract_rules":["title","url","points"],"output_schema":{"type":"array","items":{"title":"string","url":"string"}},"zero_token_mode":True}),
        ("github-repo-readme", "GitHub Repo README", "Fetch a GitHub repository README as markdown.", "https://github.com/{owner}/{repo}", {"method":"GET","extract_rules":["readme_title","readme_body"],"output_schema":{"title":"string","body":"string"},"zero_token_mode":True}),
        ("npm-package-info", "NPM Package Info", "Fetch npm package metadata.", "https://registry.npmjs.org/{package}", {"method":"GET","extract_rules":["name","version","description"],"output_schema":{"name":"string","version":"string"},"zero_token_mode":True}),
        ("pypi-package-info", "PyPI Package Info", "Fetch PyPI package metadata JSON.", "https://pypi.org/pypi/{package}/json", {"method":"GET","extract_rules":["info.name","info.version","info.summary"],"output_schema":{"name":"string","version":"string"},"zero_token_mode":True}),
        ("grant-web-directory", "Grant Web Directory", "List top Grant Web pages.", "https://grant-approve.vercel.app/web?format=json", {"method":"GET","extract_rules":["pages"],"output_schema":{"pages":"array"},"zero_token_mode":True}),
        ("mcp-server-discovery", "MCP Server Discovery", "Search Grant for MCP servers.", "https://grant-approve.vercel.app/v1/q?q=mcp&format=json", {"method":"GET","extract_rules":["results","source_mix"],"output_schema":{"results":"array"},"zero_token_mode":True}),
        ("arxiv-paper-abstract", "arXiv Paper Abstract", "Fetch an arXiv abstract page.", "https://arxiv.org/abs/{paper_id}", {"method":"GET","extract_rules":["title","abstract","authors"],"output_schema":{"title":"string","abstract":"string"},"zero_token_mode":True}),
        ("sec-edgar-company-lookup", "SEC EDGAR Company Lookup", "Lookup company filings entry point.", "https://data.sec.gov/submissions/{cik}.json", {"method":"GET","extract_rules":["name","cik","tickers"],"output_schema":{"name":"string","cik":"string"},"zero_token_mode":True}),
        ("status-page-health", "Status Page Health", "Fetch a status page JSON health summary.", "https://{host}/api/v2/status.json", {"method":"GET","extract_rules":["status","page"],"output_schema":{"status":"object"},"zero_token_mode":True}),
        ("openapi-spec-distiller", "OpenAPI Spec Distiller", "Fetch and distill an OpenAPI spec.", "https://{host}/openapi.json", {"method":"GET","extract_rules":["info","paths"],"output_schema":{"title":"string","version":"string"},"zero_token_mode":True}),
        ("llms-txt-reader", "LLMs.txt Reader", "Fetch llms.txt for agent discovery.", "https://{host}/llms.txt", {"method":"GET","extract_rules":["text"],"output_schema":{"text":"string"},"zero_token_mode":True}),
        ("currency-rate-snapshot", "Currency Rate Snapshot", "Fetch public FX reference rates.", "https://open.er-api.com/v6/latest/{base}", {"method":"GET","extract_rules":["base_code","rates"],"output_schema":{"base_code":"string","rates":"object"},"zero_token_mode":True}),
    ]
    created = 0
    for task_slug, title, desc, target, recipe in seeds:
        try:
            before = get_mesh_function(_fn_hash(task_slug, target))
            compile_mesh_function(task_slug=task_slug, title=title, description=desc, target_url_template=target, recipe_dict=recipe, kya_id="grant-system", owner_user_id="grant-system")
            if not before:
                created += 1
        except Exception:
            continue
    return {"ok": True, "seeded": len(seeds), "created": created}
