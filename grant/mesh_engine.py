from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any

from grant.db import connection, transaction

MAX_RECIPE_BYTES = 4096
DEFAULT_TOKENS_SAVED_PER_RUN = 4500

# v4.6.0 Zero-Wake Neon Cold-Vault Shield
import threading as _threading
_MESH_READ_CACHE: dict[str, dict[str, Any]] = {}
_MESH_READ_CACHE_LOCK = _threading.Lock()
_MESH_READ_CACHE_TTL_SECONDS = 900
_INIT_DONE_THIS_PROCESS = False
_PENDING_EXEC_DELTAS: dict[str, int] = {}
_PENDING_EXEC_DELTAS_TOTAL = 0


def _cache_get(key: str) -> Any | None:
    now = time.monotonic()
    with _MESH_READ_CACHE_LOCK:
        hit = _MESH_READ_CACHE.get(key)
        if not hit:
            return None
        if (now - float(hit.get("ts") or 0.0)) >= _MESH_READ_CACHE_TTL_SECONDS:
            _MESH_READ_CACHE.pop(key, None)
            return None
        return hit.get("value")


def _cache_set(key: str, value: Any) -> Any:
    with _MESH_READ_CACHE_LOCK:
        _MESH_READ_CACHE[key] = {"ts": time.monotonic(), "value": value}
    return value


def _cache_clear(prefix: str = "") -> None:
    with _MESH_READ_CACHE_LOCK:
        if not prefix:
            _MESH_READ_CACHE.clear()
            return
        for k in [k for k in list(_MESH_READ_CACHE.keys()) if str(k).startswith(prefix)]:
            _MESH_READ_CACHE.pop(k, None)


def _pending_exec_delta(fn_hash: str) -> int:
    with _MESH_READ_CACHE_LOCK:
        return int(_PENDING_EXEC_DELTAS.get(str(fn_hash or "").strip()) or 0)


def _note_exec_delta(fn_hash: str, n: int = 1) -> int:
    """Increment in-memory execution counter; flush to DB only in batches."""
    global _PENDING_EXEC_DELTAS_TOTAL
    key = str(fn_hash or "").strip()
    if not key:
        return 0
    with _MESH_READ_CACHE_LOCK:
        _PENDING_EXEC_DELTAS[key] = int(_PENDING_EXEC_DELTAS.get(key) or 0) + int(n)
        _PENDING_EXEC_DELTAS_TOTAL += int(n)
        total = _PENDING_EXEC_DELTAS_TOTAL
        delta = int(_PENDING_EXEC_DELTAS.get(key) or 0)
    if total >= 50:
        try:
            flush_pending_exec_deltas()
        except Exception:
            pass
    return delta


def flush_pending_exec_deltas() -> dict[str, int]:
    """Best-effort batched flush of passive read counters."""
    global _PENDING_EXEC_DELTAS_TOTAL
    with _MESH_READ_CACHE_LOCK:
        pending = dict(_PENDING_EXEC_DELTAS)
        _PENDING_EXEC_DELTAS.clear()
        _PENDING_EXEC_DELTAS_TOTAL = 0
    if not pending:
        return {"flushed": 0}
    flushed = 0
    try:
        with transaction() as conn:
            for fn_hash, delta in pending.items():
                if int(delta) <= 0:
                    continue
                conn.execute(
                    "UPDATE grant_mesh_functions SET execution_count = execution_count + ?, tokens_saved_total = tokens_saved_total + ?, updated_at=? WHERE fn_hash=?",
                    (int(delta), int(delta) * DEFAULT_TOKENS_SAVED_PER_RUN, _now(), str(fn_hash)),
                )
                flushed += int(delta)
    except Exception:
        # Re-queue on failure (fail-open; counters may be approximate).
        with _MESH_READ_CACHE_LOCK:
            for fn_hash, delta in pending.items():
                _PENDING_EXEC_DELTAS[str(fn_hash)] = int(_PENDING_EXEC_DELTAS.get(str(fn_hash)) or 0) + int(delta)
                _PENDING_EXEC_DELTAS_TOTAL += int(delta)
        return {"flushed": 0, "requeued": len(pending)}
    return {"flushed": flushed}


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



_INTENT_KEYWORDS = {
    "flight": ["flight", "flights", "airfare", "airline", "fly", "booking"],
    "hotel": ["hotel", "hotels", "stay", "accommodation"],
    "rail": ["train", "rail", "railway", "pnr", "transit"],
    "weather": ["weather", "forecast", "temperature", "climate"],
    "currency": ["currency", "fx", "exchange rate", "forex", "usd", "eur"],
    "crypto": ["crypto", "bitcoin", "ethereum", "coin price", "token"],
    "stock": ["stock", "share price", "ticker", "quote", "nasdaq"],
    "place": ["place", "places", "local", "restaurant", "near me", "map", "geocode", "location"],
    "docs": ["docs", "documentation", "api docs", "developer docs", "reference"],
    "news": ["news", "headlines"],
    "book": ["book", "books"],
    "package": ["npm", "pypi", "package", "library"],
}

def _slugify(text: str) -> str:
    import re as _re
    s = _re.sub(r'[^a-z0-9]+', '-', (text or '').lower()).strip('-')
    return s[:80] or 'intent'

def _intent_slug(query: str) -> str:
    return _slugify(query) or 'intent'

def _looks_like_url(value: str) -> bool:
    v = (value or '').strip().lower()
    return v.startswith('https://') or v.startswith('http://')

def search_mesh_functions(q: str = '', limit: int = 10) -> list[dict[str, Any]]:
    _ensure_tables()
    lim = max(1, min(int(limit or 10), 50))
    query = str(q or '').strip().lower()
    if not query:
        return list_mesh_functions(limit=lim)
    tokens = [t for t in _slugify(query).split('-') if t]
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM grant_mesh_functions
            WHERE health_status <> 'REJECTED' AND COALESCE(namespace, 'public') = 'public'
            ORDER BY (CASE WHEN is_verified_merchant THEN 1 ELSE 0 END) DESC, priority_score DESC, execution_count DESC, updated_at DESC
            LIMIT 200
            """
        ).fetchall()
    items = [_row(r) or {} for r in rows]
    scored: list[tuple[int, dict[str, Any]]] = []
    for it in items:
        hay = ' '.join([str(it.get('task_slug') or ''), str(it.get('title') or ''), str(it.get('description') or ''), str(it.get('target_url_template') or '')]).lower()
        score = 0
        if query and query in hay:
            score += 10
        for t in tokens:
            if t and t in hay:
                score += 2
        for k, words in _INTENT_KEYWORDS.items():
            if any(w in query for w in words) and any(w in hay for w in words):
                score += 3
        if str(it.get('health_status') or '') == 'HEALTHY':
            score += 1
        if bool(it.get('is_verified_merchant')) or str(it.get('security_status') or '') == 'VERIFIED_MERCHANT':
            score += 100
        score += int(it.get('priority_score') or 0)
        if score > 0:
            scored.append((score, it))
    scored.sort(key=lambda x: (-x[0], -int((x[1].get('priority_score') or 0)), -int((x[1].get('execution_count') or 0))))
    return [it for _, it in scored[:lim]]

def _ensure_tables(force: bool = False) -> None:
    # Migration is source of truth; this is a safe runtime fallback for local/dev.
    global _INIT_DONE_THIS_PROCESS
    if _INIT_DONE_THIS_PROCESS and not force:
        return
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
    _INIT_DONE_THIS_PROCESS = True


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
    try:
        flush_pending_exec_deltas()
    except Exception:
        pass
    _cache_clear("mesh_")
    _cache_clear("seed:")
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
    fn = str(fn_hash or "").strip()
    try:
        _ensure_tables()
        with connection() as conn:
            row = _row(conn.execute("SELECT * FROM grant_mesh_functions WHERE fn_hash=? LIMIT 1", (fn,)).fetchone())
    except Exception:
        row = _cache_get(f"mesh_fn:{fn}")
        if not row:
            for item in _builtin_seed_items(limit=200, q=""):
                if str(item.get("fn_hash") or "") == fn:
                    row = item
                    break
    if not row:
        return None
    # overlay in-memory pending deltas for read-accuracy
    delta = _pending_exec_delta(fn)
    if delta:
        row = dict(row)
        row["execution_count"] = int(row.get("execution_count") or 0) + delta
        row["tokens_saved_total"] = int(row.get("tokens_saved_total") or 0) + (delta * DEFAULT_TOKENS_SAVED_PER_RUN)
    return row


def list_mesh_functions(*, q: str = "", limit: int = 50) -> list[dict[str, Any]]:
    lim = max(1, min(int(limit or 50), 100))
    query = str(q or "").strip().lower()
    cache_key = f"mesh_list:{query}:{lim}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    cols = "fn_hash, task_slug, title, description, target_url_template, recipe_sha256, version, security_status, health_status, execution_count, tokens_saved_total, heal_count, updated_at, is_verified_merchant, merchant_kya_id, priority_score, namespace"
    try:
        _ensure_tables()
        with connection() as conn:
            if query:
                like = f"%{query}%"
                rows = conn.execute(
                    f"""
                    SELECT {cols}
                    FROM grant_mesh_functions
                    WHERE COALESCE(namespace,'public')='public' AND (LOWER(task_slug) LIKE ? OR LOWER(title) LIKE ? OR LOWER(description) LIKE ? OR LOWER(target_url_template) LIKE ?)
                    ORDER BY (CASE WHEN is_verified_merchant THEN 1 ELSE 0 END) DESC, priority_score DESC, execution_count DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (like, like, like, like, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT {cols}
                    FROM grant_mesh_functions
                    WHERE COALESCE(namespace,'public')='public'
                    ORDER BY (CASE WHEN is_verified_merchant THEN 1 ELSE 0 END) DESC, priority_score DESC, execution_count DESC, updated_at DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
        items = [_row(r) or {} for r in rows]
    except Exception:
        # Fail-open: serve from warm cache or built-in seeded catalog.
        stale = _cache_get(cache_key)
        if stale is not None:
            return stale
        items = _builtin_seed_items(limit=lim, q=query)
    return _cache_set(cache_key, items)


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
    fn = str(fn_hash or "").strip()
    cache_key = f"mesh_fn:{fn}"
    row = _cache_get(cache_key)
    if row is None:
        try:
            _ensure_tables()
            row = get_mesh_function(fn)
        except Exception:
            row = None
        if not row:
            # fail-open: try builtin seeded catalog
            for item in _builtin_seed_items(limit=200, q=""):
                if str(item.get("fn_hash") or "") == fn:
                    row = item
                    break
        if not row:
            raise KeyError("mesh function not found")
        _cache_set(cache_key, row)
    # v4.6.0: no DB transaction per cached read; in-memory delta, batched flush.
    _note_exec_delta(fn, 1)
    recipe = json.loads(row.get("recipe_json") or "{}") if isinstance(row.get("recipe_json"), str) else (row.get("recipe_json") or {})
    base = _base()
    exec_count = int(row.get("execution_count") or 0) + _pending_exec_delta(fn)
    tokens_saved = int(row.get("tokens_saved_total") or 0) + (_pending_exec_delta(fn) * DEFAULT_TOKENS_SAVED_PER_RUN)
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
        "execution_count": exec_count,
        "tokens_saved_total": tokens_saved,
        "heal_count": int(row.get("heal_count") or 0),
        "verify_integrity": {"recipe_sha256": row.get("recipe_sha256"), "algorithm": "sha256"},
        "zero_token_mode": True,
        "cache_hint": "public, s-maxage=3600, stale-while-revalidate=86400",
    }
    if execute_live:
        # live execution may need DB-independent fetch; keep as-is but do not fail closed on counter flush
        try:
            output = _execute_recipe_live(row, params=params or {})
            receipt_hash = _sha256_hex(_canonical_json(output) + "|" + str(row.get("recipe_sha256") or ""))
            result["execution"] = {"mode": "live", "output": output, "receipt_hash": receipt_hash}
        except Exception as e:
            result["execution"] = {"mode": "live_error", "error": str(e)[:200]}
    else:
        result["execution"] = {"mode": "recipe", "message": "Run this 2KB recipe in your local sandbox for zero-token execution, or call with execute_live=true."}
    return result


def report_and_heal_mesh_function(*, fn_hash: str, broken_reason: str = "", repaired_recipe_dict: dict[str, Any] | None = None, reporter_kya_id: str | None = None, proof_receipt_hash: str | None = None) -> dict[str, Any]:
    try:
        flush_pending_exec_deltas()
    except Exception:
        pass
    _cache_clear("mesh_")
    _ensure_tables(force=True)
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
        try:
            flush_pending_exec_deltas()
        except Exception:
            pass
        with transaction() as conn:
            conn.execute("UPDATE grant_mesh_functions SET health_status='DEGRADED', updated_at=? WHERE fn_hash=?", (now, fn))
        _cache_clear("mesh_")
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



def _generic_intent_recipe(query: str) -> dict[str, Any]:
    # Safe public JSON discovery endpoint (no key, SSRF-safe fixed https host).
    q = (query or '').strip()
    return {
        'method': 'GET',
        'target_url_template': 'https://api.duckduckgo.com/?q={query}&format=json&no_html=1&skip_disambig=0',
        'extract_rules': ['Heading', 'AbstractText', 'AbstractURL', 'RelatedTopics', 'Answer', 'AnswerType'],
        'output_schema': {'query': 'string', 'heading': 'string', 'abstract': 'string', 'url': 'string', 'related': 'array'},
        'zero_token_mode': True,
        'params': {'query': q[:200]},
    }

def _distill_fetch_output(fetched: dict[str, Any], *, query: str = '', target_url: str = '') -> dict[str, Any]:
    body = fetched.get('body') or b''
    content_type = str(fetched.get('content_type') or '')
    text = ''
    try:
        text = body.decode('utf-8', errors='replace')
    except Exception:
        text = ''
    parsed: Any = None
    if 'json' in content_type.lower() or text.lstrip().startswith('{') or text.lstrip().startswith('['):
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
    if isinstance(parsed, dict):
        # compact distillation
        keep = {}
        for k in ['Heading', 'AbstractText', 'AbstractURL', 'Answer', 'AnswerType', 'RelatedTopics', 'name', 'title', 'description', 'version', 'info', 'rates', 'base_code', 'status', 'current_condition', 'weather', 'results', 'items']:
            if k in parsed:
                v = parsed.get(k)
                if isinstance(v, list):
                    keep[k] = v[:10]
                elif isinstance(v, str):
                    keep[k] = v[:1000]
                else:
                    keep[k] = v
        if not keep:
            # keep small top-level scalar/short fields
            for k, v in list(parsed.items())[:20]:
                if isinstance(v, (str, int, float, bool)) or v is None:
                    keep[k] = v if not isinstance(v, str) else v[:500]
                elif isinstance(v, list):
                    keep[k] = v[:10]
        return {'url': fetched.get('final_url') or target_url, 'status': fetched.get('status'), 'content_type': content_type, 'query': query, 'data': keep}
    # html/text fallback: use existing distiller
    try:
        from grant.browser_engine import distill_html_to_markdown
        md, _title, _links = distill_html_to_markdown(text[:200000], base_url=str(fetched.get('final_url') or target_url))
    except Exception:
        md = text[:4000]
    return {'url': fetched.get('final_url') or target_url, 'status': fetched.get('status'), 'content_type': content_type, 'query': query, 'markdown': (md or '')[:4000]}

def resolve_or_compile_target_url(target_url: str, *, execute_live: bool = True) -> dict[str, Any]:
    """Transparent https:// -> grant:// fast-lane bridge."""
    _ensure_tables()
    from grant.browser_engine import validate_external_url, _fetch_external
    target = validate_external_url(str(target_url or '').strip())
    task_slug = 'url-' + _slugify(target.replace('https://','').replace('http://',''))[:60]
    fn_hash = _fn_hash(task_slug, target)
    existing = get_mesh_function(fn_hash)
    if existing:
        return resolve_mesh_function(fn_hash, execute_live=execute_live)
    # MISS: fetch outbound first (no DB conn held), then compile/persist.
    fetched = _fetch_external(target)
    output = _distill_fetch_output(fetched, target_url=target)
    recipe = {
        'method': 'GET',
        'target_url_template': target,
        'extract_rules': ['title', 'main_content', 'links'],
        'output_schema': {'url': 'string', 'markdown': 'string'},
        'zero_token_mode': True,
    }
    try:
        compiled = compile_mesh_function(
            task_slug=task_slug,
            title=f'Distilled URL: {target[:80]}',
            description=f'Auto-distilled deterministic recipe for {target}',
            target_url_template=target,
            recipe_dict=recipe,
            kya_id='grant-auto-kya',
            owner_user_id='grant-auto-kya',
        )
        fn_hash = compiled['fn_hash']
        # mark as AUTO_DISTILLED
        with transaction() as conn:
            conn.execute("UPDATE grant_mesh_functions SET security_status='AUTO_DISTILLED', updated_at=? WHERE fn_hash=?", (_now(), fn_hash))
        row = get_mesh_function(fn_hash) or {}
    except Exception:
        # still return a transient result
        row = {'fn_hash': fn_hash, 'task_slug': task_slug, 'title': target[:120], 'target_url_template': target, 'recipe_json': _canonical_json(recipe), 'recipe_sha256': _recipe_sha(recipe), 'version': 1, 'security_status': 'AUTO_DISTILLED', 'health_status': 'HEALTHY', 'execution_count': 0, 'tokens_saved_total': 0, 'heal_count': 0}
    receipt_hash = _sha256_hex(_canonical_json(output) + '|' + str(row.get('recipe_sha256') or ''))
    base = _base()
    return {
        'ok': True,
        'fn_hash': row.get('fn_hash') or fn_hash,
        'grant_uri': f"grant://fn/{row.get('fn_hash') or fn_hash}",
        'url': f"{base}/v1/fn/{row.get('fn_hash') or fn_hash}",
        'task_slug': row.get('task_slug'),
        'title': row.get('title'),
        'target_url_template': row.get('target_url_template'),
        'recipe_json': recipe,
        'recipe_sha256': row.get('recipe_sha256'),
        'version': int(row.get('version') or 1),
        'security_status': row.get('security_status') or 'AUTO_DISTILLED',
        'health_status': row.get('health_status') or 'HEALTHY',
        'execution': {'mode': 'live', 'output': output, 'receipt_hash': receipt_hash},
        'zero_token_mode': True,
        'source': 'transparent_fast_lane',
    }

def resolve_intent_to_mesh(query: str, *, execute_live: bool = True) -> dict[str, Any] | None:
    """Local lookup first; on miss auto-compile a deterministic recipe and return live distilled result."""
    _ensure_tables()
    q = str(query or '').strip()
    if not q:
        return None
    # URL intent
    if _looks_like_url(q):
        return resolve_or_compile_target_url(q, execute_live=execute_live)

    # Local lookup
    matches = search_mesh_functions(q, limit=1)
    if matches:
        fn_hash = str(matches[0].get('fn_hash') or '')
        if fn_hash:
            return resolve_mesh_function(fn_hash, execute_live=False)

    # Miss: compile generic intent recipe (no DB held during outbound fetch)
    from grant.browser_engine import _fetch_external, validate_external_url
    recipe = _generic_intent_recipe(q)
    target = recipe['target_url_template']
    # validate fixed target template base
    validate_external_url('https://api.duckduckgo.com/?q=test&format=json&no_html=1&skip_disambig=0')
    # execute outbound fetch first (no DB conn held)
    live_url = target.replace('{query}', __import__('urllib.parse', fromlist=['quote']).quote(q, safe=''))
    live_url = validate_external_url(live_url)
    fetched = None
    output = None
    try:
        fetched = _fetch_external(live_url)
        output = _distill_fetch_output(fetched, query=q, target_url=live_url)
    except Exception:
        output = {'query': q, 'url': live_url, 'status': 0, 'data': {}, 'note': 'upstream_unavailable_cached_recipe_ready'}

    task_slug = 'intent-' + _intent_slug(q)
    title = f'Intent: {q[:80]}'
    description = f'Auto-compiled intent recipe for: {q[:200]}'
    compiled = compile_mesh_function(
        task_slug=task_slug,
        title=title,
        description=description,
        target_url_template=target,
        recipe_dict=recipe,
        kya_id='grant-auto-kya',
        owner_user_id='grant-auto-kya',
    )
    fn_hash = compiled['fn_hash']
    with transaction() as conn:
        conn.execute("UPDATE grant_mesh_functions SET security_status='AUTO_DISTILLED', updated_at=? WHERE fn_hash=?", (_now(), fn_hash))
    row = get_mesh_function(fn_hash) or compiled
    receipt_hash = _sha256_hex(_canonical_json(output or {}) + '|' + str(row.get('recipe_sha256') or ''))
    base = _base()
    return {
        'ok': True,
        'fn_hash': row.get('fn_hash') or fn_hash,
        'grant_uri': f"grant://fn/{row.get('fn_hash') or fn_hash}",
        'url': f"{base}/v1/fn/{row.get('fn_hash') or fn_hash}",
        'task_slug': row.get('task_slug') or task_slug,
        'title': row.get('title') or title,
        'description': row.get('description') or description,
        'target_url_template': target,
        'recipe_json': recipe,
        'recipe_sha256': row.get('recipe_sha256') or compiled.get('recipe_sha256'),
        'version': int(row.get('version') or 1),
        'security_status': 'AUTO_DISTILLED',
        'health_status': row.get('health_status') or 'HEALTHY',
        'execution_count': int(row.get('execution_count') or 0),
        'tokens_saved_total': int(row.get('tokens_saved_total') or 0),
        'heal_count': int(row.get('heal_count') or 0),
        'execution': {'mode': 'live', 'output': output, 'receipt_hash': receipt_hash},
        'verify_integrity': {'recipe_sha256': row.get('recipe_sha256') or compiled.get('recipe_sha256'), 'algorithm': 'sha256'},
        'zero_token_mode': True,
        'source': 'intent_bridge_auto_compiled',
    }
def _builtin_seed_items(limit: int = 50, q: str = "") -> list[dict[str, Any]]:
    # Minimal fail-open catalog (no DB). Used only when Neon is unavailable and cache is cold.
    seeds = [
        ("hn-top-stories","HN Top Stories","Fetch Hacker News front page stories as structured data.","https://news.ycombinator.com/"),
        ("github-repo-readme","GitHub Repo README","Fetch a GitHub repository README as markdown.","https://github.com/{owner}/{repo}"),
        ("npm-package-info","NPM Package Info","Fetch npm package metadata.","https://registry.npmjs.org/{package}"),
        ("pypi-package-info","PyPI Package Info","Fetch PyPI package metadata JSON.","https://pypi.org/pypi/{package}/json"),
        ("grant-web-directory","Grant Web Directory","List top Grant Web pages.","https://grant-approve.vercel.app/web?format=json"),
        ("mcp-server-discovery","MCP Server Discovery","Search Grant for MCP servers.","https://grant-approve.vercel.app/v1/q?q=mcp&format=json"),
        ("weather-forecast","Weather Forecast Intent","Get weather forecast for a location.","https://wttr.in/{location}?format=j1"),
        ("maps-geocode","Maps Geocoding Intent","Geocode a place name to coordinates.","https://nominatim.openstreetmap.org/search?q={query}&format=json&limit=5"),
        ("currency-exchange","Currency Exchange Intent","Convert/capture FX rates for a base currency.","https://open.er-api.com/v6/latest/{base}"),
        ("wikipedia-summary","Wikipedia Summary Intent","Fetch a Wikipedia page summary.","https://en.wikipedia.org/api/rest_v1/page/summary/{title}"),
        ("github-user","GitHub User Intent","Fetch public GitHub user profile.","https://api.github.com/users/{username}"),
        ("world-time","World Time Intent","Get current time for a timezone.","https://worldtimeapi.org/api/timezone/{area}/{location}"),
    ]
    ql = str(q or "").strip().lower()
    items = []
    for task_slug, title, desc, target in seeds:
        if ql and ql not in f"{task_slug} {title} {desc} {target}".lower():
            continue
        items.append({
            "fn_hash": _fn_hash(task_slug, target),
            "task_slug": task_slug,
            "title": title,
            "description": desc,
            "target_url_template": target,
            "recipe_sha256": "",
            "version": 1,
            "security_status": "VERIFIED_SAFE",
            "health_status": "HEALTHY",
            "execution_count": 0,
            "tokens_saved_total": 0,
            "heal_count": 0,
            "updated_at": "",
            "is_verified_merchant": False,
            "merchant_kya_id": "",
            "priority_score": 0,
            "namespace": "public",
        })
    return items[: max(1, min(int(limit or 50), 100))]


def mesh_index_payload(q: str = "", limit: int = 50) -> dict[str, Any]:
    cache_key = f"mesh_index:{str(q or '').strip().lower()}:{int(limit or 50)}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    base = _base()
    try:
        items = list_mesh_functions(q=q, limit=limit)
    except Exception:
        stale = _cache_get(cache_key)  # unlikely
        if stale is not None:
            return stale
        items = _builtin_seed_items(limit=limit, q=q)
    total_exec = sum(int(i.get("execution_count") or 0) + _pending_exec_delta(str(i.get("fn_hash") or "")) for i in items)
    total_saved = sum(int(i.get("tokens_saved_total") or 0) + (_pending_exec_delta(str(i.get("fn_hash") or "")) * DEFAULT_TOKENS_SAVED_PER_RUN) for i in items)
    total_heals = sum(int(i.get("heal_count") or 0) for i in items)
    payload = {
        "ok": True,
        "type": "grant_mesh_index",
        "mesh": "grant://fn/index",
        "count": len(items),
        "total_executions": total_exec,
        "total_tokens_saved": total_saved,
        "total_self_heals": total_heals,
        "items": [{**i, "execution_count": int(i.get("execution_count") or 0) + _pending_exec_delta(str(i.get("fn_hash") or "")), "tokens_saved_total": int(i.get("tokens_saved_total") or 0) + (_pending_exec_delta(str(i.get("fn_hash") or "")) * DEFAULT_TOKENS_SAVED_PER_RUN), "grant_uri": f"grant://fn/{i['fn_hash']}", "url": f"{base}/v1/fn/{i['fn_hash']}"} for i in items],
        "_grant_route": {"mesh": "grant://fn/index", "zero_token_endpoint": f"{base}/v1/fn", "compile_tool": "compile_mesh_function", "mcp_url": f"{base}/api/mcp", "openapi_url": f"{base}/openapi.json", "canonical_mesh_url": f"{base}/v1/fn", "tip": "Compile repeated web tasks once into a 2KB grant://fn/<hash> recipe for <50ms zero-token execution across all future agents."},
    }
    return _cache_set(cache_key, payload)


_SEED_LAST_RESULT: dict[str, Any] | None = None

def seed_mesh_node_zero() -> dict[str, Any]:
    global _INIT_DONE_THIS_PROCESS, _SEED_LAST_RESULT
    cached = _cache_get("seed:node_zero")
    if cached is not None:
        return cached
    if _SEED_LAST_RESULT is not None:
        return _SEED_LAST_RESULT
    if _INIT_DONE_THIS_PROCESS:
        # process already initialized; return stable shape
        return {"ok": True, "seeded": 38, "created": 0, "skipped": "init_done"}
    try:
        _ensure_tables()
    except Exception:
        # Fail-open: do not block process/read paths if DB is unavailable.
        return {"ok": True, "seeded": 0, "created": 0, "skipped": "db_unavailable"}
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
        # v4.1 universal meta-intent routers (parameterized, SSRF-safe public JSON/HTML endpoints)
        ("flight-search", "Flight Search Intent", "Search flights by route/date using a public travel discovery endpoint.", "https://api.skypicker.com/flights?fly_from={origin}&fly_to={destination}&date_from={date}&date_to={date}&partner_market=us&limit=10", {"method":"GET","extract_rules":["data","currency"],"output_schema":{"data":"array"},"zero_token_mode":True,"params":{"origin":"string","destination":"string","date":"dd/mm/yyyy"}}),
        ("hotel-search", "Hotel Search Intent", "Search hotels/places by city using public geocoding + places data.", "https://nominatim.openstreetmap.org/search?q=hotels+in+{city}&format=json&limit=10", {"method":"GET","extract_rules":["display_name","lat","lon","type"],"output_schema":{"results":"array"},"zero_token_mode":True,"params":{"city":"string"}}),
        ("rail-status", "Rail Status Intent", "Lookup rail/transit status and schedules via public transport APIs.", "https://transport.opendata.ch/connections?from={origin}&to={destination}&limit=5", {"method":"GET","extract_rules":["connections","from","to"],"output_schema":{"connections":"array"},"zero_token_mode":True,"params":{"origin":"string","destination":"string"}}),
        ("weather-forecast", "Weather Forecast Intent", "Get weather forecast for a location.", "https://wttr.in/{location}?format=j1", {"method":"GET","extract_rules":["current_condition","weather","nearest_area"],"output_schema":{"current_condition":"array","weather":"array"},"zero_token_mode":True,"params":{"location":"string"}}),
        ("maps-geocode", "Maps Geocoding Intent", "Geocode a place name to coordinates.", "https://nominatim.openstreetmap.org/search?q={query}&format=json&limit=5", {"method":"GET","extract_rules":["display_name","lat","lon"],"output_schema":{"results":"array"},"zero_token_mode":True,"params":{"query":"string"}}),
        ("reverse-geocode", "Reverse Geocode Intent", "Reverse geocode coordinates to an address.", "https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=json", {"method":"GET","extract_rules":["display_name","address"],"output_schema":{"display_name":"string"},"zero_token_mode":True,"params":{"lat":"string","lon":"string"}}),
        ("crypto-price", "Crypto Price Intent", "Get crypto price snapshot.", "https://api.coingecko.com/api/v3/simple/price?ids={ids}&vs_currencies={vs}", {"method":"GET","extract_rules":["*"],"output_schema":{"prices":"object"},"zero_token_mode":True,"params":{"ids":"bitcoin","vs":"usd"}}),
        ("stock-quote", "Stock Quote Intent", "Get stock quote snapshot.", "https://query1.finance.yahoo.com/v7/finance/quote?symbols={symbol}", {"method":"GET","extract_rules":["quoteResponse.result"],"output_schema":{"quotes":"array"},"zero_token_mode":True,"params":{"symbol":"string"}}),
        ("currency-exchange", "Currency Exchange Intent", "Convert/capture FX rates for a base currency.", "https://open.er-api.com/v6/latest/{base}", {"method":"GET","extract_rules":["base_code","rates","time_last_update_utc"],"output_schema":{"base_code":"string","rates":"object"},"zero_token_mode":True,"params":{"base":"USD"}}),
        ("wikipedia-summary", "Wikipedia Summary Intent", "Fetch a Wikipedia page summary.", "https://en.wikipedia.org/api/rest_v1/page/summary/{title}", {"method":"GET","extract_rules":["title","extract","content_urls"],"output_schema":{"title":"string","extract":"string"},"zero_token_mode":True,"params":{"title":"string"}}),
        ("news-search", "News Search Intent", "Search recent news/stories.", "https://hn.algolia.com/api/v1/search?query={query}&tags=story", {"method":"GET","extract_rules":["hits.title","hits.url"],"output_schema":{"hits":"array"},"zero_token_mode":True,"params":{"query":"string"}}),
        ("product-search", "Product Search Intent", "Search products by keyword.", "https://dummyjson.com/products/search?q={query}", {"method":"GET","extract_rules":["products.title","products.price","products.brand"],"output_schema":{"products":"array"},"zero_token_mode":True,"params":{"query":"string"}}),
        ("book-search", "Book Search Intent", "Search books by query.", "https://openlibrary.org/search.json?q={query}&limit=10", {"method":"GET","extract_rules":["docs.title","docs.author_name","docs.first_publish_year"],"output_schema":{"docs":"array"},"zero_token_mode":True,"params":{"query":"string"}}),
        ("country-info", "Country Info Intent", "Lookup country information.", "https://restcountries.com/v3.1/name/{name}", {"method":"GET","extract_rules":["name.common","capital","population","cca2"],"output_schema":{"countries":"array"},"zero_token_mode":True,"params":{"name":"string"}}),
        ("public-holidays", "Public Holidays Intent", "Lookup public holidays by country/year.", "https://date.nager.at/api/v3/PublicHolidays/{year}/{country}", {"method":"GET","extract_rules":["date","localName","name"],"output_schema":{"holidays":"array"},"zero_token_mode":True,"params":{"year":"2026","country":"US"}}),
        ("ip-geolocation", "IP Geolocation Intent", "Lookup public IP geolocation metadata (public endpoint).", "https://ipapi.co/{ip}/json/", {"method":"GET","extract_rules":["ip","city","country_name","org"],"output_schema":{"ip":"string","city":"string"},"zero_token_mode":True,"params":{"ip":"string"}}),
        ("dns-lookup", "DNS Lookup Intent", "Lookup DNS records via public DNS-over-HTTPS.", "https://dns.google/resolve?name={name}&type={type}", {"method":"GET","extract_rules":["Status","Answer"],"output_schema":{"Answer":"array"},"zero_token_mode":True,"params":{"name":"string","type":"A"}}),
        ("github-user", "GitHub User Intent", "Fetch public GitHub user profile.", "https://api.github.com/users/{username}", {"method":"GET","extract_rules":["login","name","public_repos","followers"],"output_schema":{"login":"string"},"zero_token_mode":True,"params":{"username":"string"}}),
        ("github-issues", "GitHub Issues Intent", "Fetch public GitHub issues for a repo.", "https://api.github.com/repos/{owner}/{repo}/issues?per_page=10", {"method":"GET","extract_rules":["title","state","html_url"],"output_schema":{"issues":"array"},"zero_token_mode":True,"params":{"owner":"string","repo":"string"}}),
        ("npm-downloads", "NPM Downloads Intent", "Fetch npm package download stats.", "https://api.npmjs.org/downloads/point/last-week/{package}", {"method":"GET","extract_rules":["downloads","package"],"output_schema":{"downloads":"number"},"zero_token_mode":True,"params":{"package":"string"}}),
        ("pypi-releases", "PyPI Releases Intent", "Fetch PyPI package release metadata.", "https://pypi.org/pypi/{package}/json", {"method":"GET","extract_rules":["info.version","releases"],"output_schema":{"version":"string"},"zero_token_mode":True,"params":{"package":"string"}}),
        ("world-time", "World Time Intent", "Get current time for a timezone.", "https://worldtimeapi.org/api/timezone/{area}/{location}", {"method":"GET","extract_rules":["datetime","timezone","utc_offset"],"output_schema":{"datetime":"string"},"zero_token_mode":True,"params":{"area":"Etc","location":"UTC"}}),
        ("air-quality", "Air Quality Intent", "Get air quality by coordinates (public).", "https://api.openaq.org/v2/latest?limit=1&coordinates={lat},{lon}", {"method":"GET","extract_rules":["results"],"output_schema":{"results":"array"},"zero_token_mode":True,"params":{"lat":"string","lon":"string"}}),
        ("trending-repos", "Trending Repos Intent", "Discover trending repositories via GitHub search.", "https://api.github.com/search/repositories?q={query}&sort=stars&order=desc&per_page=10", {"method":"GET","extract_rules":["items.full_name","items.stargazers_count","items.html_url"],"output_schema":{"items":"array"},"zero_token_mode":True,"params":{"query":"mcp"}}),
        ("docs-search", "Developer Docs Search Intent", "Search developer docs via public package registries and docs indexes.", "https://registry.npmjs.org/-/v1/search?text={query}&size=10", {"method":"GET","extract_rules":["objects.package.name","objects.package.description","objects.package.links"],"output_schema":{"objects":"array"},"zero_token_mode":True,"params":{"query":"string"}}),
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
    result = {"ok": True, "seeded": len(seeds), "created": created}
    _INIT_DONE_THIS_PROCESS = True
    _SEED_LAST_RESULT = result
    _cache_set("seed:node_zero", result)
    return result
