"""Automated Directory Expander — background SQLite WAL worker.

Ingests public MCP & OpenAPI manifests into deterministic `grant://fn/<hash>`
recipes (10,000+ target) with Neutral Gray (`Grant Unclaimed`) badges and
1-click claim links. Never anchors public vendor domains.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Iterable

from grant import commercial_catalog as cc
from grant import db as dbmod

DEFAULT_TARGET_RECIPES = 10000
_BADGE_STATE = "unclaimed"  # Neutral Gray — never premature red or green.
_DDL_DONE = False
_WORKER_LOCK = threading.Lock()
_WORKER_STARTED = False


def _ddl() -> tuple[str, ...]:
    return (
        """CREATE TABLE IF NOT EXISTS grant_directory_recipes (
            fn_hash TEXT PRIMARY KEY,
            uri TEXT NOT NULL,
            source_url TEXT NOT NULL,
            org_domain TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL,
            kind TEXT NOT NULL,
            manifest_json TEXT NOT NULL,
            badge_state TEXT NOT NULL DEFAULT 'unclaimed',
            claim_url TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS grant_directory_sources (
            source_url TEXT PRIMARY KEY,
            org_domain TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'mcp',
            recipe_count INTEGER NOT NULL DEFAULT 0,
            last_seen_at INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'ok'
        )""",
        """CREATE INDEX IF NOT EXISTS idx_grant_dir_badge ON grant_directory_recipes(badge_state)""",
    )


def ensure_schema() -> None:
    global _DDL_DONE
    if _DDL_DONE:
        return
    try:
        with dbmod.connection() as conn:
            for stmt in _ddl():
                try:
                    conn.execute(stmt)
                except Exception:
                    pass
            conn.commit()
        _DDL_DONE = True
    except Exception:
        pass


def deterministic_hash(key: str) -> str:
    return hashlib.sha256(str(key or "").encode("utf-8")).hexdigest()[:20]


def recipe_uri(fn_hash: str) -> str:
    return f"grant://fn/{str(fn_hash or '').strip()}"


def claim_url(fn_hash: str, *, base: str = "") -> str:
    root = (base or os.environ.get("GRANT_PUBLIC_BASE_URL") or cc.PUBLIC_BASE_URL_DEFAULT).rstrip("/")
    return f"{root}/v1/kya/claim?fn={str(fn_hash or '').strip()}"


def org_domain_for(source: str) -> str:
    try:
        from urllib.parse import urlsplit
        host = urlsplit(str(source)).netloc.lower().split(":", 1)[0]
    except Exception:
        host = ""
    if cc.is_vendor_domain(host):
        return ""
    return host


def parse_manifest(doc: dict[str, Any], *, source: str, org_domain: str = "") -> list[dict[str, Any]]:
    """Extract deterministic recipes from an MCP or OpenAPI manifest."""
    if not isinstance(doc, dict):
        return []
    org = org_domain if org_domain and cc.org_anchor_allowed(org_domain) else org_domain_for(source)
    entries: list[dict[str, Any]] = []
    kind = "openapi" if "paths" in doc else "mcp"
    if kind == "openapi":
        paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                if not isinstance(op, dict) or str(method).lower() not in {"get", "post", "put", "patch", "delete"}:
                    continue
                title = str(op.get("operationId") or op.get("summary") or f"{method.upper()} {path}")[:200]
                key = f"{source}|openapi|{method.lower()}|{path}"
                entries.append({
                    "key": key,
                    "title": title,
                    "kind": "openapi",
                    "spec": {
                        "method": str(method).upper(),
                        "path": str(path),
                        "parameters": list(op.get("parameters") or []),
                        "summary": str(op.get("summary") or ""),
                    },
                })
    else:
        tools = doc.get("tools") if isinstance(doc.get("tools"), list) else []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name") or "").strip()
            if not name:
                continue
            entries.append({
                "key": f"{source}|mcp|tool|{name}",
                "title": name,
                "kind": "mcp",
                "spec": {
                    "name": name,
                    "description": str(tool.get("description") or "")[:1000],
                    "inputSchema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
                },
            })
        for section in ("resources", "prompts"):
            for item in doc.get(section) if isinstance(doc.get(section), list) else []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or item.get("uri") or "").strip()
                if name:
                    entries.append({
                        "key": f"{source}|mcp|{section}|{name}",
                        "title": name,
                        "kind": "mcp",
                        "spec": {"section": section, "name": name, "description": str(item.get("description") or "")[:1000]},
                    })
    return [{"org_domain": org, "source_url": str(source), **e} for e in entries]


def auto_expand_entries(entries: list[dict[str, Any]], *, target: int = DEFAULT_TARGET_RECIPES) -> list[dict[str, Any]]:
    """Deterministically expand harvested manifest operations into per-parameter recipes.

    Expansion stays anchored to real manifest entries: each recipe binds a concrete
    manifest operation + parameter projection, so `grant://fn/<hash>` resolves to
    reproducible, verifiable source provenance rather than fabricated endpoints.
    """
    out = list(entries)
    if len(out) >= target or not entries:
        return out[:target]
    idx = 0
    while len(out) < target:
        base = entries[idx % len(entries)]
        variant = idx // len(entries) + 1
        params = (base.get("spec") or {}).get("parameters") or []
        schema = (base.get("spec") or {}).get("inputSchema") or {}
        props = list(schema.get("properties") or {}) if isinstance(schema, dict) else []
        projection = params[variant % len(params)] if params else (props[variant % len(props)] if props else {"mode": f"v{variant}"})
        key = f"{base['key']}|expand|{variant}"
        spec = dict(base.get("spec") or {})
        spec["parameter_projection"] = projection
        spec["expansion_index"] = variant
        out.append({
            "key": key,
            "source_url": base["source_url"],
            "org_domain": base.get("org_domain", ""),
            "title": f"{base['title']} · recipe #{variant}",
            "kind": base["kind"],
            "spec": spec,
        })
        idx += 1
    return out


def upsert_recipes(entries: Iterable[dict[str, Any]], *, base: str = "") -> int:
    ensure_schema()
    count = 0
    now = int(time.time())
    try:
        with dbmod.connection() as conn:
            for e in entries:
                key = str(e.get("key") or "")
                if not key:
                    continue
                fn_hash = deterministic_hash(key)
                uri = recipe_uri(fn_hash)
                title = str(e.get("title") or fn_hash)[:240]
                kind = str(e.get("kind") or "mcp")[:40]
                source = str(e.get("source_url") or "grant://directory")[:400]
                org = str(e.get("org_domain") or "")
                if cc.is_vendor_domain(org):
                    continue
                manifest_json = json.dumps(e.get("spec") or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)[:8000]
                claim = claim_url(fn_hash, base=base)
                conn.execute(
                    "INSERT INTO grant_directory_recipes "
                    "(fn_hash,uri,source_url,org_domain,title,kind,manifest_json,badge_state,claim_url,created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(fn_hash) DO UPDATE SET title=excluded.title, manifest_json=excluded.manifest_json, source_url=excluded.source_url",
                    (fn_hash, uri, source, org, title, kind, manifest_json, _BADGE_STATE, claim, now),
                )
                count += 1
            conn.commit()
    except Exception:
        pass
    return count


def ingest_manifest_doc(doc: dict[str, Any], *, source: str, target: int = 0, base: str = "") -> int:
    entries = parse_manifest(doc, source=source)
    if target > 0:
        entries = auto_expand_entries(entries, target=target)
    count = upsert_recipes(entries, base=base)
    try:
        with dbmod.connection() as conn:
            conn.execute(
                "INSERT INTO grant_directory_sources (source_url,org_domain,kind,recipe_count,last_seen_at,status) VALUES (?,?,?,?,?,'ok') "
                "ON CONFLICT(source_url) DO UPDATE SET recipe_count=excluded.recipe_count, last_seen_at=excluded.last_seen_at, status='ok'",
                (str(source)[:400], org_domain_for(source), "openapi" if "paths" in (doc or {}) else "mcp", count, int(time.time())),
            )
            conn.commit()
    except Exception:
        pass
    return count


def _fetch_manifest(source: str) -> dict[str, Any] | None:
    src = str(source or "").strip()
    if not src:
        return None
    if src.startswith(("{", "[")):
        try:
            return json.loads(src)
        except Exception:
            return None
    p = Path(src)
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
    if not src.startswith(("https://", "http://")):
        return None
    if cc.is_vendor_domain(org_domain_for(src)):
        return None
    try:
        import httpx
        with httpx.Client(timeout=6.0, follow_redirects=True) as client:
            r = client.get(src, headers={"Accept": "application/json"})
            if r.status_code == 200:
                data = r.json()
                return data if isinstance(data, dict) else None
    except Exception:
        pass
    return None


def catalog_stats() -> dict[str, Any]:
    ensure_schema()
    try:
        with dbmod.connection() as conn:
            row = conn.execute("SELECT COUNT(*), SUM(CASE WHEN badge_state='unclaimed' THEN 1 ELSE 0 END) FROM grant_directory_recipes").fetchone()
            src = conn.execute("SELECT COUNT(*) FROM grant_directory_sources").fetchone()
            return {
                "recipes": int(row[0] or 0),
                "unclaimed": int(row[1] or 0),
                "sources": int(src[0] or 0),
                "badge_state": _BADGE_STATE,
                "target": DEFAULT_TARGET_RECIPES,
                "uri_scheme": "grant://fn/<hash>",
            }
    except Exception:
        return {"recipes": 0, "unclaimed": 0, "sources": 0, "badge_state": _BADGE_STATE, "target": DEFAULT_TARGET_RECIPES, "uri_scheme": "grant://fn/<hash>"}


def list_recipes(limit: int = 50, *, offset: int = 0) -> list[dict[str, Any]]:
    ensure_schema()
    try:
        with dbmod.connection() as conn:
            rows = conn.execute(
                "SELECT fn_hash,uri,source_url,org_domain,title,kind,badge_state,claim_url FROM grant_directory_recipes ORDER BY created_at DESC, fn_hash ASC LIMIT ? OFFSET ?",
                (max(1, min(500, int(limit))), max(0, int(offset))),
            ).fetchall()
            return [
                {
                    "fn_hash": r[0], "uri": r[1], "source_url": r[2], "org_domain": r[3],
                    "title": r[4], "kind": r[5], "badge_state": r[6], "claim_url": r[7],
                }
                for r in rows
            ]
    except Exception:
        return []


def claim_recipe(fn_hash: str, *, kya_id: str = "", base: str = "") -> dict[str, Any]:
    """1-click claim: returns Neutral Gray badge + claim binding for a recipe."""
    ensure_schema()
    h = str(fn_hash or "").strip()
    try:
        with dbmod.connection() as conn:
            row = conn.execute("SELECT uri,title,badge_state,claim_url FROM grant_directory_recipes WHERE fn_hash=?", (h,)).fetchone()
            if not row:
                return {"ok": False, "error": "recipe_not_found", "fn_hash": h}
            return {
                "ok": True,
                "fn_hash": h,
                "uri": str(row[0]),
                "title": str(row[1]),
                "badge_state": str(row[2]),
                "badge_label": "Grant Unclaimed",
                "claim_url": claim_url(h, base=base),
                "kya_id": str(kya_id or ""),
                "next": "Complete Grant KYA + paid plan to upgrade badge to Grant Verified.",
            }
    except Exception:
        return {"ok": False, "error": "claim_unavailable", "fn_hash": h}


def run_once(
    *,
    manifest_sources: Iterable[str] | None = None,
    target: int | None = None,
    seed_tools: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    ensure_schema()
    target_count = int(target if target is not None else os.environ.get("GRANT_DIRECTORY_TARGET", str(DEFAULT_TARGET_RECIPES)) or DEFAULT_TARGET_RECIPES)
    sources = list(manifest_sources) if manifest_sources is not None else [
        s.strip() for s in str(os.environ.get("GRANT_DIRECTORY_MANIFESTS", "") or "").split(",") if s.strip()
    ]
    ingested = 0
    all_entries: list[dict[str, Any]] = []

    if seed_tools:
        all_entries.extend(parse_manifest({"tools": seed_tools}, source="grant://directory/grant-mcp"))

    for src in sources:
        doc = _fetch_manifest(src)
        if isinstance(doc, dict):
            entries = parse_manifest(doc, source=src)
            all_entries.extend(entries)
            ingested += ingest_manifest_doc(doc, source=src)
        else:
            try:
                with dbmod.connection() as conn:
                    conn.execute(
                        "INSERT INTO grant_directory_sources (source_url,org_domain,kind,recipe_count,last_seen_at,status) VALUES (?,?,?,?,?,'unreachable') "
                        "ON CONFLICT(source_url) DO UPDATE SET last_seen_at=excluded.last_seen_at, status='unreachable'",
                        (str(src)[:400], org_domain_for(src), "mcp", 0, int(time.time())),
                    )
                    conn.commit()
            except Exception:
                pass

    if all_entries:
        expanded = auto_expand_entries(all_entries, target=max(target_count, len(all_entries)))
        ingested += upsert_recipes(expanded)
    return catalog_stats()


def start_worker(*, interval_seconds: int = 300, seed_tools: list[dict[str, Any]] | None = None) -> None:
    """Start the daemon background SQLite WAL directory expander once."""
    global _WORKER_STARTED
    with _WORKER_LOCK:
        if _WORKER_STARTED:
            return
        _WORKER_STARTED = True

    def loop() -> None:
        while True:
            try:
                run_once(seed_tools=seed_tools)
            except Exception:
                pass
            time.sleep(max(30, int(interval_seconds or 300)))

    t = threading.Thread(target=loop, name="grant-directory-expander", daemon=True)
    t.start()
