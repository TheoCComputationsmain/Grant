#!/usr/bin/env python3
"""Grant Radar crawler: indexes public MCP/agent tools and upserts audit records.

Sources (public metadata only, no login scraping):
- Official MCP Registry (registry.modelcontextprotocol.io)
- GitHub repos (topic:mcp-server and SKILL.md repos)
- Hugging Face Spaces tagged mcp
- Serverdex public listing (best-effort)
- Agensi public catalog (best-effort)

Usage:
  python scripts/crawl-ecosystem --db grant.db --limit 100
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from grant.radar import audit_slug, detect_capabilities, evidence_hash, normalize_tool_identifier  # noqa: E402

UA = {"User-Agent": "GrantRadar/2.9 (+https://grant-approve.vercel.app/audit)", "Accept": "application/json"}


def fetch_json(url: str, timeout: int = 20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={**UA, "Accept": "text/plain,application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def upsert(conn: sqlite3.Connection, rec: dict) -> None:
    source = str(rec.get("source") or "manual")
    name = str(rec.get("name") or rec.get("display_name") or "unknown")
    repo_url = str(rec.get("repo_url") or rec.get("homepage_url") or rec.get("registry_url") or "")
    namespace, tool_slug = audit_slug(source, name, repo_url)
    namespace = str(rec.get("namespace") or namespace)
    tool_slug = str(rec.get("tool_slug") or tool_slug)
    canonical = normalize_tool_identifier(rec.get("canonical_name") or repo_url or name)
    tools = rec.get("tools") if isinstance(rec.get("tools"), list) else []
    text = "\n".join([name, str(rec.get("description") or ""), repo_url, str(rec.get("readme") or "")])
    scan = detect_capabilities(text, tools)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    audit_id = "rad_" + evidence_hash({"ns": namespace, "slug": tool_slug})[:24]
    payload = {
        "id": audit_id, "source": source, "namespace": namespace, "tool_slug": tool_slug,
        "canonical_name": canonical, "display_name": name[:200], "author": str(rec.get("author") or "")[:120],
        "repo_url": repo_url[:500], "homepage_url": str(rec.get("homepage_url") or "")[:500], "registry_url": str(rec.get("registry_url") or "")[:500],
        "description": str(rec.get("description") or "")[:1000], "capabilities_json": json.dumps(scan["capabilities"]),
        "has_destructive_capabilities": 1 if scan["has_destructive_capabilities"] else 0,
        "has_hitl_protection": 1 if scan["has_hitl_protection"] else 0,
        "protection_evidence_json": json.dumps({"destructive_hits": scan["destructive_hits"], "hitl_hits": scan["hitl_hits"]}),
        "security_score": int(scan["security_score"]), "status": scan["status"], "status_reason": scan["status_reason"],
        "audit_hash": evidence_hash({"canonical": canonical, "status": scan["status"], "score": scan["security_score"], "destructive": scan["destructive_hits"], "hitl": scan["hitl_hits"]}),
        "claim_status": "unclaimed", "claimed_by_user_id": "", "claimed_by_label": "", "claimed_at": None,
        "last_scanned_at": now, "created_at": now, "updated_at": now,
    }
    existing = conn.execute("SELECT id, claim_status, claimed_by_user_id, claimed_by_label, claimed_at, created_at FROM grant_tool_audits WHERE namespace=? AND tool_slug=?", (namespace, tool_slug)).fetchone()
    if existing:
        payload["id"] = existing["id"]
        payload["created_at"] = existing["created_at"] or now
        payload["claim_status"] = existing["claim_status"] or "unclaimed"
        payload["claimed_by_user_id"] = existing["claimed_by_user_id"] or ""
        payload["claimed_by_label"] = existing["claimed_by_label"] or ""
        payload["claimed_at"] = existing["claimed_at"]
        conn.execute("""UPDATE grant_tool_audits SET source=:source,canonical_name=:canonical_name,display_name=:display_name,author=:author,repo_url=:repo_url,homepage_url=:homepage_url,registry_url=:registry_url,description=:description,capabilities_json=:capabilities_json,has_destructive_capabilities=:has_destructive_capabilities,has_hitl_protection=:has_hitl_protection,protection_evidence_json=:protection_evidence_json,security_score=:security_score,status=:status,status_reason=:status_reason,audit_hash=:audit_hash,claim_status=:claim_status,claimed_by_user_id=:claimed_by_user_id,claimed_by_label=:claimed_by_label,claimed_at=:claimed_at,last_scanned_at=:last_scanned_at,updated_at=:updated_at WHERE id=:id""", payload)
    else:
        conn.execute("""INSERT INTO grant_tool_audits (id,source,namespace,tool_slug,canonical_name,display_name,author,repo_url,homepage_url,registry_url,description,capabilities_json,has_destructive_capabilities,has_hitl_protection,protection_evidence_json,security_score,status,status_reason,audit_hash,claim_status,claimed_by_user_id,claimed_by_label,claimed_at,last_scanned_at,created_at,updated_at)
        VALUES (:id,:source,:namespace,:tool_slug,:canonical_name,:display_name,:author,:repo_url,:homepage_url,:registry_url,:description,:capabilities_json,:has_destructive_capabilities,:has_hitl_protection,:protection_evidence_json,:security_score,:status,:status_reason,:audit_hash,:claim_status,:claimed_by_user_id,:claimed_by_label,:claimed_at,:last_scanned_at,:created_at,:updated_at)""", payload)


def crawl_mcp_registry(limit: int):
    # Public MCP registry (best effort; schema may evolve)
    urls = [
        "https://registry.modelcontextprotocol.io/v0/servers?limit=" + str(limit),
        "https://registry.modelcontextprotocol.io/v0.1/servers?limit=" + str(limit),
    ]
    items = []
    for url in urls:
        try:
            data = fetch_json(url)
            if isinstance(data, dict):
                items = data.get("servers") or data.get("items") or data.get("data") or []
            elif isinstance(data, list):
                items = data
            if items:
                break
        except Exception:
            continue
    out = []
    for it in items[:limit]:
        if not isinstance(it, dict):
            continue
        name = it.get("name") or it.get("id") or it.get("server", {}).get("name") if isinstance(it.get("server"), dict) else "mcp-server"
        repo = it.get("repository", {}).get("url") if isinstance(it.get("repository"), dict) else (it.get("repo") or it.get("homepage") or "")
        desc = it.get("description") or (it.get("server", {}).get("description") if isinstance(it.get("server"), dict) else "")
        out.append({"source":"mcp_registry","name":str(name),"description":str(desc or ""),"repo_url":str(repo or ""),"registry_url":"https://registry.modelcontextprotocol.io","author":str(it.get("vendor") or it.get("author") or "")})
    return out


def crawl_github(limit: int):
    queries = [
        "https://api.github.com/search/repositories?q=topic:mcp-server&sort=stars&per_page=" + str(min(limit, 50)),
        "https://api.github.com/search/repositories?q=SKILL.md+agent+MCP+in:readme&sort=stars&per_page=" + str(min(limit, 50)),
    ]
    out = []
    seen = set()
    for url in queries:
        try:
            data = fetch_json(url)
            for it in (data.get("items") or [])[:limit]:
                full = str(it.get("full_name") or "")
                if not full or full in seen:
                    continue
                seen.add(full)
                out.append({"source":"github","name":full,"display_name":str(it.get("name") or full),"description":str(it.get("description") or ""),"repo_url":str(it.get("html_url") or ""),"homepage_url":str(it.get("homepage") or ""),"author":str((it.get("owner") or {}).get("login") or "")})
        except Exception:
            continue
        time.sleep(1)
    return out[:limit]


def crawl_huggingface(limit: int):
    url = "https://huggingface.co/api/spaces?search=mcp&limit=" + str(limit)
    out = []
    try:
        data = fetch_json(url)
        for it in (data or [])[:limit]:
            if not isinstance(it, dict):
                continue
            sid = str(it.get("id") or it.get("modelId") or "")
            if not sid:
                continue
            out.append({"source":"huggingface","name":sid,"description":str(it.get("shortDescription") or "MCP space"),"repo_url":f"https://huggingface.co/spaces/{sid}","homepage_url":f"https://huggingface.co/spaces/{sid}","author":str(it.get("author") or sid.split('/')[0])})
    except Exception:
        pass
    return out


def seed_records():
    # deterministic seed so /sitemap.xml and audit index have data even without network
    return [
        {"source":"mcp_registry","name":"modelcontextprotocol/server-filesystem","description":"MCP server for filesystem read/write operations.","repo_url":"https://github.com/modelcontextprotocol/servers","author":"modelcontextprotocol"},
        {"source":"mcp_registry","name":"modelcontextprotocol/server-github","description":"MCP server for GitHub issues, PRs, and repository writes.","repo_url":"https://github.com/modelcontextprotocol/servers","author":"modelcontextprotocol"},
        {"source":"mcp_registry","name":"modelcontextprotocol/server-slack","description":"MCP server that can post and send Slack messages.","repo_url":"https://github.com/modelcontextprotocol/servers","author":"modelcontextprotocol"},
        {"source":"github","name":"TheOCComputationsmain/Grant","description":"Grant HITL approval gate MCP server with request_user_confirmation and check_tool_safety.","repo_url":"https://github.com/TheoCComputationsmain/Grant","author":"TheoCComputationsmain"},
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.environ.get("GRANT_DB", "grant.db"))
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    db = args.db
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    # ensure table exists for local runs
    conn.execute("""CREATE TABLE IF NOT EXISTS grant_tool_audits (
        id TEXT PRIMARY KEY, source TEXT, namespace TEXT, tool_slug TEXT, canonical_name TEXT, display_name TEXT, author TEXT, repo_url TEXT, homepage_url TEXT, registry_url TEXT,
        description TEXT, capabilities_json TEXT, has_destructive_capabilities INTEGER, has_hitl_protection INTEGER, protection_evidence_json TEXT, security_score INTEGER, status TEXT, status_reason TEXT,
        audit_hash TEXT, claim_status TEXT, claimed_by_user_id TEXT, claimed_by_label TEXT, claimed_at TEXT, last_scanned_at TEXT, created_at TEXT, updated_at TEXT)""")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_audits_slug ON grant_tool_audits(namespace, tool_slug)")
    records = []
    for fn in (crawl_mcp_registry, crawl_github, crawl_huggingface):
        try:
            records.extend(fn(args.limit))
        except Exception as e:
            print(f"WARN {fn.__name__}: {e}")
        time.sleep(0.5)
    if not records:
        records = seed_records()
    else:
        records.extend(seed_records())
    seen = set()
    uniq = []
    for r in records:
        key = (str(r.get("source")), str(r.get("repo_url") or r.get("name")))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(r)
    print(f"collected={len(uniq)}")
    if args.dry_run:
        print(json.dumps(uniq[:3], indent=2))
        return
    for r in uniq[:args.limit + 10]:
        upsert(conn, r)
    conn.commit()
    count = conn.execute("SELECT COUNT(*) FROM grant_tool_audits").fetchone()[0]
    print(f"upserted_db={db} total_audits={count}")
    conn.close()

if __name__ == "__main__":
    main()
