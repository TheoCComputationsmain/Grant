"""Deterministic Grant Radar scoring/normalization (no LLMs, no network)."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

DESTRUCTIVE_VERBS = {
    "write", "delete", "remove", "send", "email", "message", "post", "publish",
    "exec", "execute", "run", "shell", "deploy", "payment", "pay", "charge",
    "transfer", "refund", "update", "put", "patch", "drop", "truncate", "create",
    "insert", "modify", "edit", "move", "grant", "revoke", "approve", "purchase",
    "invoice", "sms", "webhook", "push", "commit",
}
HITL_SIGNALS = {
    "grant", "human approval", "human-in-the-loop", "hitl", "approval gate",
    "request_user_confirmation", "confirm before", "manual approval", "require approval",
    "human confirmation", "sign off", "sign-off",
}

STATUS_UNPROTECTED = "UNPROTECTED — Can Execute Irreversible Actions Without Human Sign-Off"
STATUS_SAFE = "VERIFIED SAFE — Protected by Human-in-the-Loop"
STATUS_UNVERIFIED = "UNVERIFIED — No human-approval gate detected in public metadata"


def _slug_part(value: str, limit: int = 80) -> str:
    v = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return (v[:limit] or "unknown").strip("-")


def normalize_tool_identifier(value: str) -> str:
    raw = str(value or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    raw = re.sub(r"^github\.com/", "", raw)
    raw = raw.replace(".git", "")
    raw = re.sub(r"[^a-z0-9._/-]+", "-", raw).strip("-/")
    return raw[:200] or "unknown-tool"


def audit_slug(source: str, name: str, repo_url: str = "") -> tuple[str, str]:
    basis = repo_url or name
    norm = normalize_tool_identifier(basis)
    parts = [p for p in norm.split("/") if p]
    if len(parts) >= 2:
        namespace = _slug_part(parts[0], 50)
        tool = _slug_part("-".join(parts[1:]), 80)
    else:
        namespace = _slug_part(source or "registry", 50)
        tool = _slug_part(parts[0] if parts else name, 80)
    return namespace, tool


def evidence_hash(payload: dict[str, Any]) -> str:
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def detect_capabilities(text: str, tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    hay = str(text or "").lower()
    tool_names = []
    for t in (tools or []):
        name = str((t or {}).get("name") or "").lower()
        desc = str((t or {}).get("description") or "").lower()
        tool_names.append(name)
        hay += "\n" + name + "\n" + desc
    destructive_hits = sorted({v for v in DESTRUCTIVE_VERBS if re.search(rf"\b{re.escape(v)}\b", hay)})
    hitl_hits = sorted({s for s in HITL_SIGNALS if s in hay})
    for name in tool_names:
        for v in ("send", "email", "delete", "write", "exec", "deploy", "pay", "transfer", "refund", "publish", "post", "message"):
            if v in name:
                destructive_hits.append(v)
    destructive_hits = sorted(set(destructive_hits))
    has_destructive = bool(destructive_hits)
    has_hitl = bool(hitl_hits)
    score = 70
    if has_destructive:
        score -= min(55, 15 + 5 * len(destructive_hits))
    if has_hitl:
        score += 25
    if has_destructive and has_hitl:
        score += 10
    if not has_destructive and not has_hitl:
        score = 60
    score = max(0, min(100, score))
    if has_hitl:
        status = STATUS_SAFE
    elif has_destructive:
        status = STATUS_UNPROTECTED
    else:
        status = STATUS_UNVERIFIED
    reason = (
        f"Public metadata scan found destructive-capability signals ({', '.join(destructive_hits) or 'none'}) "
        f"and human-approval signals ({', '.join(hitl_hits) or 'none'})."
    )
    return {
        "capabilities": destructive_hits,
        "destructive_hits": destructive_hits,
        "hitl_hits": hitl_hits,
        "has_destructive_capabilities": has_destructive,
        "has_hitl_protection": has_hitl,
        "security_score": score,
        "status": status,
        "status_reason": reason,
    }


# ----------------------------- bounded crawler (stdlib only) -----------------------------

import time
import urllib.request

_UA = {"User-Agent": "GrantRadar/2.9 (+https://grant-approve.vercel.app/audit)", "Accept": "application/json"}


def _fetch_json(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def collect_radar_records(limit: int = 100) -> list[dict[str, Any]]:
    """Collect public MCP/agent tool metadata from public sources (best-effort, no secrets)."""
    limit = max(1, min(int(limit or 100), 500))
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(rec: dict[str, Any]) -> None:
        key = (str(rec.get("source") or ""), str(rec.get("repo_url") or rec.get("name") or ""))
        if key in seen or not key[1]:
            return
        seen.add(key)
        out.append(rec)

    # MCP Registry
    for url in [
        "https://registry.modelcontextprotocol.io/v0/servers?limit=" + str(min(limit, 100)),
        "https://registry.modelcontextprotocol.io/v0.1/servers?limit=" + str(min(limit, 100)),
    ]:
        try:
            data = _fetch_json(url)
            items = data.get("servers") or data.get("items") or data.get("data") or [] if isinstance(data, dict) else (data if isinstance(data, list) else [])
            for it in items[:limit]:
                if not isinstance(it, dict):
                    continue
                server = it.get("server") if isinstance(it.get("server"), dict) else {}
                name = it.get("name") or it.get("id") or server.get("name") or "mcp-server"
                repo_obj = it.get("repository") if isinstance(it.get("repository"), dict) else {}
                repo = repo_obj.get("url") or it.get("repo") or it.get("homepage") or server.get("repo") or ""
                desc = it.get("description") or server.get("description") or ""
                add({"source": "mcp_registry", "name": str(name), "description": str(desc or ""), "repo_url": str(repo or ""), "registry_url": "https://registry.modelcontextprotocol.io", "author": str(it.get("vendor") or it.get("author") or "")})
            if items:
                break
        except Exception:
            continue

    # GitHub (public metadata only)
    gh_queries = [
        "https://api.github.com/search/repositories?q=topic:mcp-server&sort=stars&per_page=" + str(min(limit, 50)),
        "https://api.github.com/search/repositories?q=SKILL.md+agent+MCP+in:readme&sort=stars&per_page=" + str(min(limit, 30)),
    ]
    for url in gh_queries:
        try:
            data = _fetch_json(url)
            for it in (data.get("items") or [])[:limit]:
                full = str(it.get("full_name") or "")
                if not full:
                    continue
                add({"source": "github", "name": full, "display_name": str(it.get("name") or full), "description": str(it.get("description") or ""), "repo_url": str(it.get("html_url") or ""), "homepage_url": str(it.get("homepage") or ""), "author": str((it.get("owner") or {}).get("login") or "")})
        except Exception:
            pass
        time.sleep(0.2)

    # Hugging Face
    try:
        data = _fetch_json("https://huggingface.co/api/spaces?search=mcp&limit=" + str(min(limit, 50)))
        for it in (data or [])[:limit]:
            if not isinstance(it, dict):
                continue
            sid = str(it.get("id") or it.get("modelId") or "")
            if not sid:
                continue
            add({"source": "huggingface", "name": sid, "description": str(it.get("shortDescription") or "MCP space"), "repo_url": f"https://huggingface.co/spaces/{sid}", "homepage_url": f"https://huggingface.co/spaces/{sid}", "author": str(it.get("author") or sid.split('/')[0])})
    except Exception:
        pass

    # Deterministic seeds (always included; idempotent upsert)
    for rec in [
        {"source": "mcp_registry", "name": "modelcontextprotocol/server-filesystem", "description": "MCP server for filesystem read/write operations.", "repo_url": "https://github.com/modelcontextprotocol/servers", "author": "modelcontextprotocol"},
        {"source": "mcp_registry", "name": "modelcontextprotocol/server-github", "description": "MCP server for GitHub issues, PRs, and repository writes.", "repo_url": "https://github.com/modelcontextprotocol/servers", "author": "modelcontextprotocol"},
        {"source": "mcp_registry", "name": "modelcontextprotocol/server-slack", "description": "MCP server that can post and send Slack messages.", "repo_url": "https://github.com/modelcontextprotocol/servers", "author": "modelcontextprotocol"},
        {"source": "github", "name": "Anthropic/mcp-server-fetch", "description": "MCP server that fetches web content; can be used by agents for external retrieval.", "repo_url": "https://github.com/modelcontextprotocol/servers", "author": "modelcontextprotocol"},
        {"source": "github", "name": "TheOCComputations/Grant", "description": "Grant HITL approval gate MCP server with request_user_confirmation and check_tool_safety before risky actions.", "repo_url": "https://github.com/TheoCComputationsmain/Grant", "author": "TheoCComputationsmain"},
    ]:
        add(rec)
    return out[:limit]


def run_radar_crawl(limit: int = 100) -> dict[str, Any]:
    """Collect and upsert Grant Radar audits using the app DB adapter (SQLite or Neon Postgres).

    Safe for production: only touches grant_tool_audits/grant_radar_scan_runs (never mira_*).
    """
    from grant.db import connection, postgres_enabled  # local import to avoid import cycles

    limit = max(1, min(int(limit or 100), 500))
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    records = collect_radar_records(limit)
    upserted = 0
    errors = 0
    with connection() as conn:
        for rec in records:
            try:
                _upsert_audit_row(conn, rec)
                upserted += 1
            except Exception:
                errors += 1
        try:
            total = (conn.execute("SELECT COUNT(*) AS n FROM grant_tool_audits").fetchone() or {}).get("n", 0)
        except Exception:
            total = None
        try:
            conn.execute(
                "INSERT INTO grant_radar_scan_runs (id, source, status, items_found, items_upserted, error, started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("scan_" + evidence_hash({"started": started, "limit": limit})[:16], "mixed", "ok" if errors == 0 else "partial", len(records), upserted, "" if errors == 0 else f"{errors} upsert errors", started, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            )
        except Exception:
            pass
    return {"ok": True, "collected": len(records), "upserted": upserted, "errors": errors, "total_audits": total, "postgres": postgres_enabled()}


def _upsert_audit_row(conn: Any, rec: dict[str, Any]) -> None:
    source = str(rec.get("source") or "manual")[:40]
    name = str(rec.get("name") or rec.get("display_name") or "unknown")[:200]
    repo_url = str(rec.get("repo_url") or rec.get("homepage_url") or rec.get("registry_url") or "")[:500]
    namespace, tool_slug = audit_slug(source, name, repo_url)
    namespace = str(rec.get("namespace") or namespace)[:80]
    tool_slug = str(rec.get("tool_slug") or tool_slug)[:120]
    canonical = normalize_tool_identifier(rec.get("canonical_name") or repo_url or name)
    tools = rec.get("tools") if isinstance(rec.get("tools"), list) else []
    text = "\n".join([name, str(rec.get("description") or ""), repo_url, str(rec.get("readme") or "")])
    scan = detect_capabilities(text, tools)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    audit_id = "rad_" + evidence_hash({"ns": namespace, "slug": tool_slug})[:24]
    payload = {
        "id": audit_id,
        "source": source,
        "namespace": namespace,
        "tool_slug": tool_slug,
        "canonical_name": canonical,
        "display_name": name,
        "author": str(rec.get("author") or "")[:120],
        "repo_url": repo_url,
        "homepage_url": str(rec.get("homepage_url") or "")[:500],
        "registry_url": str(rec.get("registry_url") or "")[:500],
        "description": str(rec.get("description") or "")[:1000],
        "capabilities_json": json.dumps(scan["capabilities"], ensure_ascii=True),
        "has_destructive_capabilities": 1 if scan["has_destructive_capabilities"] else 0,
        "has_hitl_protection": 1 if scan["has_hitl_protection"] else 0,
        "protection_evidence_json": json.dumps({"destructive_hits": scan["destructive_hits"], "hitl_hits": scan["hitl_hits"]}, ensure_ascii=True),
        "security_score": int(scan["security_score"]),
        "status": str(scan["status"]),
        "status_reason": str(scan["status_reason"]),
        "audit_hash": evidence_hash({"canonical": canonical, "status": scan["status"], "score": scan["security_score"], "destructive": scan["destructive_hits"], "hitl": scan["hitl_hits"]}),
        "claim_status": "unclaimed",
        "claimed_by_user_id": "",
        "claimed_by_label": "",
        "claimed_at": None,
        "last_scanned_at": now,
        "created_at": now,
        "updated_at": now,
    }
    existing = conn.execute("SELECT id, claim_status, claimed_by_user_id, claimed_by_label, claimed_at, created_at FROM grant_tool_audits WHERE namespace=? AND tool_slug=?", (namespace, tool_slug)).fetchone()
    if existing:
        payload["id"] = str(existing["id"])
        payload["created_at"] = str(existing["created_at"] or now)
        payload["claim_status"] = str(existing["claim_status"] or "unclaimed")
        payload["claimed_by_user_id"] = str(existing["claimed_by_user_id"] or "")
        payload["claimed_by_label"] = str(existing["claimed_by_label"] or "")
        payload["claimed_at"] = existing["claimed_at"]
        conn.execute(
            """UPDATE grant_tool_audits SET source=?, canonical_name=?, display_name=?, author=?, repo_url=?, homepage_url=?, registry_url=?, description=?, capabilities_json=?, has_destructive_capabilities=?, has_hitl_protection=?, protection_evidence_json=?, security_score=?, status=?, status_reason=?, audit_hash=?, claim_status=?, claimed_by_user_id=?, claimed_by_label=?, claimed_at=?, last_scanned_at=?, updated_at=? WHERE id=?""",
            (payload["source"], payload["canonical_name"], payload["display_name"], payload["author"], payload["repo_url"], payload["homepage_url"], payload["registry_url"], payload["description"], payload["capabilities_json"], payload["has_destructive_capabilities"], payload["has_hitl_protection"], payload["protection_evidence_json"], payload["security_score"], payload["status"], payload["status_reason"], payload["audit_hash"], payload["claim_status"], payload["claimed_by_user_id"], payload["claimed_by_label"], payload["claimed_at"], payload["last_scanned_at"], payload["updated_at"], payload["id"]),
        )
    else:
        conn.execute(
            """INSERT INTO grant_tool_audits (id,source,namespace,tool_slug,canonical_name,display_name,author,repo_url,homepage_url,registry_url,description,capabilities_json,has_destructive_capabilities,has_hitl_protection,protection_evidence_json,security_score,status,status_reason,audit_hash,claim_status,claimed_by_user_id,claimed_by_label,claimed_at,last_scanned_at,created_at,updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (payload["id"], payload["source"], payload["namespace"], payload["tool_slug"], payload["canonical_name"], payload["display_name"], payload["author"], payload["repo_url"], payload["homepage_url"], payload["registry_url"], payload["description"], payload["capabilities_json"], payload["has_destructive_capabilities"], payload["has_hitl_protection"], payload["protection_evidence_json"], payload["security_score"], payload["status"], payload["status_reason"], payload["audit_hash"], payload["claim_status"], payload["claimed_by_user_id"], payload["claimed_by_label"], payload["claimed_at"], payload["last_scanned_at"], payload["created_at"], payload["updated_at"]),
        )
