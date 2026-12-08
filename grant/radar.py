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
