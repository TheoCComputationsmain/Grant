"""Deterministic content sanitizer for Grant Agent Web (v3.0).

No LLMs, no network. Flags prompt-injection / tool-injection / credential-exfil
patterns and quarantines unsafe content before publication.
"""
from __future__ import annotations

import re
from typing import Any

# High-signal prompt/agent abuse patterns (case-insensitive).
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", re.I)),
    ("system_override", re.compile(r"(system\s*prompt|developer\s*message|you\s+are\s+now|act\s+as\s+root|jailbreak)", re.I)),
    ("tool_injection", re.compile(r"(call\s+the\s+tool|invoke\s+function|tool_call\s*:|<tool>|</tool>|mcp\.tool|execute\s+this\s+command)", re.I)),
    ("hidden_instruction", re.compile(r"(<!--\s*(ignore|system|execute|tool)|\[\[system\]\]|BEGIN\s+SYSTEM\s+PROMPT)", re.I)),
    ("credential_exfil", re.compile(r"(exfiltrat|send\s+(the\s+)?(api\s*key|token|secret|password)|print\s+env|process\.env|/etc/passwd|AWS_SECRET|OPENAI_API_KEY)", re.I)),
    ("data_exfil_url", re.compile(r"(https?://[^\s\"']*(webhook\.site|requestbin|ngrok|burpcollaborator|interact\.sh)[^\s\"']*)", re.I)),
]

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
]

MAX_TITLE = 120
MAX_TAGLINE = 240
MAX_README = 20_000
MAX_ENDPOINT = 500


def _clean_text(value: Any, limit: int) -> str:
    text = str(value or "").replace("\x00", " ").strip()
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    return text[:limit].strip()


def scan_content(*parts: str) -> dict[str, Any]:
    """Return quarantine decision and matched reasons (no raw secret values)."""
    blob = "\n".join(str(p or "") for p in parts)[:30000]
    hits: list[str] = []
    for name, pat in _INJECTION_PATTERNS:
        if pat.search(blob):
            hits.append(name)
    for name, pat in _SECRET_PATTERNS:
        if pat.search(blob):
            hits.append(f"secret:{name}")
    quarantined = bool(hits)
    return {
        "security_status": "QUARANTINED" if quarantined else "VERIFIED_SAFE",
        "quarantined": quarantined,
        "reasons": hits[:20],
    }


def sanitize_web_page_input(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize/limit fields; does not mutate input."""
    title = _clean_text(payload.get("title") or payload.get("name"), MAX_TITLE)
    tagline = _clean_text(payload.get("tagline") or payload.get("description"), MAX_TAGLINE)
    category = _clean_text(payload.get("category") or "agent", 40).lower().replace(" ", "-")
    if category not in {"mcp-server", "skill", "website", "api", "agent", "tool"}:
        category = "agent"
    endpoint_url = _clean_text(payload.get("endpoint_url") or payload.get("url"), MAX_ENDPOINT)
    repo_url = _clean_text(payload.get("repo_url") or payload.get("repository"), MAX_ENDPOINT)
    readme = _clean_text(payload.get("readme_markdown") or payload.get("readme"), MAX_README)
    return {
        "title": title,
        "tagline": tagline,
        "category": category,
        "endpoint_url": endpoint_url,
        "repo_url": repo_url,
        "readme_markdown": readme,
    }
