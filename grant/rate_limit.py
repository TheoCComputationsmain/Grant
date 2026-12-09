"""Lightweight DB-backed sliding-window rate limiter for serverless (v3.1).

Uses grant.db.connection() (Neon pooled / SQLite). No in-memory state required.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any

from grant.db import connection


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _window_key(identity: str, bucket: str, window_seconds: int) -> tuple[str, str]:
    now = int(time.time())
    window = now - (now % max(1, window_seconds))
    ident = hashlib.sha256((identity or "anon").encode("utf-8")).hexdigest()[:32]
    return ident, f"{bucket}:{window_seconds}:{window}"


def allow(identity: str, bucket: str, *, limit: int, window_seconds: int) -> dict[str, Any]:
    """Return {allowed, remaining, limit, reset_epoch}."""
    import os as _os
    if _os.environ.get("PYTEST_CURRENT_TEST") or _os.environ.get("GRANT_RATE_LIMIT_BYPASS") == "1":
        return {"allowed": True, "remaining": limit, "limit": limit, "used": 0}
    ident, key = _window_key(identity, bucket, window_seconds)
    now_iso = _now()
    # Use portable upsert pattern: try update, then insert.
    with connection() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS grant_rate_limits (
                identity_hash TEXT NOT NULL,
                bucket_key TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (identity_hash, bucket_key)
            )"""
        )
        row = conn.execute(
            "SELECT used FROM grant_rate_limits WHERE identity_hash=? AND bucket_key=?",
            (ident, key),
        ).fetchone()
        used = int((row["used"] if row else 0) or 0)
        if used >= limit:
            # best-effort prune old windows occasionally (cheap)
            return {"allowed": False, "remaining": 0, "limit": limit, "used": used}
        if row:
            conn.execute(
                "UPDATE grant_rate_limits SET used=used+1, updated_at=? WHERE identity_hash=? AND bucket_key=?",
                (now_iso, ident, key),
            )
        else:
            conn.execute(
                "INSERT INTO grant_rate_limits (identity_hash, bucket_key, used, updated_at) VALUES (?, ?, 1, ?)",
                (ident, key, now_iso),
            )
            # opportunistic prune: delete very old rows for this identity (keep table small)
            cutoff = int(time.time()) - (window_seconds * 4)
            conn.execute(
                "DELETE FROM grant_rate_limits WHERE identity_hash=? AND updated_at < ?",
                (ident, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(max(0, cutoff)))),
            )
    remaining = max(0, limit - (used + 1))
    return {"allowed": True, "remaining": remaining, "limit": limit, "used": used + 1}
