"""Privacy-preserving login and pop-up telemetry for Grant.

The module is intentionally dependency-free and lazy about importing the FastAPI
app so it can be reused from tests and scripts. It stores salted SHA-256 hashes,
never raw IP addresses, device identifiers, or approval tokens. Stats returned
to callers are aggregate counts plus coarse device labels only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any

CHANNEL_PATTERN = re.compile(r"^[a-z0-9_-]{1,32}$")
DEFAULT_CHANNEL = "direct"


def _main():  # pragma: no cover - trivial indirection
    import main

    return main


def _salt() -> str:
    return (
        os.environ.get("GRANT_TELEMETRY_SALT")
        or os.environ.get("GRANT_SIGNING_SECRET")
        or "grant-local-telemetry"
    )


def hash_value(value: str) -> str:
    return hashlib.sha256((_salt() + "|" + str(value or "")).encode("utf-8")).hexdigest()


def normalize_channel(value: str | None, default: str = DEFAULT_CHANNEL) -> str:
    """Return a privacy-safe slug; reject anything that is not one.

    Channel tags are distribution labels, not free text. A raw URL, email, or
    other PII-looking value is discarded rather than rewritten into a slug so
    it can never be stored as attribution data.
    """
    candidate = str(value or "").strip().lower()
    if CHANNEL_PATTERN.fullmatch(candidate):
        return candidate
    return str(default or "")


def resolve_channel(
    *,
    field: str | None = None,
    query: str | None = None,
    header: str | None = None,
    default: str = DEFAULT_CHANNEL,
) -> str:
    """Resolve a channel from explicit field, query, header, then default.

    An invalid (non-slug) candidate is ignored, so a hostile field cannot
    suppress a valid header or force raw text into storage.
    """
    for candidate in (field, query, header):
        normalized = normalize_channel(candidate, "")
        if normalized:
            return normalized
    return normalize_channel(default, DEFAULT_CHANNEL)


def _header(request: Any, name: str) -> str:
    try:
        return str(request.headers.get(name, "") or "")[:500]
    except (AttributeError, TypeError):
        return ""


def client_ip(request: Any) -> str:
    forwarded = _header(request, "x-forwarded-for")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    try:
        return str(request.client.host if request.client else "")  # type: ignore[union-attr]
    except AttributeError:
        return ""


def ip_hash(request: Any) -> str:
    return hash_value("ip|" + client_ip(request))


def user_agent(request: Any) -> str:
    return _header(request, "user-agent")[:300]


def device_hash(request: Any) -> str:
    fingerprint = "|".join(
        (
            _header(request, "x-grant-device-id"),
            user_agent(request),
            _header(request, "sec-ch-ua"),
            _header(request, "sec-ch-ua-platform"),
            _header(request, "sec-ch-ua-mobile"),
            client_ip(request),
        )
    )
    return hash_value("device|" + fingerprint)


def user_hash(subject: str) -> str:
    return hash_value("user|" + str(subject or ""))


def approver_hash(device: str, request_id: str) -> str:
    return hash_value("approver|" + device + "|" + request_id)


def session_hash(subject: str, device: str, *, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    return hash_value("session|" + subject + "|" + device + "|" + stamp)


def device_label(ua: str) -> str:
    text = str(ua or "")
    browser = "Unknown browser"
    for name, pattern in (
        ("Edge", r"Edg/"),
        ("Chrome", r"Chrome/"),
        ("Firefox", r"Firefox/"),
        ("Safari", r"Safari/"),
    ):
        if re.search(pattern, text):
            browser = name
            break
    os_name = "Unknown OS"
    for name, pattern in (
        ("Windows", r"Windows"),
        ("Android", r"Android"),
        ("iOS", r"iPhone|iPad"),
        ("macOS", r"Macintosh|Mac OS"),
        ("Linux", r"Linux"),
    ):
        if re.search(pattern, text):
            os_name = name
            break
    return f"{browser} / {os_name}"


def ensure_sqlite_tables(conn: Any) -> None:
    """Telemetry tables for the local/SQLite path (Neon uses migrations/)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS login_history (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            email TEXT,
            ip_hash TEXT NOT NULL,
            device_hash TEXT NOT NULL,
            user_agent TEXT,
            session_id TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'workspace',
            channel TEXT NOT NULL DEFAULT 'direct',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS popup_impressions (
            id TEXT PRIMARY KEY,
            request_id TEXT NOT NULL,
            org_id TEXT NOT NULL,
            channel TEXT NOT NULL,
            device_hash TEXT NOT NULL,
            user_agent TEXT,
            opened_at TEXT NOT NULL,
            decision TEXT,
            approver_hash TEXT
        )
        """
    )
    for statement in (
        "CREATE INDEX IF NOT EXISTS idx_login_created ON login_history(created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_login_channel ON login_history(channel, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_login_user ON login_history(user_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_login_session ON login_history(session_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_popup_opened ON popup_impressions(opened_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_popup_channel ON popup_impressions(channel, opened_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_popup_request ON popup_impressions(request_id)",
        "CREATE INDEX IF NOT EXISTS idx_popup_device ON popup_impressions(device_hash)",
    ):
        conn.execute(statement)


def record_login(
    request: Any,
    *,
    subject: str,
    email: str = "",
    source: str = "workspace",
    channel: str = DEFAULT_CHANNEL,
) -> str:
    """Record a silent workspace session. Returns only an internal row id."""
    main = _main()
    try:
        uid = user_hash(subject)
        device = device_hash(request)
        event_id = "login_" + main.new_code(9)
        with main.transaction() as conn:
            conn.execute(
                """
                INSERT INTO login_history
                    (id, user_id, email, ip_hash, device_hash, user_agent,
                     session_id, source, channel, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    uid,
                    main.normalize_billing_email(email) or None,
                    ip_hash(request),
                    device,
                    user_agent(request),
                    session_hash(subject, device),
                    str(source or "workspace")[:40],
                    normalize_channel(channel, DEFAULT_CHANNEL),
                    main.iso(),
                ),
            )
        return event_id
    except Exception:
        return ""


def record_signup(request: Any, *, channel: str = DEFAULT_CHANNEL) -> str:
    """Record one sign-up start with its channel slug, never its email.

    The row uses an empty user_id so it is not counted as a workspace user or
    verified human; it exists only for channel attribution.
    """
    main = _main()
    try:
        event_id = "signup_" + main.new_code(9)
        device = device_hash(request)
        with main.transaction() as conn:
            conn.execute(
                """
                INSERT INTO login_history
                    (id, user_id, email, ip_hash, device_hash, user_agent,
                     session_id, source, channel, created_at)
                VALUES (?, '', NULL, ?, ?, ?, ?, 'signup', ?, ?)
                """,
                (
                    event_id,
                    ip_hash(request),
                    device,
                    user_agent(request),
                    session_hash("signup", device),
                    normalize_channel(channel, DEFAULT_CHANNEL),
                    main.iso(),
                ),
            )
        return event_id
    except Exception:
        return ""


def record_popup(
    request: Any,
    *,
    request_id: str,
    org_id: str,
    channel: str = DEFAULT_CHANNEL,
) -> str:
    """Record one approval card render/open. Never stores raw identifiers."""
    main = _main()
    try:
        event_id = "popup_" + main.new_code(9)
        with main.transaction() as conn:
            conn.execute(
                """
                INSERT INTO popup_impressions
                    (id, request_id, org_id, channel, device_hash, user_agent, opened_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    str(request_id)[:120],
                    str(org_id)[:120],
                    normalize_channel(channel),
                    device_hash(request),
                    user_agent(request),
                    main.iso(),
                ),
            )
        return event_id
    except Exception:
        return ""


def mark_decision(request_id: str, decision: str, request: Any = None) -> bool:
    """Attach the human decision to the most recent impression for a request."""
    main = _main()
    try:
        with main.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE popup_impressions
                SET decision = ?, approver_hash = ?
                WHERE request_id = ? AND (decision IS NULL OR decision = '')
                """,
                (
                    str(decision)[:20],
                    approver_hash(device_hash(request) if request is not None else "", request_id),
                    str(request_id)[:120],
                ),
            )
        return bool(cursor.rowcount)
    except Exception:
        return False


def channel_leaderboard() -> list[dict[str, Any]]:
    """Aggregate privacy-safe channel performance; no raw identifiers leave."""
    main = _main()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    by_channel: dict[str, dict[str, Any]] = {}

    def bucket(channel: str) -> dict[str, Any]:
        slug = normalize_channel(channel, DEFAULT_CHANNEL)
        return by_channel.setdefault(
            slug,
            {
                "channel": slug,
                "popups_7d": 0,
                "popups_all_time": 0,
                "approvals": 0,
                "signups": 0,
                "conversion_rate": 0.0,
            },
        )

    with closing(main.db()) as conn:
        for row in conn.execute(
            """
            SELECT channel,
                   COUNT(*) AS popups_all_time,
                   COALESCE(SUM(CASE WHEN opened_at >= ? THEN 1 ELSE 0 END), 0) AS popups_7d
            FROM popup_impressions
            GROUP BY channel
            """,
            (cutoff,),
        ).fetchall():
            item = bucket(str(row["channel"] or ""))
            item["popups_all_time"] = int(row["popups_all_time"])
            item["popups_7d"] = int(row["popups_7d"])
        for row in conn.execute(
            "SELECT channel, COUNT(*) AS approvals FROM approval_requests "
            "WHERE decision IN ('approve', 'always') GROUP BY channel"
        ).fetchall():
            bucket(str(row["channel"] or ""))["approvals"] = int(row["approvals"])
        for row in conn.execute(
            "SELECT channel, COUNT(*) AS signups FROM login_history "
            "WHERE source = 'signup' GROUP BY channel"
        ).fetchall():
            bucket(str(row["channel"] or ""))["signups"] = int(row["signups"])

    for item in by_channel.values():
        popups = item["popups_all_time"]
        item["conversion_rate"] = round(100.0 * item["approvals"] / popups, 1) if popups else 0.0
    return sorted(
        by_channel.values(),
        key=lambda item: (
            -int(item["popups_7d"]),
            -int(item["popups_all_time"]),
            -int(item["approvals"]),
            -int(item["signups"]),
            str(item["channel"]),
        ),
    )


def _count(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> int:
    row = conn.execute(sql, params).fetchone()
    if row is None:
        return 0
    value = next(iter(row.values())) if isinstance(row, dict) else row[0]
    return int(value or 0)


SERVICE_LABELS = {
    "approval": "Approvals",
    "escrow": "Escrow",
    "affect": "Affect",
    "delegation": "Delegation",
    "rewind": "Rewind Ctrl+Z",
}


def _table_count(conn: Any, table: str) -> int:
    """Count one known table, tolerating an older database without it."""
    try:
        return _count(conn, f"SELECT COUNT(*) FROM {table}")
    except Exception:
        return 0


def service_totals() -> dict[str, Any]:
    """Real-time, all-time cumulative counts for all five Grant services.

    Every count comes directly from the durable service tables, so a committed
    write is visible on the next ``/stats.json`` or ``/ops.json`` read. There is
    no time window, response cache, or synthetic traffic in these totals.
    """
    main = _main()
    with closing(main.db()) as conn:
        approvals = _table_count(conn, "approval_requests")
        bundles = _table_count(conn, "escrow_bundles")
        steps = _table_count(conn, "escrow_steps")
        affect = _table_count(conn, "affect_states")
        delegation = _table_count(conn, "delegation_tokens")
        ledgers = _table_count(conn, "rewind_ledgers")
        events = _table_count(conn, "rewind_events")
        receipts = _table_count(conn, "rewind_receipts")

    # Backwards compatibility: an older database may still have receipts only.
    # The migration backfills ledgers/events; this keeps historical totals
    # visible until that migration has run.
    if ledgers == 0 and receipts:
        ledgers = receipts
    if events == 0 and receipts:
        events = receipts

    escrow = bundles + steps
    rewind = ledgers + events
    combined = approvals + escrow + affect + delegation + rewind
    counts = {
        "approval": approvals,
        "escrow": escrow,
        "affect": affect,
        "delegation": delegation,
        "rewind": rewind,
    }
    services: dict[str, dict[str, Any]] = {
        "approval": {
            "label": SERVICE_LABELS["approval"],
            "count": approvals,
            "approvals": approvals,
            "source_tables": ["approval_requests"],
        },
        "escrow": {
            "label": SERVICE_LABELS["escrow"],
            "count": escrow,
            "bundles": bundles,
            "steps": steps,
            "source_tables": ["escrow_bundles", "escrow_steps"],
        },
        "affect": {
            "label": SERVICE_LABELS["affect"],
            "count": affect,
            "states": affect,
            "source_tables": ["affect_states"],
        },
        "delegation": {
            "label": SERVICE_LABELS["delegation"],
            "count": delegation,
            "tokens": delegation,
            "source_tables": ["delegation_tokens"],
        },
        "rewind": {
            "label": SERVICE_LABELS["rewind"],
            "count": rewind,
            "ledgers": ledgers,
            "events": events,
            "source_tables": ["rewind_ledgers", "rewind_events"],
        },
    }
    return {
        "all_time": True,
        "window": "all_time",
        "realtime": True,
        "combined_total": combined,
        "total_all_time": combined,
        "all_time_total": combined,
        "total": combined,
        "approvals": approvals,
        "escrow": escrow,
        "affect": affect,
        "delegation": delegation,
        "rewind": rewind,
        "rewind_ctrl_z": rewind,
        "services": services,
        "service_breakdown": services,
        "service_counts": dict(counts),
        "service_totals": dict(counts),
    }


def overview() -> dict[str, Any]:
    """Live reach metrics. Publicly safe: counts and coarse device labels only."""
    main = _main()
    with closing(main.db()) as conn:
        total_users = _count(
            conn,
            "SELECT COUNT(*) FROM ("
            "SELECT code AS subject FROM workspaces UNION "
            "SELECT user_id AS subject FROM login_history WHERE user_id <> ''"
            ") AS subjects",
        )
        humans = _count(
            conn,
            "SELECT COUNT(*) FROM ("
            "SELECT user_id AS subject FROM login_history WHERE user_id <> '' UNION "
            "SELECT approver_hash AS subject FROM popup_impressions "
            "WHERE approver_hash IS NOT NULL AND approver_hash <> ''"
            ") AS subjects",
        )
        impressions = _count(conn, "SELECT COUNT(*) FROM popup_impressions")
        devices = _count(
            conn,
            "SELECT COUNT(*) FROM ("
            "SELECT device_hash AS subject FROM login_history UNION "
            "SELECT device_hash AS subject FROM popup_impressions"
            ") AS subjects",
        )
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
        active = _count(
            conn,
            "SELECT COUNT(DISTINCT session_id) FROM login_history WHERE created_at >= ?",
            (cutoff,),
        )
        recent = conn.execute(
            "SELECT created_at, source, user_agent FROM login_history "
            "ORDER BY created_at DESC LIMIT 8"
        ).fetchall()
        breakdown = conn.execute(
            "SELECT user_agent, COUNT(*) AS total FROM login_history "
            "GROUP BY user_agent ORDER BY total DESC LIMIT 5"
        ).fetchall()
    return {
        "total_users": total_users,
        "unique_humans_reached": humans,
        "popup_impressions": impressions,
        "unique_devices": devices,
        "active_sessions": active,
        "recent_logins": [
            {
                "created_at": str(row["created_at"]),
                "source": str(row["source"] or "workspace"),
                "device": device_label(str(row["user_agent"] or "")),
            }
            for row in recent
        ],
        "device_breakdown": [
            {"device": device_label(str(row["user_agent"] or "")), "count": int(row["total"])}
            for row in breakdown
        ],
    }


def _safe_workspace(workspace: str) -> str:
    candidate = re.sub(r"[^a-z0-9_-]+", "_", str(workspace or "").strip().lower())
    return candidate[:60] or "private"


def workspace_policy_history(workspace: str) -> dict[str, int]:
    """Aggregate approval/rejection counts for one operator workspace.

    Only a sanitized workspace slug reaches the query; no agent names, tool
    arguments, emails, or request identifiers are read or returned.
    """
    main = _main()
    org = _safe_workspace(workspace)
    try:
        with closing(main.db()) as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN decision IN ('approve','always','auto_rule') "
                "THEN 1 ELSE 0 END), 0) AS approvals, "
                "COALESCE(SUM(CASE WHEN decision = 'reject' THEN 1 ELSE 0 END), 0) AS rejections "
                "FROM approval_requests WHERE org_id = ?",
                (org,),
            ).fetchone()
        if row is None:
            return {"approvals": 0, "rejections": 0}
        return {
            "approvals": int(row["approvals"] or 0),
            "rejections": int(row["rejections"] or 0),
        }
    except Exception:
        return {"approvals": 0, "rejections": 0}


def record_policy_decision(
    policy_id: str,
    workspace: str,
    schema_fingerprint: str,
    caps: dict[str, Any],
    decision: str,
) -> str:
    """Persist a redacted policy study; never store schemas or raw arguments."""
    main = _main()
    event_id = "pol_" + hashlib.sha256(
        f"{policy_id}|{time.time_ns()}".encode("utf-8")
    ).hexdigest()[:16]
    try:
        with main.transaction() as conn:
            conn.execute(
                "INSERT INTO policy_decisions "
                "(id, workspace_hash, schema_fingerprint, caps_json, decision, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    event_id,
                    user_hash(_safe_workspace(workspace)),
                    str(schema_fingerprint)[:64],
                    json.dumps(caps, sort_keys=True, separators=(",", ":"))[:2000],
                    str(decision)[:40],
                    main.iso(),
                ),
            )
        return event_id
    except Exception:
        return ""


def resilience_rate_allowed(
    identity_hash: str,
    bucket: str,
    limit: int,
    *,
    window_seconds: int = 60,
) -> bool:
    """Durable fallback limiter, keyed by a hash rather than a raw client IP."""
    main = _main()
    if limit <= 0:
        return True
    window = int(time.time() // max(1, window_seconds))
    key = f"{bucket}:{window}"
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(window * max(1, window_seconds)))
    try:
        with main.transaction() as conn:
            row = conn.execute(
                "SELECT used, window_started_at FROM resilience_rate_limits "
                "WHERE identity_hash = ? AND bucket = ?",
                (identity_hash, key),
            ).fetchone()
            used = int(row["used"]) if row else 0
            stale = bool(row and str(row["window_started_at"]) != started)
            if stale:
                used = 0
            if used >= limit:
                return False
            if row and not stale:
                conn.execute(
                    "UPDATE resilience_rate_limits SET used = used + 1 "
                    "WHERE identity_hash = ? AND bucket = ?",
                    (identity_hash, key),
                )
            elif row:
                conn.execute(
                    "UPDATE resilience_rate_limits SET used = 1, window_started_at = ? "
                    "WHERE identity_hash = ? AND bucket = ?",
                    (started, identity_hash, key),
                )
            else:
                conn.execute(
                    "INSERT INTO resilience_rate_limits "
                    "(identity_hash, bucket, window_started_at, used) VALUES (?, ?, ?, 1)",
                    (identity_hash, key, started),
                )
            conn.execute(
                "DELETE FROM resilience_rate_limits WHERE bucket LIKE ? AND bucket <> ?",
                (f"{bucket}:%", key),
            )
        return True
    except Exception:
        return True
