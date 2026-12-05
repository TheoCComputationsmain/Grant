"""Native Mira execution for Grant.

Mira is a small, auditable background agent that lives inside Grant. It never
runs as a daemon and never guesses: every task is persisted, every run is
bounded, and any timeout, malformed result, rate limit, or breaker trip becomes
a visible ``Safe-Hold Paused`` task instead of a crash or a retry loop.

This module is storage and execution only. The HTTP layer in :mod:`main` injects
the Grant checkpoint callbacks so sensitive actions still route through
``POST /v1/approvals`` and ``POST /v1/rewind/preview``.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import db as dbmod

# Task lifecycle. The UI maps these to calm, human labels.
STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_PAUSED_CHECKPOINT = "paused_checkpoint"
STATUS_COMPLETED = "completed"
STATUS_SAFE_HOLD = "paused_safe_hold"
STATUS_CANCELED = "canceled"

STATUS_LABELS: dict[str, str] = {
    STATUS_QUEUED: "Queued",
    STATUS_RUNNING: "Running",
    STATUS_PAUSED_CHECKPOINT: "Paused at Grant Checkpoint",
    STATUS_COMPLETED: "Completed",
    STATUS_SAFE_HOLD: "Safe-Hold Paused",
    STATUS_CANCELED: "Canceled",
}
ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RUNNING, STATUS_PAUSED_CHECKPOINT)
MAX_CLAIM = 25
TASK_TIMEOUT_SECONDS = 1.4
BREAKER_THRESHOLD = 5
BREAKER_COOLDOWN_SECONDS = 60


class MiraError(ValueError):
    """A task payload is invalid and safe to show to a person."""

    def __init__(self, message: str, code: str = "invalid_task") -> None:
        super().__init__(message)
        self.code = code


class MiraTimeout(Exception):
    """A bounded probe exceeded its deadline."""


class MiraRateLimited(Exception):
    """The upstream asked us to slow down."""


class MiraCircuitOpen(Exception):
    """The template breaker is open after repeated failures."""


class MiraMalformed(Exception):
    """The probe returned something we cannot safely interpret."""


TASK_TEMPLATES: dict[str, dict[str, Any]] = {
    "price_watch": {
        "id": "price_watch",
        "title": "Watch a price",
        "chip": "Watch price/ticket drops while I'm offline",
        "tagline": "Checks a page quietly and only surfaces a real change.",
        "sensitive": False,
        "starter": True,
        "example": "Watch the price of a concert ticket and tell me when it drops.",
    },
    "approval_digest": {
        "id": "approval_digest",
        "title": "Summarize my approvals",
        "chip": "Summarize today's approvals",
        "tagline": "Reads today's Grant activity and writes one calm summary.",
        "sensitive": False,
        "starter": False,
        "example": "Summarize what my agents needed approval for today.",
    },
    "bills": {
        "id": "bills",
        "title": "Monitor bills & deadlines",
        "chip": "Monitor daily bills & deadlines",
        "tagline": "Checks recurring bills and deadlines, then reports only what is due.",
        "sensitive": False,
        "starter": True,
        "example": "Monitor my daily bills and deadlines and tell me if anything is due.",
    },
    "auto_reply": {
        "id": "auto_reply",
        "title": "Draft a reply",
        "chip": "Draft & queue follow-up replies",
        "tagline": "Prepares an outbound reply, then pauses at a Grant checkpoint.",
        "sensitive": True,
        "starter": True,
        "example": "Draft a reply to the customer asking about their refund.",
    },
    "research": {
        "id": "research",
        "title": "Research a vendor",
        "chip": "Run a Grant-protected research task",
        "tagline": "Gathers external context, then pauses before anything is sent.",
        "sensitive": True,
        "starter": True,
        "example": "Research this vendor and check whether they are legitimate.",
    },
}
STARTER_CHIPS = tuple(
    TASK_TEMPLATES[key] for key in ("price_watch", "auto_reply", "bills", "research")
)

_BREAKERS: dict[str, dict[str, float]] = {}
_BREAKER_LOCK = threading.Lock()


def iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def status_label(status: str) -> str:
    return STATUS_LABELS.get(str(status or ""), "Queued")


def classify_prompt(prompt: str) -> str:
    """Pick a safe starter template from free text. Never guesses an action."""
    text = str(prompt or "").strip().lower()
    if any(word in text for word in ("reply", "email", "send", "message", "respond")):
        return "auto_reply"
    if any(word in text for word in ("research", "vendor", "competitor", "background check")):
        return "research"
    if any(word in text for word in ("bill", "invoice", "deadline", "due date", "renewal")):
        return "bills"
    if any(word in text for word in ("price", "watch", "drop", "ticket", "monitor")):
        return "price_watch"
    return "approval_digest"


def create_task(
    org_id: str,
    prompt: str,
    *,
    template: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Persist one bounded Mira task and return its public shape."""
    owner = str(org_id or "").strip()[:120]
    if not owner:
        raise MiraError("A workspace is required.")
    text = str(prompt or "").strip()
    if not text:
        raise MiraError("Ask Mira something first.")
    if len(text) > 500:
        text = text[:500]
    template_id = str(template or "").strip().lower() or classify_prompt(text)
    if template_id not in TASK_TEMPLATES:
        raise MiraError("That Mira starter is not available.")
    created = now or datetime.now(timezone.utc)
    task_id = "mira_" + uuid.uuid4().hex[:14]
    due = iso(created)
    with dbmod.transaction() as conn:
        conn.execute(
            "INSERT INTO grant_mira_tasks (id, org_id, template, title, status, summary, params_json, "
            "result_summary, error_code, request_id, rewind_receipt_id, attempts, due_at, "
            "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, '', '', '', '', 0, ?, ?, ?)",
            (
                task_id,
                owner,
                template_id,
                text,
                STATUS_QUEUED,
                TASK_TEMPLATES[template_id]["tagline"],
                json.dumps({"prompt": text}, separators=(",", ":")),
                due,
                due,
                due,
            ),
        )
        conn.execute(
            "INSERT INTO grant_mira_task_runs (id, task_id, org_id, status, detail, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (f"{task_id}:created", task_id, owner, STATUS_QUEUED, "Task queued.", due),
        )
    return get_task(task_id) or {}


def get_task(task_id: str) -> dict[str, Any] | None:
    with dbmod.transaction() as conn:
        row = conn.execute("SELECT * FROM grant_mira_tasks WHERE id = ?", (str(task_id)[:80],)).fetchone()
    return _public_task(row) if row else None


def _public_task(row: Any) -> dict[str, Any]:
    row = dict(row)
    status = str(row.get("status") or STATUS_QUEUED)
    return {
        "id": str(row.get("id") or ""),
        "org_id": str(row.get("org_id") or ""),
        "template": str(row.get("template") or ""),
        "template_title": str(TASK_TEMPLATES.get(str(row.get("template")), {}).get("title") or "Mira task"),
        "title": str(row.get("title") or ""),
        "status": status,
        "status_label": status_label(status),
        "summary": str(row.get("summary") or ""),
        "result": str(row.get("result_summary") or ""),
        "error_code": str(row.get("error_code") or ""),
        "request_id": str(row.get("request_id") or ""),
        "rewind_receipt_id": str(row.get("rewind_receipt_id") or ""),
        "attempts": int(row.get("attempts") or 0),
        "due_at": str(row.get("due_at") or ""),
        "created_at": str(row.get("created_at") or ""),
        "updated_at": str(row.get("updated_at") or ""),
    }


def list_activity(org_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
    owner = str(org_id or "").strip()[:120]
    if not owner:
        return []
    with dbmod.transaction() as conn:
        rows = conn.execute(
            "SELECT * FROM grant_mira_tasks WHERE org_id = ? ORDER BY created_at DESC LIMIT ?",
            (owner, max(1, min(100, int(limit)))),
        ).fetchall()
    return [_public_task(row) for row in rows]


def active_count(org_id: str) -> int:
    owner = str(org_id or "").strip()[:120]
    if not owner:
        return 0
    with dbmod.transaction() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS total FROM grant_mira_tasks WHERE org_id = ? "
            "AND status IN ('queued', 'running', 'paused_checkpoint')",
            (owner,),
        ).fetchone()
    return int((dict(row) if row else {}).get("total") or 0)


def _breaker_state(template: str, *, now: float) -> bool:
    """Return True when the breaker is open and the task must safe-hold."""
    with _BREAKER_LOCK:
        entry = _BREAKERS.get(template)
        if not entry:
            return False
        if float(entry.get("open_until") or 0) > now:
            return True
        if float(entry.get("open_until") or 0):
            _BREAKERS.pop(template, None)
    return False


def _breaker_record(template: str, *, ok: bool, now: float) -> None:
    with _BREAKER_LOCK:
        if ok:
            _BREAKERS.pop(template, None)
            return
        entry = _BREAKERS.setdefault(template, {"failures": 0, "open_until": 0})
        entry["failures"] = float(entry.get("failures") or 0) + 1
        if entry["failures"] >= BREAKER_THRESHOLD:
            entry["open_until"] = now + BREAKER_COOLDOWN_SECONDS


def _reset_breakers() -> None:
    """Test hook: clear in-process circuit breakers."""
    with _BREAKER_LOCK:
        _BREAKERS.clear()


def _call_with_timeout(fn: Callable[[dict[str, Any]], Any], task: dict[str, Any], timeout: float) -> Any:
    box: dict[str, Any] = {}

    def runner() -> None:
        try:
            box["value"] = fn(task)
        except BaseException as exc:  # noqa: BLE001 - surfaced to the caller
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise MiraTimeout("Mira probe timed out.")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _external_probe(task: dict[str, Any]) -> str:
    """Deterministic, side-effect-free probe.

    Upside-down on purpose: tests monkeypatch this to simulate a timeout, a
    malformed payload, or a rate limit without any network access.
    """
    prompt = str(task.get("title") or "").strip()
    return f"Mira checked: {prompt or 'your task'} — no change worth waking you for."


def _validate_result(result: Any) -> str:
    if isinstance(result, str):
        text = result.strip()
        if not text:
            raise MiraMalformed("Mira returned an empty result.")
        return text[:500]
    if isinstance(result, dict):
        summary = str(result.get("summary") or "").strip()
        if not summary:
            raise MiraMalformed("Mira returned a malformed result.")
        return summary[:500]
    raise MiraMalformed("Mira returned a malformed result.")


def _due_tasks(limit: int, now: datetime) -> list[dict[str, Any]]:
    stamp = iso(now)
    bounded = max(1, min(MAX_CLAIM, int(limit)))
    try:
        with dbmod.transaction() as conn:
            if dbmod.postgres_enabled():
                rows = conn.execute(
                    "SELECT * FROM grant_mira_tasks WHERE status = 'queued' AND due_at <= ? "
                    "ORDER BY due_at LIMIT ? FOR UPDATE SKIP LOCKED",
                    (stamp, bounded),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM grant_mira_tasks WHERE status = 'queued' AND due_at <= ? "
                    "ORDER BY due_at LIMIT ?",
                    (stamp, bounded),
                ).fetchall()
            claimed = [dict(row) for row in rows]
            for task in claimed:
                conn.execute(
                    "UPDATE grant_mira_tasks SET status = ?, attempts = attempts + 1, updated_at = ? "
                    "WHERE id = ? AND status = ?",
                    (STATUS_RUNNING, stamp, task["id"], STATUS_QUEUED),
                )
                conn.execute(
                    "INSERT INTO grant_mira_task_runs (id, task_id, org_id, status, detail, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        f"{task['id']}:running:{int(time.time() * 1000)}",
                        task["id"],
                        task["org_id"],
                        STATUS_RUNNING,
                        "Claimed by the bounded Mira tick.",
                        stamp,
                    ),
                )
        return claimed
    except Exception:
        # A claim failure must surface as an empty batch, never a crash loop.
        return []


def _finish(
    task_id: str,
    status: str,
    *,
    result: str = "",
    error_code: str = "",
    request_id: str = "",
    rewind_receipt_id: str = "",
) -> None:
    with dbmod.transaction() as conn:
        conn.execute(
            "UPDATE grant_mira_tasks SET status = ?, result_summary = ?, error_code = ?, "
            "request_id = ?, rewind_receipt_id = ?, updated_at = ? WHERE id = ?",
            (
                status,
                str(result or "")[:500],
                str(error_code or "")[:60],
                str(request_id or "")[:120],
                str(rewind_receipt_id or "")[:120],
                iso(),
                task_id,
            ),
        )
        conn.execute(
            "INSERT INTO grant_mira_task_runs (id, task_id, org_id, status, detail, created_at) "
            "SELECT ?, id, org_id, ?, ?, ? FROM grant_mira_tasks WHERE id = ?",
            (
                f"{task_id}:{status}:{int(time.time() * 1000)}",
                status,
                str(error_code or result or status_label(status))[:200],
                iso(),
                task_id,
            ),
        )


Checkpoint = Callable[[dict[str, Any]], dict[str, str] | None]


def run_task(
    task: dict[str, Any],
    *,
    checkpoint: Checkpoint | None = None,
    probe: Callable[[dict[str, Any]], Any] | None = None,
) -> str:
    """Run one claimed task with strict bounds. Returns the final status."""
    template = str(task.get("template") or "")
    spec = TASK_TEMPLATES.get(template) or {}
    task_id = str(task.get("id") or "")
    if not task_id:
        return STATUS_SAFE_HOLD
    now = time.time()
    if _breaker_state(template, now=now):
        _finish(task_id, STATUS_SAFE_HOLD, error_code="circuit_open")
        return STATUS_SAFE_HOLD
    if spec.get("sensitive"):
        if checkpoint is None:
            _finish(task_id, STATUS_SAFE_HOLD, error_code="checkpoint_unavailable")
            return STATUS_SAFE_HOLD
        try:
            approval = checkpoint(task)
        except Exception:
            _finish(task_id, STATUS_SAFE_HOLD, error_code="checkpoint_failed")
            return STATUS_SAFE_HOLD
        if not approval:
            _finish(task_id, STATUS_SAFE_HOLD, error_code="checkpoint_rejected")
            return STATUS_SAFE_HOLD
        _finish(
            task_id,
            STATUS_PAUSED_CHECKPOINT,
            result="Waiting for a human decision at the Grant checkpoint.",
            request_id=str(approval.get("request_id") or ""),
            rewind_receipt_id=str(approval.get("rewind_receipt_id") or ""),
        )
        return STATUS_PAUSED_CHECKPOINT
    try:
        raw = _call_with_timeout(probe or _external_probe, task, TASK_TIMEOUT_SECONDS)
        result = _validate_result(raw)
    except MiraTimeout:
        _breaker_record(template, ok=False, now=now)
        _finish(task_id, STATUS_SAFE_HOLD, error_code="timeout")
        return STATUS_SAFE_HOLD
    except MiraRateLimited:
        _breaker_record(template, ok=False, now=now)
        _finish(task_id, STATUS_SAFE_HOLD, error_code="rate_limited")
        return STATUS_SAFE_HOLD
    except MiraMalformed:
        _breaker_record(template, ok=False, now=now)
        _finish(task_id, STATUS_SAFE_HOLD, error_code="malformed_result")
        return STATUS_SAFE_HOLD
    except MiraCircuitOpen:
        _finish(task_id, STATUS_SAFE_HOLD, error_code="circuit_open")
        return STATUS_SAFE_HOLD
    except Exception as exc:  # noqa: BLE001 - unknown failures must not crash
        code = "network_error"
        if "rate" in type(exc).__name__.lower():
            code = "rate_limited"
        _breaker_record(template, ok=False, now=now)
        _finish(task_id, STATUS_SAFE_HOLD, error_code=code)
        return STATUS_SAFE_HOLD
    _breaker_record(template, ok=True, now=now)
    _finish(task_id, STATUS_COMPLETED, result=result)
    return STATUS_COMPLETED


def tick(
    *,
    limit: int = MAX_CLAIM,
    checkpoint: Checkpoint | None = None,
    probe: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, int]:
    """Claim and run one bounded batch. Safe to call from a cron endpoint."""
    tasks = _due_tasks(limit, datetime.now(timezone.utc))
    counts = {STATUS_COMPLETED: 0, STATUS_PAUSED_CHECKPOINT: 0, STATUS_SAFE_HOLD: 0}
    for task in tasks:
        status = run_task(task, checkpoint=checkpoint, probe=probe)
        counts[status] = counts.get(status, 0) + 1
    return {"claimed": len(tasks), **counts}


def status_legend() -> list[dict[str, str]]:
    """Stable order for the UI so every state is always explained."""
    order = (
        STATUS_QUEUED,
        STATUS_RUNNING,
        STATUS_PAUSED_CHECKPOINT,
        STATUS_COMPLETED,
        STATUS_SAFE_HOLD,
    )
    return [{"status": key, "label": STATUS_LABELS[key]} for key in order]


def due_in_seconds(value: str, *, now: datetime | None = None) -> int:
    stamp = _parse(value)
    if not stamp:
        return 0
    current = now or datetime.now(timezone.utc)
    return max(0, int((stamp - current).total_seconds()))


def schedule_next(task: dict[str, Any], minutes: int = 60) -> None:
    """Re-queue a completed recurring task without an unbounded loop."""
    task_id = str(task.get("id") or "")
    if not task_id:
        return
    next_due = iso(datetime.now(timezone.utc) + timedelta(minutes=max(5, int(minutes))))
    with dbmod.transaction() as conn:
        conn.execute(
            "UPDATE grant_mira_tasks SET status = ?, due_at = ?, updated_at = ? WHERE id = ?",
            (STATUS_QUEUED, next_due, iso(), task_id),
        )
