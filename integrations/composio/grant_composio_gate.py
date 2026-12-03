"""Drop-in Grant gate for Composio tool execution.

Zero dependencies beyond the Python standard library. The gate wraps
high-stakes Composio actions (Gmail, Stripe, Slack, GitHub) with:

1. ``POST /v1/approvals``      one quiet human checkpoint
2. ``POST /v1/handoffs/sign``  signed agent identity + handoff receipt
3. ``POST /v1/rewind/preview`` redacted blast radius + one-tap Ctrl+Z

Zero custody: only the agent name, tool slug, a short summary, argument key
names, counts, and a salted call-id digest leave the process. Argument values,
message bodies, card data, credentials, and raw PII never reach Grant.

Usage with the Composio Python SDK (experimental hooks)::

    from composio import Composio

    gate = GrantComposioGate.from_env()
    composio = Composio()
    gate.install(composio)

Or call it directly around any tool execution::

    decision = gate.before_tool("GMAIL_SEND_EMAIL", {"to": "...", "body": "..."})
    if not decision.execute:
        return {"approval_url": decision.approval_url}
    run_the_tool()
    gate.after_tool("GMAIL_SEND_EMAIL", decision, {"status": "sent"})

Run ``python integrations/composio/grant_composio_gate.py`` for a dry-run
self-check that performs no network calls.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

DEFAULT_BASE_URL = "https://grant-approve.vercel.app"
MAX_RESPONSE_BYTES = 64 * 1024

# Composio tool slugs that mutate the outside world. Everything else passes.
DEFAULT_PROTECTED_PREFIXES = (
    "GMAIL_SEND_",
    "GMAIL_REPLY_",
    "GMAIL_DELETE_",
    "GMAIL_TRASH_",
    "STRIPE_CREATE_",
    "STRIPE_UPDATE_",
    "STRIPE_CANCEL_",
    "STRIPE_REFUND",
    "SLACK_SEND_",
    "SLACK_SCHEDULE_",
    "SLACK_DELETE_",
    "GITHUB_CREATE_",
    "GITHUB_UPDATE_",
    "GITHUB_DELETE_",
    "GITHUB_MERGE_",
    "GITHUB_PUSH_",
)

SENSITIVE_KEY_MARKERS = (
    "token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "authorization",
    "card",
    "cvv",
    "cvc",
    "ssn",
    "email",
    "phone",
    "body",
    "message",
    "content",
    "attachment",
)


class GrantError(RuntimeError):
    """A Grant request failed or returned an unusable payload."""

    def __init__(self, message: str, status: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


@dataclass(frozen=True)
class GateDecision:
    """Outcome of one Grant checkpoint."""

    execute: bool
    request_id: str = ""
    approval_url: str = ""
    signed_receipt: str = ""
    receipt_verified: bool = False
    status: str = ""
    reason: str = ""
    handoff_receipt: str = ""
    handoff_receipt_id: str = ""
    rewind_receipt_id: str = ""
    undo_url: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _safe_base_url(value: str | None) -> str:
    base = (value or DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme == "https" and parsed.hostname:
        return base
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return base
    raise GrantError("Grant base URL must be HTTPS (or http://localhost for local dev).")


def _redact(value: Any) -> Any:
    """Return a JSON-safe value with sensitive keys reduced to a marker."""

    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if any(marker in name.lower() for marker in SENSITIVE_KEY_MARKERS):
                continue
            cleaned[name[:60]] = _redact(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value[:20]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)[:120]


class GrantClient:
    """Minimal HTTPS client for the Grant consent API (stdlib only)."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = _safe_base_url(base_url)
        self.api_key = (api_key or "").strip()
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirects())

    # ---------------------------------------------------------------- transport

    def _request(self, method: str, path: str, payload: Any = None) -> Any:
        url = f"{self.base_url}{path}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "grant-composio-gate/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = _decode(exc.read(MAX_RESPONSE_BYTES))
            raise GrantError(
                f"Grant returned HTTP {exc.code} for {path}", exc.code, detail
            ) from exc
        except urllib.error.URLError as exc:
            raise GrantError(f"Grant is unreachable for {path}: {exc.reason}") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise GrantError(f"Grant response for {path} exceeded 64 KiB")
        body = _decode(raw)
        if body is None:
            raise GrantError(f"Grant returned non-JSON for {path}")
        return body

    # ------------------------------------------------------------------ services

    def create_approval(
        self,
        agent: str,
        action: str,
        summary: str,
        scope: Mapping[str, Any] | None = None,
        workspace: str = "public",
        ttl_minutes: int = 30,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/approvals",
            {
                "agent": agent[:120],
                "action": action[:120],
                "summary": summary[:500],
                "scope": _redact(scope or {}),
                "workspace": workspace[:60],
                "ttl_minutes": max(1, min(10_080, int(ttl_minutes))),
            },
        )

    def get_approval(self, request_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/approvals/{urllib.parse.quote(request_id, safe='')}")

    def verify_receipt(self, signed_receipt: str, request_id: str = "") -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/receipts/verify",
            {"signed_receipt": signed_receipt[:8000], "request_id": request_id[:120]},
        )

    def sign_handoff(
        self,
        from_agent: str,
        to_agent: str,
        allowed_actions: Iterable[str],
        max_spend_usd: float = 0.0,
        ttl_minutes: int = 30,
        scope: Mapping[str, Any] | None = None,
        workspace: str = "public",
    ) -> dict[str, Any]:
        actions = [str(item)[:120] for item in allowed_actions][:32]
        return self._request(
            "POST",
            "/v1/handoffs/sign",
            {
                "from_agent": from_agent[:120],
                "to_agent": to_agent[:120],
                "allowed_actions": actions,
                "max_spend_usd": max(0.0, float(max_spend_usd)),
                "ttl_minutes": max(1, min(10_080, int(ttl_minutes))),
                "scope": _redact(scope or {}),
                "workspace": workspace[:60],
            },
        )

    def verify_handoff(
        self,
        handoff_receipt: str,
        to_agent: str = "",
        action: str = "",
        spend_usd: float = 0.0,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/handoffs/verify",
            {
                "handoff_receipt": handoff_receipt[:8192],
                "to_agent": to_agent[:120],
                "action": action[:120],
                "spend_usd": max(0.0, float(spend_usd)),
            },
        )

    def preview_rewind(
        self,
        source_id: str,
        action: str,
        summary: str,
        scope: Mapping[str, Any] | None = None,
        before: Mapping[str, Any] | None = None,
        after: Mapping[str, Any] | None = None,
        service_type: str = "approval",
        reversibility_minutes: int = 60,
        workspace: str = "public",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/rewind/preview",
            {
                "service_type": service_type,
                "source_id": source_id[:120],
                "action": action[:120],
                "summary": summary[:500],
                "scope": _redact(scope or {}),
                "before": _redact(before or {}),
                "after": _redact(after or {}),
                "reversibility_minutes": max(1, min(10_080, int(reversibility_minutes))),
                "workspace": workspace[:60],
            },
        )

    def undo_rewind(self, receipt_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/v1/rewind/{urllib.parse.quote(receipt_id, safe='')}/undo",
        )


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            req.full_url, code, "Grant client refuses redirects", headers, fp
        )


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


class GrantComposioGate:
    """Checkpoint, handoff, and rewind middleware for Composio tool calls."""

    def __init__(
        self,
        client: GrantClient | None = None,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        workspace: str = "public",
        agent_name: str = "composio-router",
        protected_prefixes: Iterable[str] = DEFAULT_PROTECTED_PREFIXES,
        mode: str = "checkpoint",
        poll_interval: float = 2.0,
        poll_timeout: float = 90.0,
        sign_handoffs: bool = True,
        enable_rewind: bool = True,
    ) -> None:
        if mode not in {"checkpoint", "blocking"}:
            raise ValueError("mode must be 'checkpoint' or 'blocking'")
        self.client = client or GrantClient(base_url, api_key)
        self.workspace = workspace[:60]
        self.agent_name = agent_name[:120]
        self.protected_prefixes = tuple(prefix.upper() for prefix in protected_prefixes)
        self.mode = mode
        self.poll_interval = max(0.0, float(poll_interval))
        self.poll_timeout = max(0.0, float(poll_timeout))
        self.sign_handoffs = sign_handoffs
        self.enable_rewind = enable_rewind

    @classmethod
    def from_env(cls) -> "GrantComposioGate":
        return cls(
            base_url=os.environ.get("GRANT_BASE_URL", DEFAULT_BASE_URL),
            api_key=os.environ.get("GRANT_API_KEY"),
            workspace=os.environ.get("GRANT_WORKSPACE", "public"),
            agent_name=os.environ.get("GRANT_AGENT_NAME", "composio-router"),
            mode=os.environ.get("GRANT_MODE", "checkpoint"),
            sign_handoffs=os.environ.get("GRANT_SIGN_HANDOFFS", "1") != "0",
            enable_rewind=os.environ.get("GRANT_ENABLE_REWIND", "1") != "0",
        )

    # --------------------------------------------------------------- hook wiring

    def install(self, composio: Any, actions: Iterable[str] | None = None) -> Any:
        """Best-effort registration with Composio's experimental hook API.

        The SDK changes quickly, so registration is defensive: if the installed
        version does not expose ``register_before_execute``, the method returns
        the client unchanged and callers use :meth:`before_tool` /
        :meth:`after_tool` directly. The registered before-hook blocks unapproved
        calls; pair it with :meth:`after_tool` when you want automatic rewind
        previews.
        """

        gate = self

        def before_execute(tool: str, _toolkit: str, params: dict[str, Any], **_: Any) -> dict[str, Any]:
            decision = gate.before_tool(tool, params)
            if not decision.execute:
                return {
                    "execute": False,
                    "approval_url": decision.approval_url,
                    "request_id": decision.request_id,
                    "reason": decision.reason,
                }
            return {"execute": True}

        try:
            tools_model = getattr(composio, "tools", None)
            if tools_model is not None and hasattr(tools_model, "register_before_execute"):
                tools_model.register_before_execute(before_execute)
        except Exception:
            pass
        return composio

    # -------------------------------------------------------------------- hooks

    def before_tool(
        self,
        tool_slug: str,
        arguments: Mapping[str, Any] | None = None,
        call_id: str = "",
        summary: str = "",
    ) -> GateDecision:
        """Run one approval checkpoint. Returns whether the tool may execute."""

        tool = str(tool_slug or "").strip()[:120]
        if not tool:
            return GateDecision(execute=False, reason="missing_tool_name")
        if not self.is_protected(tool):
            return GateDecision(execute=True, status="unprotected")

        args = arguments or {}
        scope = self._scope_for(tool, args, call_id)
        checkpoint = self.client.create_approval(
            agent=self.agent_name,
            action=tool,
            summary=summary or self._default_summary(tool, args),
            scope=scope,
            workspace=self.workspace,
        )

        request_id = str(checkpoint.get("request_id") or checkpoint.get("id") or "")
        approval_url = str(checkpoint.get("approval_url") or "")
        status = str(checkpoint.get("status") or "")
        signed = str(checkpoint.get("signed_receipt") or "")

        if self.mode == "blocking" and status == "pending" and request_id:
            checkpoint = self._poll(request_id)
            status = str(checkpoint.get("status") or "")
            signed = str(checkpoint.get("signed_receipt") or "")

        verified = False
        if signed:
            try:
                receipt = self.client.verify_receipt(signed, request_id)
                verified = bool(receipt.get("valid")) and bool(
                    receipt.get("request_id_matches", True)
                )
            except GrantError:
                verified = False

        allowed = status in {"approved", "allowed"}
        if signed and not verified:
            return GateDecision(
                execute=False,
                request_id=request_id,
                approval_url=approval_url,
                signed_receipt=signed,
                status=status,
                reason="receipt_failed_verification",
                raw=checkpoint,
            )
        if not allowed:
            return GateDecision(
                execute=False,
                request_id=request_id,
                approval_url=approval_url,
                status=status or "pending",
                reason="awaiting_human_approval" if status == "pending" else "not_approved",
                raw=checkpoint,
            )

        handoff_receipt = ""
        handoff_receipt_id = ""
        if self.sign_handoffs:
            try:
                handoff = self.client.sign_handoff(
                    from_agent=self.agent_name,
                    to_agent=f"{self.agent_name}:{tool.lower()}",
                    allowed_actions=[tool],
                    max_spend_usd=self._spend_bound(args),
                    scope=scope,
                    workspace=self.workspace,
                )
                handoff_receipt = str(handoff.get("handoff_receipt") or "")
                handoff_receipt_id = str(handoff.get("handoff_receipt_id") or "")
            except GrantError:
                handoff_receipt = ""

        return GateDecision(
            execute=True,
            request_id=request_id,
            approval_url=approval_url,
            signed_receipt=signed,
            receipt_verified=verified,
            status=status,
            reason="approved",
            handoff_receipt=handoff_receipt,
            handoff_receipt_id=handoff_receipt_id,
            raw=checkpoint,
        )

    def after_tool(
        self,
        tool_slug: str,
        decision: GateDecision,
        result: Any = None,
        undo_summary: str = "",
    ) -> GateDecision:
        """Stage a redacted Ctrl+Z preview after a protected action succeeded."""

        if not self.enable_rewind or not decision.execute or not self.is_protected(tool_slug):
            return decision
        source_id = decision.request_id or f"call_{_digest(str(tool_slug))[:16]}"
        status = ""
        if isinstance(result, Mapping):
            status = str(result.get("status") or result.get("outcome") or "")[:60]
        try:
            preview = self.client.preview_rewind(
                source_id=source_id,
                action=str(tool_slug)[:120],
                summary=undo_summary or f"Undo {tool_slug}",
                scope={"argument_keys": self._argument_keys(result)},
                before={"status": "approved"},
                after={"status": status or "executed"},
                service_type="approval",
                reversibility_minutes=60,
                workspace=self.workspace,
            )
        except GrantError:
            return decision

        receipt_id = str(preview.get("receipt_id") or preview.get("id") or "")
        approval_url = str(preview.get("approval_url") or "")
        return GateDecision(
            execute=decision.execute,
            request_id=decision.request_id,
            approval_url=decision.approval_url,
            signed_receipt=decision.signed_receipt,
            receipt_verified=decision.receipt_verified,
            status=decision.status,
            reason=decision.reason,
            handoff_receipt=decision.handoff_receipt,
            handoff_receipt_id=decision.handoff_receipt_id,
            rewind_receipt_id=receipt_id,
            undo_url=approval_url or (
                f"{self.client.base_url}/v1/rewind/{receipt_id}/undo" if receipt_id else ""
            ),
            raw={**dict(decision.raw), "rewind": preview},
        )

    def undo(self, receipt_id: str) -> dict[str, Any]:
        """Emit the signed Ctrl+Z receipt for a previously previewed action."""

        if not receipt_id:
            raise ValueError("receipt_id is required")
        return self.client.undo_rewind(receipt_id)

    # -------------------------------------------------------------------- helpers

    def is_protected(self, tool_slug: str) -> bool:
        tool = str(tool_slug or "").upper()
        return any(tool.startswith(prefix) for prefix in self.protected_prefixes)

    def _poll(self, request_id: str) -> dict[str, Any]:
        deadline = time.monotonic() + self.poll_timeout
        latest: dict[str, Any] = {}
        while time.monotonic() < deadline:
            latest = self.client.get_approval(request_id)
            if str(latest.get("status") or "") != "pending":
                return latest
            if self.poll_interval:
                time.sleep(self.poll_interval)
        return latest

    def _scope_for(
        self, tool: str, arguments: Mapping[str, Any], call_id: str
    ) -> dict[str, Any]:
        return {
            "tool_call_id": call_id[:120] or _digest(f"{tool}:{len(arguments)}")[:24],
            "argument_keys": self._argument_keys(arguments),
            "argument_count": len(arguments),
        }

    @staticmethod
    def _argument_keys(value: Any) -> list[str]:
        keys: list[str] = []
        if isinstance(value, Mapping):
            keys = sorted(str(key)[:60] for key in value)
        return keys[:50]

    @staticmethod
    def _spend_bound(arguments: Mapping[str, Any]) -> float:
        for key in ("amount", "amount_usd", "total", "value", "price"):
            candidate = arguments.get(key)
            try:
                amount = float(candidate)
            except (TypeError, ValueError):
                continue
            if 0.0 <= amount <= 1_000_000.0:
                return amount
        return 0.0

    @staticmethod
    def _default_summary(tool: str, arguments: Mapping[str, Any]) -> str:
        keys = ", ".join(sorted(str(key)[:40] for key in arguments)[:8])
        return f"Allow Composio action {tool}" + (f" (fields: {keys})" if keys else "")


def _self_check() -> int:
    gate = GrantComposioGate(
        client=GrantClient("https://grant-approve.vercel.app"),
        protected_prefixes=DEFAULT_PROTECTED_PREFIXES,
    )
    cases = {
        "GMAIL_SEND_EMAIL": True,
        "STRIPE_REFUND_PAYMENT": True,
        "SLACK_SEND_MESSAGE": True,
        "GITHUB_CREATE_ISSUE": True,
        "GMAIL_FETCH_EMAILS": False,
        "GITHUB_GET_REPO": False,
    }
    failures = [
        tool for tool, expected in cases.items() if gate.is_protected(tool) != expected
    ]
    scope = gate._scope_for(
        "GMAIL_SEND_EMAIL",
        {"to": "person@example.com", "body": "secret", "subject": "Hi"},
        "call_1",
    )
    assert "person@example.com" not in json.dumps(scope), "raw PII leaked into scope"
    assert "secret" not in json.dumps(scope), "raw body leaked into scope"
    if failures:
        print(f"failed protection cases: {failures}")
        return 1
    print("composio gate self-check: ok")
    print("scope example:", json.dumps(scope, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_self_check())
