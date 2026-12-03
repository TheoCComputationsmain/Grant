"""Grant consent for AWS Strands Agents and Bedrock AgentCore Gateway.

Two ways to connect, same live Grant surface:

1. **Strands Agents SDK** — ``MCPClient`` over Streamable HTTP against Grant's
   hosted Remote MCP server (or an AgentCore Gateway that fronts it).
2. **Direct HTTP** — a small standard-library client for the same checks, useful
   in Lambda functions, Step Functions tasks, and smoke tests.

Surfaces used:
    POST /v1/approvals            human-in-the-loop checkpoint
    POST /v1/receipts/verify      verify the signed receipt
    POST /v1/delegation/mint      scoped child-agent delegation
    POST /v1/handoffs/sign        signed agent identity + handoff receipt
    POST /v1/handoffs/verify      public scope-bound verification
    POST /v1/rewind/preview       redacted blast radius + Ctrl+Z receipt
    POST /v1/rewind/{id}/undo     signed compensating undo

Zero custody: only agent names, tool names, short summaries, argument key
names, counts, and opaque ids are sent. Credentials, card data, message bodies,
and raw PII never leave the process.

Examples:
    # No AWS credentials needed: exercise the live HTTP surfaces directly.
    python grant_strands_example.py --demo

    # List Grant's Remote MCP tools through the Strands MCP client.
    python grant_strands_example.py --list-tools

    # Run a Strands agent with Grant tools (needs AWS model credentials).
    python grant_strands_example.py --strands

    # Point the same client at an AgentCore Gateway endpoint.
    python grant_strands_example.py --strands --gateway https://<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

DEFAULT_BASE_URL = "https://grant-approve.vercel.app"
MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_WORKSPACE = os.environ.get("GRANT_WORKSPACE", "public")

SYSTEM_PROMPT = """You are a careful operations agent using Grant.

Before any action that sends, spends, refunds, publishes, deletes, or hands work
to another agent, create one Grant human checkpoint. Surface the approval URL and
stop while the decision is pending. Continue only after the signed receipt
verifies. For reversible actions, stage a Ctrl+Z rewind preview and offer the
undo link.

Send Grant only agent names, tool names, short summaries, argument key names,
and identifiers. Never send credentials, card numbers, message bodies, or raw
customer PII. Never rename an action or split a payment to avoid a checkpoint.
"""


class GrantError(RuntimeError):
    """A Grant call failed."""

    def __init__(self, message: str, status: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.body = body


def _base_url(value: str | None) -> str:
    base = (value or DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme == "https" and parsed.hostname:
        return base
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return base
    raise GrantError("Grant base URL must be HTTPS (or http://localhost for local dev).")


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            req.full_url, code, "Grant client refuses redirects", headers, fp
        )


@dataclass
class GrantDirectClient:
    """Standard-library client for the Grant HTTP API."""

    base_url: str = DEFAULT_BASE_URL
    api_key: str = ""
    timeout: float = 30.0

    def __post_init__(self) -> None:
        self.base_url = _base_url(self.base_url)
        self.api_key = (self.api_key or "").strip()
        self._opener = urllib.request.build_opener(_NoRedirects())

    def request(
        self,
        method: str,
        path: str,
        payload: Mapping[str, Any] | None = None,
        idempotency_key: str = "",
    ) -> Any:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {
            "accept": "application/json",
            "content-type": "application/json",
            "user-agent": "grant-strands-agentcore/1.0",
        }
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        if idempotency_key:
            headers["idempotency-key"] = idempotency_key[:200]
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = _decode(exc.read(MAX_RESPONSE_BYTES))
            message = ""
            if isinstance(detail, dict):
                message = str(detail.get("detail") or detail.get("error") or "")
            raise GrantError(
                f"Grant returned HTTP {exc.code}" + (f": {message[:240]}" if message else ""),
                exc.code,
                detail,
            ) from exc
        except urllib.error.URLError as exc:
            raise GrantError(f"Grant is unreachable: {exc.reason}") from exc
        if len(raw) > MAX_RESPONSE_BYTES:
            raise GrantError("Grant response exceeded 64 KiB.")
        body = _decode(raw)
        if body is None:
            raise GrantError("Grant returned a non-JSON response.")
        return body

    # ------------------------------------------------------------------ services

    def create_approval(
        self,
        agent: str = "strands-agent",
        action: str = "send_email",
        summary: str = "Approve one Strands agent action",
        scope: Mapping[str, Any] | None = None,
        workspace: str = DEFAULT_WORKSPACE,
        ttl_minutes: int = 30,
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/v1/approvals",
            {
                "agent": agent[:120],
                "action": action[:120],
                "summary": summary[:500],
                "scope": dict(scope or {}),
                "workspace": workspace[:60],
                "ttl_minutes": max(1, min(10_080, int(ttl_minutes))),
            },
        )

    def get_approval(self, request_id: str) -> dict[str, Any]:
        return self.request(
            "GET", f"/v1/approvals/{urllib.parse.quote(request_id, safe='')}"
        )

    def poll_approval(
        self, request_id: str, timeout: float = 120.0, interval: float = 2.0
    ) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.0, timeout)
        latest: dict[str, Any] = {}
        while time.monotonic() < deadline:
            latest = self.get_approval(request_id)
            if str(latest.get("status") or "") != "pending":
                return latest
            time.sleep(max(0.0, interval))
        return latest

    def verify_receipt(self, signed_receipt: str, request_id: str = "") -> dict[str, Any]:
        return self.request(
            "POST",
            "/v1/receipts/verify",
            {"signed_receipt": signed_receipt[:8000], "request_id": request_id[:120]},
        )

    def mint_delegation(
        self,
        parent: str = "planner",
        child: str = "researcher",
        actions: Iterable[str] = ("search_docs", "summarize"),
        max_spend_usd: float = 2.0,
        max_depth: int = 1,
        ttl_minutes: int = 30,
        workspace: str = DEFAULT_WORKSPACE,
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/v1/delegation/mint",
            {
                "parent_agent": parent[:120],
                "child_agent": child[:120],
                "allowed_actions": [str(item)[:120] for item in actions][:32],
                "max_spend_usd": max(0.0, min(1_000_000.0, float(max_spend_usd))),
                "max_depth": max(0, min(32, int(max_depth))),
                "ttl_minutes": max(1, min(10_080, int(ttl_minutes))),
                "workspace": workspace[:60],
            },
        )

    def sign_handoff(
        self,
        from_agent: str = "planner",
        to_agent: str = "researcher",
        actions: Iterable[str] = ("search_docs", "summarize"),
        max_spend_usd: float = 2.0,
        ttl_minutes: int = 30,
        scope: Mapping[str, Any] | None = None,
        workspace: str = DEFAULT_WORKSPACE,
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/v1/handoffs/sign",
            {
                "from_agent": from_agent[:120],
                "to_agent": to_agent[:120],
                "allowed_actions": [str(item)[:120] for item in actions][:32],
                "max_spend_usd": max(0.0, min(1_000_000.0, float(max_spend_usd))),
                "ttl_minutes": max(1, min(10_080, int(ttl_minutes))),
                "scope": dict(scope or {}),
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
        return self.request(
            "POST",
            "/v1/handoffs/verify",
            {
                "handoff_receipt": handoff_receipt[:8192],
                "to_agent": to_agent[:120],
                "action": action[:120],
                "spend_usd": max(0.0, min(1_000_000.0, float(spend_usd))),
            },
        )

    def preview_rewind(
        self,
        source_id: str,
        action: str = "send_email",
        summary: str = "Undo one Strands agent action",
        scope: Mapping[str, Any] | None = None,
        before: Mapping[str, Any] | None = None,
        after: Mapping[str, Any] | None = None,
        service_type: str = "approval",
        reversibility_minutes: int = 60,
        workspace: str = DEFAULT_WORKSPACE,
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/v1/rewind/preview",
            {
                "service_type": service_type,
                "source_id": source_id[:120],
                "action": action[:120],
                "summary": summary[:500],
                "scope": dict(scope or {}),
                "before": dict(before or {}),
                "after": dict(after or {}),
                "reversibility_minutes": max(1, min(10_080, int(reversibility_minutes))),
                "workspace": workspace[:60],
            },
        )

    def undo_rewind(self, receipt_id: str) -> dict[str, Any]:
        return self.request(
            "POST",
            f"/v1/rewind/{urllib.parse.quote(receipt_id, safe='')}/undo",
        )


# --------------------------------------------------------------- direct walkthrough


def run_direct_demo(client: GrantDirectClient, wait: bool) -> int:
    """Exercise approvals, delegation, handoffs, and rewind over plain HTTPS."""

    print("1. Creating a human approval checkpoint...")
    checkpoint = client.create_approval(
        agent="strands-agent",
        action="send_email",
        summary="Send one refund confirmation from a Strands agent",
        scope={"argument_keys": ["to", "subject", "body"], "argument_count": 3},
    )
    request_id = str(checkpoint.get("request_id") or checkpoint.get("id") or "")
    print(f"   request_id:   {request_id}")
    print(f"   approval_url: {checkpoint.get('approval_url', '')}")
    print(f"   status:       {checkpoint.get('status', '')}")

    if wait and request_id:
        print("   waiting for the human decision (Ctrl+C to stop)...")
        decided = client.poll_approval(request_id)
        print(f"   decision:     {decided.get('status', '')}")
        receipt = str(decided.get("signed_receipt") or "")
        if receipt:
            verification = client.verify_receipt(receipt, request_id)
            print(f"   receipt valid: {verification.get('valid')}")
        checkpoint = decided

    print("\n2. Minting an attenuated child-agent delegation...")
    delegation = client.mint_delegation(
        parent="strands-agent",
        child="strands-researcher",
        actions=["search_docs", "summarize"],
        max_spend_usd=2.0,
        max_depth=1,
        ttl_minutes=30,
    )
    print(f"   delegation_id: {delegation.get('delegation_id', '')}")
    print(f"   status:        {delegation.get('status', '')}")

    print("\n3. Signing a portable handoff receipt...")
    handoff = client.sign_handoff(
        from_agent="strands-agent",
        to_agent="strands-researcher",
        actions=["search_docs", "summarize"],
        max_spend_usd=2.0,
        ttl_minutes=30,
        scope={"argument_keys": ["ticket", "channel"]},
    )
    receipt_token = str(handoff.get("handoff_receipt") or "")
    print(f"   handoff_receipt_id: {handoff.get('handoff_receipt_id', '')}")
    print(f"   scope_digest:       {handoff.get('scope_digest', '')}")
    if receipt_token:
        verified = client.verify_handoff(
            receipt_token, to_agent="strands-researcher", action="summarize"
        )
        print(f"   verified:           {verified.get('verified')}")

    print("\n4. Staging a Ctrl+Z rewind preview...")
    preview = client.preview_rewind(
        source_id=request_id or "req_demo",
        action="send_email",
        summary="Undo one outbound Strands email",
        scope={"argument_keys": ["to", "subject", "body"]},
        before={"status": "approved"},
        after={"status": "sent"},
        reversibility_minutes=60,
    )
    receipt_id = str(preview.get("receipt_id") or preview.get("id") or "")
    print(f"   rewind_receipt_id: {receipt_id}")
    print(f"   blast_radius:      {preview.get('blast_radius')}")
    print(f"   reversible_until:  {preview.get('reversible_until', '')}")
    print(f"   undo:              POST /v1/rewind/{receipt_id}/undo")

    print("\nDone. No email was sent, no refund was issued, and no local tool ran.")
    print("Grant recorded identifiers and signed receipts only.")
    return 0


# ------------------------------------------------------------------ Strands MCP


def _mcp_url(args: argparse.Namespace) -> str:
    if args.gateway:
        url = args.gateway.strip().rstrip("/")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise GrantError("--gateway must be an HTTPS AgentCore Gateway MCP URL.")
        return url
    return f"{_base_url(args.base_url)}/api/mcp"


def _headers(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"} if api_key else {}


def run_mcp(args: argparse.Namespace, list_only: bool) -> int:
    """Connect with the Strands MCP client over Streamable HTTP."""

    try:
        from mcp.client.streamable_http import streamablehttp_client  # type: ignore
        from strands.tools.mcp import MCPClient  # type: ignore
    except ImportError:
        print(
            "Strands MCP support is not installed.\n"
            "  pip install 'strands-agents[mcp]'\n"
            "Then rerun this command, or use --demo for the stdlib walkthrough.",
            file=sys.stderr,
        )
        return 2

    url = _mcp_url(args)
    headers = _headers(args.api_key)

    def transport():
        return streamablehttp_client(url, headers=headers or None)

    print(f"Connecting to {url} ...")
    mcp_client = MCPClient(transport)
    with mcp_client:
        tools = mcp_client.list_tools_sync()
        names = sorted(
            str(getattr(tool, "tool_name", None) or getattr(tool, "name", tool))
            for tool in tools
        )
        print(f"Grant tools ({len(names)}):")
        for name in names:
            print(f"  - {name}")
        if list_only:
            return 0

        from strands import Agent  # type: ignore

        agent = Agent(tools=tools, system_prompt=SYSTEM_PROMPT)
        prompt = (
            "Create one Grant human approval checkpoint for sending a refund "
            "confirmation email to a customer domain. Show me the approval URL and "
            "stop while it is pending. Do not send the email. Then sign a handoff "
            "receipt from planner to researcher for search_docs and summarize, and "
            "stage a Ctrl+Z preview for the email."
        )
        print("\nRunning Strands agent...\n")
        agent(prompt)
    return 0


# ------------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Grant + AWS Strands Agents / Bedrock AgentCore Gateway example."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Run the live HTTP walkthrough with no AWS credentials.",
    )
    mode.add_argument(
        "--list-tools",
        action="store_true",
        help="Connect over MCP and list Grant's tools without calling a model.",
    )
    mode.add_argument(
        "--strands",
        action="store_true",
        help="Run a Strands Agent with Grant MCP tools (needs AWS model credentials).",
    )
    parser.add_argument(
        "--gateway",
        default=os.environ.get("GRANT_GATEWAY_URL", ""),
        help="AgentCore Gateway MCP endpoint; defaults to Grant's Remote MCP server.",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("GRANT_BASE_URL", DEFAULT_BASE_URL),
        help="Grant HTTP base URL (HTTPS).",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("GRANT_API_KEY", ""),
        help="Optional gr_live_... workspace key.",
    )
    parser.add_argument(
        "--wait",
        action="store_true",
        help="With --demo, poll the approval until a human decides (or timeout).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.demo or args.list_tools or args.strands):
        parser.print_help()
        print(
            "\nQuick start:\n"
            "  python grant_strands_example.py --demo\n"
            "  python grant_strands_example.py --list-tools\n"
            "  python grant_strands_example.py --strands",
            file=sys.stderr,
        )
        return 1

    if args.demo:
        client = GrantDirectClient(args.base_url, args.api_key)
        return run_direct_demo(client, wait=args.wait)
    return run_mcp(args, list_only=args.list_tools)


if __name__ == "__main__":
    raise SystemExit(main())
