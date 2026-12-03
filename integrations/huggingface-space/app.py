"""Grant · live consent console for Hugging Face Spaces.

A self-contained Gradio app that lets any visitor trigger Grant's five live
services against https://grant-approve.vercel.app:

1. Approvals          POST /v1/approvals
2. Escrow             POST /v1/escrow/bundles
3. Affect             POST /v1/affect/state
4. Delegation         POST /v1/delegation/mint
   Handoffs            POST /v1/handoffs/sign + /v1/handoffs/verify
5. Ctrl+Z Rewind      POST /v1/rewind/preview + /v1/rewind/{id}/undo

The demo sends only non-sensitive demo metadata. It never asks for credentials,
card data, message bodies, or customer PII. Grant stores hashes and identifiers
and returns signed receipts, never raw scope values.

Environment (optional):
    GRANT_BASE_URL   override the Grant host (HTTPS only)
    GRANT_API_KEY    gr_live_... workspace key for higher rate limits
    GRANT_WORKSPACE  workspace label, default "public"
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import gradio as gr

DEFAULT_BASE_URL = "https://grant-approve.vercel.app"
MAX_RESPONSE_BYTES = 64 * 1024
TIMEOUT_SECONDS = 30
DEMO_WORKSPACE = os.environ.get("GRANT_WORKSPACE", "public")


class GrantDemoError(RuntimeError):
    """A live Grant call failed."""


def _base_url() -> str:
    value = (os.environ.get("GRANT_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme == "https" and parsed.hostname:
        return value
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return value
    raise GrantDemoError("GRANT_BASE_URL must be HTTPS (or http://localhost for local dev).")


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            req.full_url, code, "Grant client refuses redirects", headers, fp
        )


_OPENER = urllib.request.build_opener(_NoRedirects())


def grant_request(method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    """Call the live Grant API with bounded, redirect-free HTTPS."""

    url = f"{_base_url()}{path}"
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "user-agent": "grant-huggingface-space/1.0",
    }
    api_key = (os.environ.get("GRANT_API_KEY") or "").strip()
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"

    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = _decode(exc.read(MAX_RESPONSE_BYTES))
        message = ""
        if isinstance(detail, dict):
            message = str(detail.get("detail") or detail.get("error") or "")
        raise GrantDemoError(
            f"Grant returned HTTP {exc.code}" + (f": {message[:240]}" if message else "")
        ) from exc
    except urllib.error.URLError as exc:
        raise GrantDemoError(f"Grant is unreachable: {exc.reason}") from exc

    if len(raw) > MAX_RESPONSE_BYTES:
        raise GrantDemoError("Grant response exceeded 64 KiB.")
    body = _decode(raw)
    if body is None:
        raise GrantDemoError("Grant returned a non-JSON response.")
    return body


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _keys(value: str) -> list[str]:
    items = [item.strip() for item in (value or "").replace("\n", ",").split(",")]
    return [item[:60] for item in items if item][:30]


def _safe_scope(keys: str) -> dict[str, Any]:
    names = _keys(keys)
    return {"argument_keys": names, "argument_count": len(names)}


def _lines(value: str) -> list[str]:
    return [line.strip() for line in (value or "").splitlines() if line.strip()]


def _run(fn, *args) -> tuple[str, Any]:
    try:
        body = fn(*args)
        return _summary(body), body
    except GrantDemoError as exc:
        return f"### Request failed\n\n`{exc}`", {"error": str(exc)}
    except Exception as exc:  # keep the Space usable on malformed input
        return f"### Unexpected error\n\n`{type(exc).__name__}: {exc}`", {"error": str(exc)}


def _summary(body: dict[str, Any]) -> str:
    if not isinstance(body, dict):
        return "### Live response\n\nSee the JSON panel."

    lines: list[str] = ["### Live response"]
    pairs = (
        ("request_id", "Request"),
        ("receipt_id", "Rewind receipt"),
        ("bundle_id", "Escrow bundle"),
        ("state_id", "Affect state"),
        ("record_id", "Delegation record"),
        ("delegation_id", "Delegation"),
        ("agent_identity_id", "Agent identity"),
        ("handoff_receipt_id", "Handoff receipt"),
        ("status", "Status"),
        ("decision", "Decision"),
        ("verified", "Verified"),
        ("scope_digest", "Scope digest"),
        ("expires_at", "Expires"),
        ("reversible_until", "Reversible until"),
        ("blast_radius", "Blast radius"),
    )
    for key, label in pairs:
        value = body.get(key)
        if value not in (None, "", [], {}):
            lines.append(f"- **{label}:** `{value}`")

    url = body.get("approval_url") or body.get("verification_endpoint")
    if url:
        lines.append(f"- **Open:** [{url}]({url})")
    message = body.get("message")
    if message:
        lines.append(f"- **Grant says:** {message}")
    return "\n".join(lines)


# --------------------------------------------------------------------- services


def create_approval(agent: str, action: str, summary: str, scope_keys: str) -> dict[str, Any]:
    return grant_request(
        "POST",
        "/v1/approvals",
        {
            "agent": (agent or "hf-space-visitor")[:120],
            "action": (action or "send_email")[:120],
            "summary": (summary or "Approve one demo action from a Hugging Face Space")[:500],
            "scope": _safe_scope(scope_keys),
            "workspace": DEMO_WORKSPACE[:60],
            "ttl_minutes": 30,
        },
    )


def poll_approval(request_id: str) -> dict[str, Any]:
    request_id = (request_id or "").strip()
    if not request_id:
        raise GrantDemoError("Paste a request_id first.")
    return grant_request("GET", f"/v1/approvals/{urllib.parse.quote(request_id, safe='')}")


def create_escrow(title: str, steps: str) -> dict[str, Any]:
    parsed: list[dict[str, str]] = []
    for index, line in enumerate(_lines(steps)[:32], start=1):
        parts = [part.strip() for part in line.split("|")]
        agent = parts[0] if parts else f"agent-{index}"
        action = parts[1] if len(parts) > 1 else "staged_action"
        summary = parts[2] if len(parts) > 2 else f"Step {index}"
        parsed.append(
            {
                "agent": agent[:120],
                "action": action[:120],
                "summary": summary[:500],
            }
        )
    if not parsed:
        parsed = [
            {"agent": "scout", "action": "fetch_terms", "summary": "Fetch vendor terms"},
            {"agent": "buyer", "action": "issue_po", "summary": "Issue purchase order"},
        ]
    return grant_request(
        "POST",
        "/v1/escrow/bundles",
        {
            "title": (title or "Demo multi-agent bundle")[:200],
            "steps": parsed,
            "workspace": DEMO_WORKSPACE[:60],
            "ttl_minutes": 30,
        },
    )


def request_affect(agent: str, tone: str, intensity: float, context: str) -> dict[str, Any]:
    return grant_request(
        "POST",
        "/v1/affect/state",
        {
            "agent": (agent or "hf-space-visitor")[:120],
            "tone": tone if tone in {
                "empathetic",
                "calm",
                "urgent",
                "assertive",
                "de-escalating",
                "celebratory",
            } else "de-escalating",
            "intensity": max(0.0, min(1.0, float(intensity))),
            "context_summary": (context or "Demo support thread")[:500],
            "workspace": DEMO_WORKSPACE[:60],
        },
    )


def mint_delegation(
    parent: str, child: str, actions: str, spend: float, depth: int, ttl: int
) -> dict[str, Any]:
    return grant_request(
        "POST",
        "/v1/delegation/mint",
        {
            "parent_agent": (parent or "planner")[:120],
            "child_agent": (child or "researcher")[:120],
            "allowed_actions": _keys(actions) or ["search_docs"],
            "max_spend_usd": max(0.0, min(1_000_000.0, float(spend))),
            "max_depth": max(0, min(32, int(depth))),
            "ttl_minutes": max(1, min(10_080, int(ttl))),
            "workspace": DEMO_WORKSPACE[:60],
        },
    )


def sign_handoff(
    from_agent: str, to_agent: str, actions: str, spend: float, ttl: int
) -> dict[str, Any]:
    return grant_request(
        "POST",
        "/v1/handoffs/sign",
        {
            "from_agent": (from_agent or "planner")[:120],
            "to_agent": (to_agent or "researcher")[:120],
            "allowed_actions": _keys(actions) or ["search_docs", "summarize"],
            "max_spend_usd": max(0.0, min(1_000_000.0, float(spend))),
            "ttl_minutes": max(1, min(10_080, int(ttl))),
            "scope": {"argument_keys": ["ticket", "channel"]},
            "workspace": DEMO_WORKSPACE[:60],
        },
    )


def verify_handoff(receipt: str, to_agent: str, action: str, spend: float) -> dict[str, Any]:
    receipt = (receipt or "").strip()
    if not receipt:
        raise GrantDemoError("Paste a handoff_receipt first.")
    return grant_request(
        "POST",
        "/v1/handoffs/verify",
        {
            "handoff_receipt": receipt[:8192],
            "to_agent": (to_agent or "")[:120],
            "action": (action or "")[:120],
            "spend_usd": max(0.0, min(1_000_000.0, float(spend))),
        },
    )


def preview_rewind(
    service_type: str,
    source_id: str,
    action: str,
    summary: str,
    scope_keys: str,
    before: str,
    after: str,
    minutes: int,
) -> dict[str, Any]:
    return grant_request(
        "POST",
        "/v1/rewind/preview",
        {
            "service_type": service_type if service_type in {"approval", "escrow", "affect", "robotics"} else "approval",
            "source_id": (source_id or "req_demo")[:120],
            "action": (action or "send_email")[:120],
            "summary": (summary or "Undo one demo action")[:500],
            "scope": _safe_scope(scope_keys),
            "before": {"status": (before or "approved")[:60]},
            "after": {"status": (after or "executed")[:60]},
            "reversibility_minutes": max(1, min(10_080, int(minutes))),
            "workspace": DEMO_WORKSPACE[:60],
        },
    )


def undo_rewind(receipt_id: str) -> dict[str, Any]:
    receipt_id = (receipt_id or "").strip()
    if not receipt_id:
        raise GrantDemoError("Paste a rewind receipt_id first.")
    return grant_request(
        "POST",
        f"/v1/rewind/{urllib.parse.quote(receipt_id, safe='')}/undo",
    )


# ------------------------------------------------------------------------- UI


def build_demo() -> gr.Blocks:
    with gr.Blocks(title="Grant · Consent Console") as demo:
        gr.Markdown(
            """
# Grant · live consent console
Trigger Grant's five live services from one Hugging Face Space. Every button
calls **https://grant-approve.vercel.app** and returns a real signed receipt.

**Zero custody.** This Space sends only agent names, action names, short demo
summaries, argument key names, and opaque ids. Never paste credentials, card
numbers, message bodies, or customer PII.

- Remote MCP: `https://grant-approve.vercel.app/api/mcp`
- OpenAPI 3.1: `https://grant-approve.vercel.app/openapi.json`
- Privacy: `https://grant-approve.vercel.app/privacy`
            """
        )

        with gr.Tab("1 · Approvals"):
            gr.Markdown(
                "Create a scoped checkpoint, then poll it. The public demo tier is "
                "rate-limited; no API key is required."
            )
            with gr.Row():
                a_agent = gr.Textbox(label="Agent", value="hf-space-visitor")
                a_action = gr.Textbox(label="Action", value="send_email")
            a_summary = gr.Textbox(
                label="Summary",
                value="Send one refund confirmation to a customer domain",
            )
            a_keys = gr.Textbox(
                label="Argument key names (comma separated, no values)",
                value="to, subject, body",
            )
            a_create = gr.Button("Create live checkpoint", variant="primary")
            with gr.Row():
                a_out_md = gr.Markdown()
                a_out_json = gr.JSON(label="Response")
            a_create.click(
                lambda agent, action, summary, keys: _run(
                    create_approval, agent, action, summary, keys
                ),
                inputs=[a_agent, a_action, a_summary, a_keys],
                outputs=[a_out_md, a_out_json],
            )
            with gr.Row():
                a_request_id = gr.Textbox(label="request_id to poll")
                a_poll = gr.Button("Poll decision")
            with gr.Row():
                a_poll_md = gr.Markdown()
                a_poll_json = gr.JSON(label="Response")
            a_poll.click(
                lambda request_id: _run(poll_approval, request_id),
                inputs=[a_request_id],
                outputs=[a_poll_md, a_poll_json],
            )

        with gr.Tab("2 · Escrow"):
            gr.Markdown(
                "Stage a multi-agent chain behind one atomic human decision: "
                "either every step commits or none do."
            )
            e_title = gr.Textbox(label="Bundle title", value="Demo vendor onboarding")
            e_steps = gr.Textbox(
                label="Steps (one per line: agent | action | summary)",
                lines=4,
                value=(
                    "scout | fetch_terms | Fetch vendor terms\n"
                    "buyer | issue_po | Issue purchase order"
                ),
            )
            e_button = gr.Button("Stage escrow bundle", variant="primary")
            with gr.Row():
                e_out_md = gr.Markdown()
                e_out_json = gr.JSON(label="Response")
            e_button.click(
                lambda title, steps: _run(create_escrow, title, steps),
                inputs=[e_title, e_steps],
                outputs=[e_out_md, e_out_json],
            )

        with gr.Tab("3 · Affect"):
            gr.Markdown(
                "Request a behavioral tone. Low-intensity safe tones sign instantly; "
                "urgent, coercive, or high-intensity states escalate to a human."
            )
            with gr.Row():
                f_agent = gr.Textbox(label="Agent", value="support-agent")
                f_tone = gr.Dropdown(
                    label="Tone",
                    choices=[
                        "de-escalating",
                        "empathetic",
                        "calm",
                        "celebratory",
                        "assertive",
                        "urgent",
                    ],
                    value="de-escalating",
                )
                f_intensity = gr.Slider(
                    label="Intensity", minimum=0.0, maximum=1.0, value=0.4, step=0.05
                )
            f_context = gr.Textbox(
                label="Context summary (non-sensitive)",
                value="Frustrated customer thread about a delayed refund",
            )
            f_button = gr.Button("Request affect state", variant="primary")
            with gr.Row():
                f_out_md = gr.Markdown()
                f_out_json = gr.JSON(label="Response")
            f_button.click(
                lambda agent, tone, intensity, context: _run(
                    request_affect, agent, tone, intensity, context
                ),
                inputs=[f_agent, f_tone, f_intensity, f_context],
                outputs=[f_out_md, f_out_json],
            )

        with gr.Tab("4 · Delegation & Handoffs"):
            gr.Markdown(
                "Mint an attenuated child-agent token, then sign a portable handoff "
                "receipt. Verification is public and returns digests, never raw scope."
            )
            with gr.Row():
                d_parent = gr.Textbox(label="Parent agent", value="planner")
                d_child = gr.Textbox(label="Child agent", value="researcher")
            d_actions = gr.Textbox(
                label="Allowed actions (comma separated)",
                value="search_docs, summarize",
            )
            with gr.Row():
                d_spend = gr.Number(label="Max spend (USD)", value=2.0)
                d_depth = gr.Number(label="Max depth", value=1, precision=0)
                d_ttl = gr.Number(label="TTL minutes", value=30, precision=0)
            d_mint = gr.Button("Mint delegation token", variant="primary")
            with gr.Row():
                d_mint_md = gr.Markdown()
                d_mint_json = gr.JSON(label="Delegation response")
            d_mint.click(
                lambda parent, child, actions, spend, depth, ttl: _run(
                    mint_delegation, parent, child, actions, spend, depth, ttl
                ),
                inputs=[d_parent, d_child, d_actions, d_spend, d_depth, d_ttl],
                outputs=[d_mint_md, d_mint_json],
            )

            gr.Markdown("### Signed handoff receipt")
            with gr.Row():
                h_from = gr.Textbox(label="From agent", value="planner")
                h_to = gr.Textbox(label="To agent", value="researcher")
            h_actions = gr.Textbox(
                label="Allowed actions (comma separated)",
                value="search_docs, summarize",
            )
            with gr.Row():
                h_spend = gr.Number(label="Max spend (USD)", value=2.0)
                h_ttl = gr.Number(label="TTL minutes", value=30, precision=0)
            h_sign = gr.Button("Sign handoff receipt", variant="primary")
            with gr.Row():
                h_sign_md = gr.Markdown()
                h_sign_json = gr.JSON(label="Handoff response")
            h_sign.click(
                lambda from_agent, to_agent, actions, spend, ttl: _run(
                    sign_handoff, from_agent, to_agent, actions, spend, ttl
                ),
                inputs=[h_from, h_to, h_actions, h_spend, h_ttl],
                outputs=[h_sign_md, h_sign_json],
            )

            gr.Markdown("### Verify a handoff receipt")
            v_receipt = gr.Textbox(
                label="handoff_receipt (paste from the response above)",
                lines=3,
            )
            with gr.Row():
                v_to = gr.Textbox(label="Expected to_agent", value="researcher")
                v_action = gr.Textbox(label="Proposed action", value="summarize")
                v_spend = gr.Number(label="Proposed spend (USD)", value=0.0)
            v_button = gr.Button("Verify handoff")
            with gr.Row():
                v_out_md = gr.Markdown()
                v_out_json = gr.JSON(label="Verification response")
            v_button.click(
                lambda receipt, to_agent, action, spend: _run(
                    verify_handoff, receipt, to_agent, action, spend
                ),
                inputs=[v_receipt, v_to, v_action, v_spend],
                outputs=[v_out_md, v_out_json],
            )

        with gr.Tab("5 · Ctrl+Z Rewind"):
            gr.Markdown(
                "Preview a redacted blast radius and reversibility window, then emit "
                "the signed compensating undo. Grant stores hashes, never raw state."
            )
            with gr.Row():
                r_service = gr.Dropdown(
                    label="Service type",
                    choices=["approval", "escrow", "affect", "robotics"],
                    value="approval",
                )
                r_source = gr.Textbox(label="source_id", value="req_demo")
                r_action = gr.Textbox(label="Action", value="send_email")
            r_summary = gr.Textbox(label="Undo summary", value="Undo one demo email")
            r_keys = gr.Textbox(
                label="Scope key names (comma separated, no values)",
                value="to, subject",
            )
            with gr.Row():
                r_before = gr.Textbox(label="Before status", value="approved")
                r_after = gr.Textbox(label="After status", value="sent")
                r_minutes = gr.Number(label="Reversible minutes", value=60, precision=0)
            r_preview = gr.Button("Preview Ctrl+Z", variant="primary")
            with gr.Row():
                r_out_md = gr.Markdown()
                r_out_json = gr.JSON(label="Preview response")
            r_preview.click(
                lambda service, source, action, summary, keys, before, after, minutes: _run(
                    preview_rewind,
                    service,
                    source,
                    action,
                    summary,
                    keys,
                    before,
                    after,
                    minutes,
                ),
                inputs=[
                    r_service,
                    r_source,
                    r_action,
                    r_summary,
                    r_keys,
                    r_before,
                    r_after,
                    r_minutes,
                ],
                outputs=[r_out_md, r_out_json],
            )
            with gr.Row():
                r_receipt = gr.Textbox(label="receipt_id to undo")
                r_undo = gr.Button("Emit signed undo")
            with gr.Row():
                r_undo_md = gr.Markdown()
                r_undo_json = gr.JSON(label="Undo response")
            r_undo.click(
                lambda receipt_id: _run(undo_rewind, receipt_id),
                inputs=[r_receipt],
                outputs=[r_undo_md, r_undo_json],
            )

        gr.Markdown(
            """
---
Built for the Grant ecosystem. Source: https://github.com/TheoCComputationsmain/Grant

● Protected by Grant · Zero-custody consent infrastructure
            """
        )
    return demo


demo = build_demo()

if __name__ == "__main__":
    demo.launch()
