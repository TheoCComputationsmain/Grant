"""Minimal LiteLLM Grant guardrail wiring (strict opt-in + auto-repair).

Run from the Grant repository after exporting the variables below:

    GRANT_ENABLED=1 GRANT_API_KEY=gr_live_... \
    GRANT_BASE_URL=https://grant-approve.vercel.app \
    python integrations/starter-kits/python/grant_guardrail_example.py

The guardrail refuses to construct without an explicit enable signal and a key
or explicit URL. It never follows redirects, caps Grant responses at 64 KiB,
and sends only argument key counts plus a keyed HMAC-SHA256 digest.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "litellm"))

from grant_guardrail import GrantApprovalRequired, GrantDenied, GrantGuardrail  # noqa: E402


def build_guardrail() -> GrantGuardrail:
    return GrantGuardrail(
        enabled=True,  # or GRANT_ENABLED=1
        grant_base_url=os.environ.get("GRANT_BASE_URL"),  # HTTPS; exact http://localhost[:port] only
        api_key=os.environ.get("GRANT_API_KEY"),  # required when no URL is configured
        protected_tools={"send_email", "issue_refund", "create_charge"},
        approval_mode="checkpoint",  # raise GrantApprovalRequired with the popup URL
        fail_open=False,  # deny if Grant is unreachable
        allow_streaming=False,  # buffered streaming must be explicitly enabled
        auto_repair=os.environ.get("GRANT_AUTO_REPAIR", "0").lower() in {"1", "true", "yes", "on"},
    )


async def gate_response(response: object, guardrail: GrantGuardrail) -> object:
    """Call from a LiteLLM post-call hook; no raw arguments reach Grant."""
    try:
        await guardrail.async_post_call_success_hook(data={}, response=response)
    except GrantApprovalRequired as approval:
        print(approval.as_dict()["approval_url"])  # render the Grant popup
    except GrantDenied as denial:
        # Safe, allowlisted plan from POST /v1/rewind/{receipt_id}/auto-repair.
        print(denial.repair_plan)
        raise
    return response
