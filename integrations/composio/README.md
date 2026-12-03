# Grant gate for Composio

Drop-in middleware that puts one quiet human checkpoint in front of high-stakes
Composio actions, signs the agent handoff that follows, and stages a redacted
Ctrl+Z preview so a person can undo the call.

**Grant base URL:** `https://grant-approve.vercel.app`
**Remote MCP:** `https://grant-approve.vercel.app/api/mcp`
**OpenAPI 3.1:** `https://grant-approve.vercel.app/openapi.json`

The example is a single standard-library Python file
([`grant_composio_gate.py`](./grant_composio_gate.py)) with no Grant SDK, no
wrapper service, and no credentials in the repo.

## What it does

For every protected Composio tool slug (`GMAIL_SEND_*`, `STRIPE_REFUND*`,
`SLACK_SEND_*`, `GITHUB_CREATE_*`, and friends):

| Stage | Live Grant surface | Result |
| --- | --- | --- |
| Before the tool runs | `POST /v1/approvals` | `approval_url`, `request_id`, or an already-approved `signed_receipt` |
| After approval | `POST /v1/receipts/verify` | `valid: true` before the tool is allowed to execute |
| On handoff | `POST /v1/handoffs/sign` | signed identity + portable `handoff_receipt` |
| After success | `POST /v1/rewind/preview` | `receipt_id`, blast radius, one-tap undo |
| Human taps undo | `POST /v1/rewind/{receipt_id}/undo` | signed compensating receipt |

The checkpoint stage is `POST /v1/rewind/preview` in production. Grant's live
API does not expose a separate `/v1/rewind/stage` route, so this bundle uses the
verified preview endpoint and its returned `receipt_id`.

## Zero-custody contract

The gate sends only:

- agent name and tool slug
- a short, human-readable summary
- argument **key names**, a count, and a salted call-id digest
- the amount bound, when one is present, so the handoff can be capped

It never sends argument values, email bodies, message text, card numbers,
credentials, access tokens, or raw PII. Sensitive keys (`token`, `secret`,
`password`, `authorization`, `card`, `cvv`, `body`, `message`, `content`) are
dropped before the request leaves the process.

## Quick start

```bash
git clone https://github.com/TheoCComputationsmain/Grant.git
cd Grant
python integrations/composio/grant_composio_gate.py   # dry-run self-check
```

The self-check performs no network calls. It verifies tool classification and
that raw argument values are excluded from the scope payload.

### Wrap a Composio tool call

```python
from integrations.composio.grant_composio_gate import GrantComposioGate

gate = GrantComposioGate.from_env()  # GRANT_BASE_URL, GRANT_API_KEY, GRANT_MODE

decision = gate.before_tool(
    "GMAIL_SEND_EMAIL",
    {"to": "customer@example.com", "subject": "Your refund", "body": "..."},
    call_id="call_42",
)

if not decision.execute:
    # Surface the link in the agent's normal reply. Do not run the tool.
    return {
        "status": "pending_human_approval",
        "approval_url": decision.approval_url,
        "request_id": decision.request_id,
    }

try:
    result = composio.tools.execute("GMAIL_SEND_EMAIL", arguments={...})
finally:
    decision = gate.after_tool("GMAIL_SEND_EMAIL", decision, result)

return {
    "status": "sent",
    "grant_request_id": decision.request_id,
    "grant_receipt": decision.signed_receipt,
    "handoff_receipt_id": decision.handoff_receipt_id,
    "undo": decision.undo_url,
}
```

`GRANT_MODE=blocking` polls `GET /v1/approvals/{request_id}` until the human
decides (default timeout 90 s). The default `checkpoint` mode returns
immediately with the approval link, which fits request/response agent runtimes.

### Register as a Composio hook

Composio's hook API is experimental and changes between releases. The gate
registers defensively when the installed SDK exposes execution modifiers:

```python
from composio import Composio
from integrations.composio.grant_composio_gate import GrantComposioGate

composio = Composio()
GrantComposioGate.from_env().install(composio)
```

If your SDK version does not expose `before_execute`/`after_execute`, call
`gate.before_tool(...)` and `gate.after_tool(...)` around
`composio.tools.execute(...)` as shown above. The behaviour is identical.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GRANT_BASE_URL` | `https://grant-approve.vercel.app` | HTTPS Grant host; `http://localhost` is allowed for local dev |
| `GRANT_API_KEY` | empty | `gr_live_...` key for production workspaces |
| `GRANT_WORKSPACE` | `public` | Workspace label for receipt lookup |
| `GRANT_AGENT_NAME` | `composio-router` | Agent identity on the checkpoint |
| `GRANT_MODE` | `checkpoint` | `checkpoint` or `blocking` |
| `GRANT_SIGN_HANDOFFS` | `1` | Sign a handoff receipt after approval |
| `GRANT_ENABLE_REWIND` | `1` | Preview a Ctrl+Z receipt after execution |

The public demo tier works without a key at 20 calls/hour. Mint a key at
`https://grant-approve.vercel.app/start` for production rate limits and scoped
workspaces.

## Receipt verification

The gate verifies every non-empty `signed_receipt` before it allows execution
and rejects a receipt that fails verification. Downstream services can repeat
the check independently:

```bash
curl -sS https://grant-approve.vercel.app/v1/receipts/verify \
  -H 'content-type: application/json' \
  -d '{"signed_receipt":"<signed_receipt>","request_id":"<request_id>"}'
```

Proceed only when `valid` is `true`. Forward `X-Grant-Receipt` and
`X-Grant-Request-Id` to the downstream tool when it supports independent
verification.

## Handoff receipts

After a human approves, the gate signs the transfer from the router to the
concrete action:

```bash
curl -sS https://grant-approve.vercel.app/v1/handoffs/sign \
  -H 'content-type: application/json' \
  -d '{
    "from_agent": "composio-router",
    "to_agent": "composio-router:gmail_send_email",
    "allowed_actions": ["GMAIL_SEND_EMAIL"],
    "max_spend_usd": 0,
    "ttl_minutes": 30,
    "scope": {"tool_call_id": "call_42", "argument_keys": ["body", "subject", "to"]},
    "workspace": "public"
  }'
```

The response contains `agent_identity_id`, `handoff_receipt_id`,
`scope_digest`, `hmac_signature`, and the portable `handoff_receipt`. Verify it
at `POST /v1/handoffs/verify`; verification is public and never returns raw
scope values.

## Ctrl+Z undo

`after_tool` stages a rewind preview linked to the approval request:

```bash
curl -sS https://grant-approve.vercel.app/v1/rewind/preview \
  -H 'content-type: application/json' \
  -H 'Idempotency-Key: undo-req_8Kx2mQ1pL' \
  -d '{
    "service_type": "approval",
    "source_id": "req_8Kx2mQ1pL",
    "action": "GMAIL_SEND_EMAIL",
    "summary": "Undo GMAIL_SEND_EMAIL",
    "scope": {"argument_keys": ["body", "subject", "to"]},
    "before": {"status": "approved"},
    "after": {"status": "sent"},
    "reversibility_minutes": 60
  }'
```

Then make the returned `approval_url` available to the user. The actual undo is:

```bash
curl -sS -X POST \
  https://grant-approve.vercel.app/v1/rewind/<receipt_id>/undo
```

`POST /v1/rewind/{receipt_id}/auto-repair` returns the deterministic repair
blueprint if the action was rejected or partially applied.

## Protected tool set

`DEFAULT_PROTECTED_PREFIXES` covers the common high-stakes Composio slugs:

```text
GMAIL_SEND_*      GMAIL_REPLY_*     GMAIL_DELETE_*    GMAIL_TRASH_*
STRIPE_CREATE_*   STRIPE_UPDATE_*   STRIPE_CANCEL_*   STRIPE_REFUND
SLACK_SEND_*      SLACK_SCHEDULE_*  SLACK_DELETE_*
GITHUB_CREATE_*   GITHUB_UPDATE_*   GITHUB_DELETE_*   GITHUB_MERGE_*  GITHUB_PUSH_*
```

Pass `protected_prefixes=` to add your own. Read-only tools such as
`GMAIL_FETCH_EMAILS` and `GITHUB_GET_REPO` pass through untouched.

## Operating rules

1. Gate mutating tools only; leave reads alone.
2. Never execute on `pending`, `rejected`, `expired`, or a failed receipt.
3. Surface `approval_url` exactly as returned; do not build your own link.
4. Do not retry a denied action under a different tool slug or split amount.
5. Offer the undo link for every reversible action.
6. Keep secrets out of summaries and scope.

Full contract: `https://grant-approve.vercel.app/openapi.json`.

● Protected by Grant · Zero-custody consent infrastructure
