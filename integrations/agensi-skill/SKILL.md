---
name: grant-consent
description: Add human-in-the-loop approvals, signed agent identity and handoff receipts, scoped sub-agent delegation, atomic multi-agent escrow, affect guardrails, and Ctrl+Z rewind to any agent using Grant's hosted Remote MCP server or HTTP API. Use when an agent is about to send, spend, refund, publish, delete, transfer work to another agent, or act on someone's behalf.
license: MIT
metadata:
  homepage: https://grant-approve.vercel.app
  repository: https://github.com/TheoCComputationsmain/Grant
  mcp_endpoint: https://grant-approve.vercel.app/api/mcp
---

# Grant â€” consent, identity, and handoff infrastructure for agents

Grant adds one quiet human checkpoint to agent actions and returns signed, verifiable proof. There is no package to install and no SDK required: use the hosted Remote MCP server or the plain HTTP API.

- **Base URL:** `https://grant-approve.vercel.app`
- **Remote MCP:** `https://grant-approve.vercel.app/api/mcp`
- **OpenAPI 3.1:** `https://grant-approve.vercel.app/openapi.json`
- **Docs:** `https://grant-approve.vercel.app/docs`
- **Interactive demos:** interactive demo available from the Grant docs site
- **Source:** `https://github.com/TheoCComputationsmain/Grant`

Grant never sees credentials, payment details, or raw PII. It records identifiers, salted digests, signed permissions, and redacted summaries. Scope values that look like keys, tokens, passwords, or email addresses are redacted before storage and display.

## Send Human-Verified Agent Proposals, Emails & PRs (`grant-approve.vercel.app/v/{id}`) â€” Prove human sign-off on outbound agent messages and let recipients counter-sign in one click.

Use `create_verified_handoff` (MCP) or `POST /v1/verified-handoffs` when an agent sends an external proposal, email, quote, invoice, or PR. Grant returns a public, cryptographic verification link the recipient can review and counter-sign in one tap (no account required).

```bash
curl -sS https://grant-approve.vercel.app/v1/verified-handoffs \
  -H 'content-type: application/json' \
  -d '{
    "agent": "sales-agent",
    "sender_name": "Avery",
    "recipient": "client@example.com",
    "action_summary": "Proposal: Q2 design sprint",
    "payload": "Hi â€” attached is the approved proposal for the Q2 design sprint."
  }'
```

Response includes `verify_url` (`https://grant-approve.vercel.app/v/{id}`), `payload_sha256`, `audit_signature`, and a ready-to-send `share_message`. Paste the link into the email/PR/message. Grant stores only a redacted recipient label, a sanitized payload preview (secrets/PII redacted), and cryptographic hashes. External verified handoffs are unlimited free.

## When to use Grant

Call Grant immediately before an agent:

- sends a message, email, or notification on someone's behalf
- spends money, issues a refund, or changes a subscription
- publishes, deletes, or transfers a record
- hands work to another agent or sub-agent
- takes a high-pressure or coercive tone with a person

If the action is reversible, also create a rewind receipt so a human can undo it.

## 1. Human-in-the-loop approvals

Create one scoped checkpoint. Put the returned `message` (or `approval_url`) in the agent's normal reply, then verify the signed receipt before continuing.

```bash
curl -sS https://grant-approve.vercel.app/v1/approvals \
  -H 'content-type: application/json' \
  -d '{
    "agent": "support-agent",
    "action": "refund_order",
    "summary": "Refund order ord_42 for $48.00",
    "scope": {"order_id": "ord_42", "amount": 48},
    "workspace": "support",
    "ttl_minutes": 30
  }'
```

Then read the decision:

```bash
curl -sS https://grant-approve.vercel.app/v1/requests/<request_id>
```

The receipt is HMAC-signed. Verify it at `POST /v1/permissions/verify`. If the human declines, stop; do not retry the action under a different name.

## 2. Real-world Ctrl+Z rewind and auto-repair

Preview the blast radius, then offer a one-tap compensating undo and a deterministic repair plan.

```bash
curl -sS https://grant-approve.vercel.app/v1/rewind/preview \
  -H 'content-type: application/json' \
  -H 'Idempotency-Key: undo-refund-ord_42' \
  -d '{
    "service_type": "approval",
    "source_id": "req_abc",
    "action": "refund_order",
    "summary": "Rewind one scoped refund",
    "scope": {"order_id": "ord_42"},
    "before": {"status": "pending"},
    "after": {"status": "refunded"},
    "reversibility_minutes": 60
  }'
```

- `POST /v1/rewind/{receipt_id}/undo` emits the signed Ctrl+Z receipt.
- `POST /v1/rewind/{receipt_id}/auto-repair` emits a machine-readable repair blueprint.

Only the before/after digests and a redacted blast radius are stored.

## 3. Signed agent identity, handoff receipts, and scoped delegation

Grant natively signs agent identities and tamper-proof handoff receipts (formerly AgentGrid), and issues monotonically attenuated sub-agent delegation tokens.

### Sign a handoff receipt

```bash
curl -sS https://grant-approve.vercel.app/v1/handoffs/sign \
  -H 'content-type: application/json' \
  -d '{
    "from_agent": "planner",
    "to_agent": "researcher",
    "allowed_actions": ["search_docs", "summarize"],
    "max_spend_usd": 2.0,
    "ttl_minutes": 30,
    "scope": {"ticket": "ops_42"},
    "workspace": "ops"
  }'
```

The response includes `agent_identity_id`, `handoff_receipt_id`, `from_agent`, `to_agent`, `scope_digest`, `hmac_signature`, and the portable `handoff_receipt`. The raw scope object is hashed and never stored or returned.

### Verify a handoff receipt

```bash
curl -sS https://grant-approve.vercel.app/v1/handoffs/verify \
  -H 'content-type: application/json' \
  -d '{
    "handoff_receipt": "<receipt>",
    "to_agent": "researcher",
    "action": "summarize",
    "spend_usd": 0
  }'
```

`verified: true` means the HMAC, identity, expiry, and requested scope are intact. On `403`, read `reasons` (`receipt_expired`, `to_agent_mismatch`, `action_not_allowed`, `spend_exceeds_bound`, `signature_mismatch`) and stop the handoff. Verification is public and never reveals raw scope values.

### Mint and verify scoped delegation

```bash
curl -sS https://grant-approve.vercel.app/v1/delegation/mint \
  -H 'content-type: application/json' \
  -d '{
    "parent_agent": "planner",
    "child_agent": "researcher",
    "allowed_actions": ["search_docs", "summarize"],
    "max_spend_usd": 2.0,
    "max_depth": 1,
    "ttl_minutes": 30,
    "workspace": "ops"
  }'
```

Children can only receive stricter actions, spend, depth, and TTL than their parent. Verify a child action with `POST /v1/delegation/verify`; bound violations create a Delegation Escalation human checkpoint.

Read any receipt at `GET /v1/handoffs/records/{id}` or `GET /v1/delegation/records/{id}`.

## 4. Atomic multi-agent escrow

Stage a multi-agent chain behind one human decision: `BEGIN â†’ APPROVE â†’ COMMIT / ROLLBACK`. Either every step commits or none does.

```bash
curl -sS https://grant-approve.vercel.app/v1/escrow/bundles \
  -H 'content-type: application/json' \
  -d '{
    "title": "Vendor onboarding chain",
    "workspace": "ops",
    "ttl_minutes": 30,
    "steps": [
      {"agent": "scout", "action": "fetch_terms", "summary": "Fetch vendor terms"},
      {"agent": "buyer", "action": "issue_po", "summary": "Issue purchase order"}
    ]
  }'
```

- `POST /v1/escrow/bundles/{id}/join` adds a conditional counterparty step before approval.
- `GET /v1/escrow/bundles/{id}` returns status and committed signed receipts.

Use escrow whenever two or more agents must act together and a partial commit would be unsafe.

## 5. Affect and anti-manipulation guardrails

Before sending a high-pressure message, request an affect state. Safe, low-intensity tones sign instantly; coercive, urgent, or high-intensity states escalate to a human.

```bash
curl -sS https://grant-approve.vercel.app/v1/affect/state \
  -H 'content-type: application/json' \
  -d '{
    "agent": "support-agent",
    "tone": "de-escalating",
    "intensity": 0.4,
    "context_summary": "Angry customer thread",
    "workspace": "support"
  }'
```

If Grant returns `202`, wait for the human decision at the returned `approval_url`. Do not rewrite the message to evade the guardrail.

## Connect through MCP

Grant is a zero-install Remote MCP server. Point any MCP-capable client at:

```
https://grant-approve.vercel.app/api/mcp
```

For the public demo, no key is required (rate-limited). For production, mint a `gr_live_...` key from the workspace dashboard and send `Authorization: Bearer gr_live_...`.

### Claude Code

```bash
claude mcp add --transport http grant https://grant-approve.vercel.app/api/mcp
```

Add `--header "Authorization: Bearer gr_live_..."` for a production key.

### Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "grant": {
      "url": "https://grant-approve.vercel.app/api/mcp"
    }
  }
}
```

### VS Code / Copilot

Add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "grant": {
      "type": "http",
      "url": "https://grant-approve.vercel.app/api/mcp"
    }
  }
}
```

### Any MCP client over JSON-RPC

```bash
curl -sS https://grant-approve.vercel.app/api/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

MCP tools:

| Tool | Purpose |
| --- | --- |
| `request_human_approval` | Create a scoped human checkpoint |
| `check_approval_status` | Read status and the signed receipt |
| `create_escrow_bundle` | Stage an atomic multi-agent chain |
| `request_affect_state` | Sign a safe tone or escalate coercion |
| `mint_subagent_delegation` | Issue an attenuated child-agent token |
| `verify_subagent_delegation` | Verify a child action and escalate on violations |
| `sign_agent_handoff` | Sign an agent identity and handoff receipt |
| `verify_agent_handoff` | Verify a handoff receipt without raw scope |
| `compile_policy` | Deterministically recommend caps and repairs |
| `preview_rewind` | Preview a redacted undo and reversibility timer |
| `undo_rewind` | Emit the signed Ctrl+Z receipt |
| `emit_auto_repair` | Emit the machine-readable repair blueprint |

## Operating rules for the agent

1. **Ask before irreversible actions.** Create a checkpoint, surface the message, and wait.
2. **Verify before continuing.** Treat a signed receipt or a `verified: true` handoff as the only permission to proceed.
3. **Never forge scope.** Do not rename an action, split a payment, or raise a bound to avoid a checkpoint.
4. **Stop on rejection.** A denied approval or failed handoff is final unless a human explicitly reopens it.
5. **Offer the undo.** For reversible actions, preview rewind and make Ctrl+Z available.
6. **Keep secrets out.** Send identifiers and scoped summaries, never credentials, card numbers, or raw PII.
7. **Report reasoning honestly.** Do not use urgency or emotional pressure to obtain consent.

## Troubleshooting

- `401` - missing or invalid `gr_live_...` key. Re-mint it from your workspace dashboard.
- `402` - approval quota exhausted. Wait for the reset window or contact your workspace admin.
- `403` - a feature is unavailable for this workspace, or a delegation/handoff bound failed. Read `reasons`.
- `404` - the receipt or record was not found in this workspace. Do not retry blindly.
- `429` - rate limited. Back off with jitter; do not loop.
- `400` on `/v1/handoffs/verify` - the receipt is malformed or its HMAC does not match. Request a new receipt.
Full contract: `https://grant-approve.vercel.app/openapi.json`.
