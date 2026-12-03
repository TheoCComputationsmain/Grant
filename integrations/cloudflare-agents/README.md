# Grant for Cloudflare Agents

A stateful Cloudflare Agent that asks a human before it sends, spends, publishes,
or deletes — then verifies the signed receipt, signs the agent handoff, and stages
a one-tap Ctrl+Z undo.

**Grant base URL:** `https://grant-approve.vercel.app`
**Remote MCP:** `https://grant-approve.vercel.app/api/mcp` (Streamable HTTP, JSON-RPC)
**OpenAPI 3.1:** `https://grant-approve.vercel.app/openapi.json`

Built on the official [`agents`](https://www.npmjs.com/package/agents) package and
plain Workers `fetch`. There is no Grant SDK, no proxy service, and no server-side
Grant secret beyond an optional workspace key.

## Files

```text
integrations/cloudflare-agents/
├── README.md
├── package.json
├── tsconfig.json
├── wrangler.jsonc
└── src/
    └── index.ts     # GrantAgent Durable Object + JSON-RPC client
```

## What it does

| Agent route | Grant MCP tool | Purpose |
| --- | --- | --- |
| `POST /approval` | `request_human_approval` | Create one scoped checkpoint; returns `approval_url` |
| `GET /approval/:requestId` | `check_approval_status` | Poll status and the signed receipt |
| `POST /handoff` | `sign_agent_handoff` | Sign agent identity + portable handoff receipt |
| `POST /handoff/verify` | `verify_agent_handoff` | Verify HMAC, identity, expiry, and scope bounds |
| `POST /delegation` | `mint_subagent_delegation` | Issue an attenuated child-agent token |
| `POST /rewind` | `preview_rewind` | Redacted blast radius + Ctrl+Z receipt id |
| `POST /rewind/:receiptId/undo` | `undo_rewind` | Signed compensating undo |

The Durable Object persists the last 20 pending approvals, the most recent
handoff receipt id, and the most recent rewind receipt id, so a reconnecting
client keeps its consent context across requests.

## Quick start

```bash
# From a checkout of the Grant repo
cd integrations/cloudflare-agents
npm install

# Optional: production workspace key (demo tier works without one)
npx wrangler secret put GRANT_API_KEY

npx wrangler dev
```

`wrangler dev` prints a local URL such as `http://localhost:8787`. Agents are
addressed by name:

```bash
curl -sS http://localhost:8787/agents/grant-agent/default
```

### 1. Ask for approval

```bash
curl -sS -X POST \
  http://localhost:8787/agents/grant-agent/default/approval \
  -H 'content-type: application/json' \
  -d '{
    "agent_name": "cloudflare-support-agent",
    "tool_name": "send_email",
    "summary": "Send one refund confirmation to a customer domain",
    "scope": {"argument_keys": ["subject", "body", "to"], "recipient_count": 1},
    "workspace": "public"
  }'
```

The response is `202` with `request_id`, `approval_url`, `status`, and
`expires_at`. Put `approval_url` in the agent's normal reply and stop. Do not run
the outbound tool while the status is `pending`.

### 2. Poll the signed decision

```bash
curl -sS \
  http://localhost:8787/agents/grant-agent/default/approval/<request_id>
```

Proceed only when `status` is `approved` and the returned `signed_receipt`
verifies. The MCP status tool already runs Grant's receipt verification and
returns `receipt_verified`.

### 3. Sign the handoff

```bash
curl -sS -X POST \
  http://localhost:8787/agents/grant-agent/default/handoff \
  -H 'content-type: application/json' \
  -d '{
    "from_agent": "cloudflare-planner",
    "to_agent": "cloudflare-researcher",
    "allowed_actions": ["search_docs", "summarize"],
    "max_spend_usd": 2,
    "ttl_minutes": 30,
    "scope": {"ticket": "ops_42"}
  }'
```

Returns `agent_identity_id`, `handoff_receipt_id`, `scope_digest`,
`hmac_signature`, and the portable `handoff_receipt`. The raw scope object is
hashed and never stored or returned.

### 4. Stage Ctrl+Z

```bash
curl -sS -X POST \
  http://localhost:8787/agents/grant-agent/default/rewind \
  -H 'content-type: application/json' \
  -d '{
    "service_type": "approval",
    "source_id": "<request_id>",
    "action": "send_email",
    "summary": "Undo one outbound email",
    "scope": {"argument_keys": ["subject", "body", "to"]},
    "before": {"status": "approved"},
    "after": {"status": "sent"},
    "reversibility_minutes": 60
  }'
```

Then expose the returned `approval_url` to the user. The actual undo is
`POST /rewind/<receipt_id>/undo`, which emits the signed compensating receipt.
`POST /v1/rewind/preview` is the live production stage route; there is no
separate `/v1/rewind/stage` endpoint.

## Using the agent from another Worker

Bind the Durable Object and call it through `routeAgentRequest`, or use the
Agent client from `agents/client`:

```ts
import { AgentClient } from "agents/client";

const client = new AgentClient({
  agent: "grant-agent",
  name: "default",
  host: "grant-cloudflare-agent.example.workers.dev",
});

const checkpoint = await client.call("requestApproval", {
  agent_name: "shop-agent",
  tool_name: "issue_refund",
  summary: "Refund order ORD-4821 for 48 USD",
});
```

`GrantAgent` exposes `requestApproval`, `checkApproval`, `signHandoff`,
`verifyHandoff`, `mintDelegation`, `previewRewind`, and `undoRewind` as methods
over the HTTP routes above; call them directly from another Durable Object or
through the Worker fetch handler.

## Zero-custody contract

Only these values leave the Worker:

- agent names, tool names, and a short human-readable summary
- argument **key names**, counts, and opaque correlation ids
- amount/velocity bounds needed for delegation
- redacted scope, before, and after objects

Sensitive keys (`token`, `secret`, `password`, `api_key`, `authorization`,
`card`, `cvv`, `body`, `message`, `content`, `email`, `phone`) are dropped by
`redactScope` before the JSON-RPC call. Never pass credentials, card numbers,
raw message bodies, or customer PII in `scope`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GRANT_BASE_URL` | `https://grant-approve.vercel.app` | Grant host; must be HTTPS |
| `GRANT_API_KEY` | empty | `gr_live_...` workspace key, stored with `wrangler secret` |
| `GRANT_WORKSPACE` | `public` | Receipt workspace label |

The public demo tier is rate-limited to 20 calls/hour. Mint a key at
`https://grant-approve.vercel.app/start` for production.

## Deploy

```bash
npx wrangler deploy
npx wrangler tail
```

The `v1` migration creates the `GrantAgent` Durable Object with SQLite storage.
Change the migration tag only when you add new Durable Object classes.

## Design notes

- **Checkpoint first.** The Worker never executes the protected tool itself.
  It returns the approval link and the agent runtime resumes after the human
  decision.
- **Verify, don't trust.** A non-empty receipt must pass
  `POST /v1/receipts/verify` before an action proceeds.
- **Handoff is portable.** The `handoff_receipt` is a signed token the receiver
  can verify independently; verification exposes digests, never raw scope.
- **Undo is explicit.** Rewind previews store only hashes and a blast-radius
  count; the undo itself is a separate, signed, human-triggered call.
- **Fail closed.** MCP errors become `502` responses and no local action runs.

Full contract: `https://grant-approve.vercel.app/openapi.json`.

● Protected by Grant · Zero-custody consent infrastructure
