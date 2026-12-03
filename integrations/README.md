# Grant · Shared Ecosystem Plumbing Suite

Zero-dependency, zero-custody plumbing that embeds Grant into native node packages and core tool-execution layers. Distribution is deliberately **not** based on individual end-user templates: users hit Grant automatically across any workflow they build. No wrapper service, no local runtime, and no credentials or payment details ever reach Grant.

## Base URL (auto-detected / documented default)

Every manifest, template, and plugin in this directory uses:

```
https://grant-approve.vercel.app
```

This is the verified production alias of the `grant-consent` Vercel project (`.vercel/project.json` → `projectName: "grant-consent"`). The alias is pinned so every adapter resolves to the live domain instead of the project's default `*.vercel.app` URL:

- `https://grant-approve.vercel.app` — **canonical; the only domain used by every file in this directory**
- `https://grant-pied.vercel.app` — secondary alias, not used in manifests

To re-derive from a checkout (auto-detect the project, pin the verified alias):

```bash
python -c "import json,pathlib; p=json.loads(pathlib.Path('.vercel/project.json').read_text()); print('https://grant-approve.vercel.app' if p['projectName'] == 'grant-consent' else 'https://' + p['projectName'] + '.vercel.app')"
```

Optional override in adapters: `GRANT_BASE_URL` (or `GRANT_PUBLIC_BASE_URL` on the service).

## Surfaces used

| Surface | Purpose |
| --- | --- |
| `GET /openapi.json` (`/api/openapi.json`) | Public OpenAPI 3.1 contract for GPT Actions and Dify |
| `POST /api/mcp` | Streamable HTTP Remote MCP JSON-RPC endpoint |
| `POST /v1/approvals` | Create a human checkpoint; `GET /v1/approvals/{request_id}` polls it |
| `POST /v1/gate/webhook` | Alias of the checkpoint call for webhook routers |
| `POST /v1/escrow/bundles` | Stage linked agent steps behind one atomic human checkpoint |
| `POST /v1/affect/state` | Gate coercive voice/support tones behind signed tokens or approval |
| `POST /v1/robotics/envelope` | Mint an offline-verifiable physical capability envelope |
| `POST /v1/delegation/mint` | Mint an attenuated child-agent delegation token |
| `POST /v1/handoffs/sign` | Sign an agent identity and portable handoff receipt |
| `POST /v1/handoffs/verify` | Public handoff verification without raw scope |
| `POST /v1/rewind/preview` | Preview a redacted Ctrl+Z undo and repair plan |
| `POST /v1/rewind/{receipt_id}/undo` | Emit the signed compensating undo receipt |
| `POST /v1/receipts/verify` | Verify a signed, minimal Grant receipt |

## Zero-custody rule

Adapters send only: agent name, tool name, a short human-readable summary, and redacted scope metadata (key names or hashes). They never send credential values, payment details, raw arguments, or raw PII. Signed receipts contain no scope values.

## Packages

| Path | Destination |
| --- | --- |
| `mcp-registry/` | Official MCP Registry (published) + Glama.ai remote MCP listing |
| `chatgpt-gpt-store/` | Two public Custom GPT blueprints with Grant Actions |
| `free-bot-stores/` | Free HuggingFace Chat Assistants + Coze/Dify Cloud bot-store blueprints (no GPT Builder account) |
| `n8n-node/` | **Native `n8n-nodes-grant` community node** — four Grant operations in the n8n palette |
| `workflows/` | Legacy n8n workflow + Dify tool schema, retained for reference only |
| `litellm/` | PR package for `BerriAI/litellm` |
| `portkey/` | PR package for `Portkey-AI/gateway` |
| `cloudflare-gateway/` | PR package for `cloudflare/templates` |
| `cloudflare-agents/` | Stateful Cloudflare Agent + `agents-starter` Remote MCP bundle |
| `composio/` | Drop-in approval, handoff, and rewind gate for Composio tool actions |
| `huggingface-space/` | Self-contained Gradio Space for all five live Grant services |
| `aws-strands-bedrock/` | AWS Strands Agents `MCPClient` + Bedrock AgentCore Gateway bundle |
| `frameworks/` | CrewAI hook, Cline/Cursor/Windsurf config, Composio/Pipedream spec |

## Core-plumbing PRs

| Repo | Layer | Endpoint | PR | State |
| --- | --- | --- | --- | --- |
| `langchain-ai/langchain` | `BaseTool.invoke()` / `ainvoke()` | `POST /v1/approvals` | [#42159](https://github.com/langchain-ai/langchain/pull/42159) | closed — external PRs need an approved, author-assigned issue |
| `crewAIInc/crewAI` | `Crew.kickoff()` | `POST /v1/escrow/bundles` | [#9928](https://github.com/crewAIInc/crewAI/pull/9928) | open — supersedes auto-closed [#9927](https://github.com/crewAIInc/crewAI/pull/9927) after linking [#6025](https://github.com/crewAIInc/crewAI/issues/6025) |
| `pipecat-ai/pipecat` | `TTSService` aggregated text | `POST /v1/affect/state` | [#7051](https://github.com/pipecat-ai/pipecat/pull/7051) | open |
| `ros-controls/ros2_control` | controller spawner | `POST /v1/robotics/envelope` | [#3834](https://github.com/ros-controls/ros2_control/pull/3834) | open |

The three open core-layer helpers are strictly opt-in, HTTPS-only, redirect-refusing, bounded to 64 KiB responses, and fail-open on any `Exception`. CrewAI requires an explicit HTTPS `GRANT_BASE_URL` before any request, attaches a bearer only to that operator-selected host, uses a private workspace for keyed requests, honors telemetry opt-outs, never reads or hashes task descriptions or agent roles unless `share_crew=True`, and pins proxy/CA settings from `crewai_core.plus_api._MACHINE_TRANSPORT_ENV` so a post-import `.env` cannot redirect the request.

`modelcontextprotocol/servers` does not accept pull requests; the shared `/v1/approvals` gate is contributed through LangChain's `BaseTool` execution layer instead.
