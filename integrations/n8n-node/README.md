# n8n-nodes-grant

Native n8n community node for [Grant](https://grant-approve.vercel.app). It adds
human-in-the-loop plumbing directly to the n8n node palette, so every workflow
you build can use Grant without importing a template or wiring raw HTTP nodes.

## Operations

| Operation | Grant endpoint | What it does |
| --- | --- | --- |
| Human Approval Checkpoint | `POST /v1/approvals` | Stages one tool/agent action behind a Grant pop-up and returns an approval URL and signed receipt when decided. |
| Atomic Multi-Agent Escrow | `POST /v1/escrow/bundles` | Stages numbered linked steps behind one all-or-nothing human checkpoint. |
| Affect Anti-Manipulation Check | `POST /v1/affect/state` | Returns a signed affect token for safe tones; escalates `urgent`/`assertive` above `0.65` intensity for approval. |
| Robotics Safety Envelope | `POST /v1/robotics/envelope` | Mints a compact HMAC-signed capability token for offline edge verification. |

## Zero setup

- Default base URL: `https://grant-approve.vercel.app`
- No API key is required. Anonymous demo mode uses the public endpoint.
- If `GRANT_API_KEY` is present in the n8n process environment, it is used
  automatically. A node-level API key overrides it.
- Every operation fails open if the Grant endpoint is unreachable, so adding
  the node never becomes a new single point of failure.

## Zero custody

The node does not send argument values, credentials, payment details, raw PII,
or raw transcript text to Grant. It sends logical action labels plus:

- sorted argument **key digests** (SHA-256, truncated),
- value **type descriptors**, not values,
- one canonical `scope_hash` for correlation,
- hashed workspace identifiers for robotics envelopes.

## Build

```bash
npm install
npm run build
```

The compiled node is emitted to `dist/` and declared in `package.json` under
`n8n.n8nNodesApiVersion: 1` and `n8n.nodes`.

## Install in n8n

Community nodes are installed from npm:

```bash
npm install n8n-nodes-grant
```

Then restart n8n and search the node palette for **Grant**.

## Publish

The package has **zero runtime dependencies**; `n8n-workflow`, TypeScript, and
Node type definitions are dev-only. Publishing is gated by `prepublishOnly`,
which runs a clean TypeScript build first:

```bash
npm publish --access public
```
