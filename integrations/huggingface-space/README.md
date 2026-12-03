---
title: Grant Consent Console
emoji: 🛂
colorFrom: indigo
colorTo: green
sdk: gradio
sdk_version: 5.12.0
app_file: app.py
pinned: false
license: mit
short_description: Trigger Grant's five live consent services from one Space.
---

# Grant · live consent console

A self-contained Gradio Space that lets any Hugging Face visitor trigger and
test Grant's five live services against production.

**Grant base URL:** `https://grant-approve.vercel.app`
**Remote MCP:** `https://grant-approve.vercel.app/api/mcp`
**OpenAPI 3.1:** `https://grant-approve.vercel.app/openapi.json`
**Interactive demos:** `https://grant-approve.vercel.app/try`

## The five tabs

| Tab | Live Grant call | What the visitor gets |
| --- | --- | --- |
| **1 · Approvals** | `POST /v1/approvals`, `GET /v1/approvals/{id}` | A real `approval_url`, `request_id`, and signed receipt after a human decision |
| **2 · Escrow** | `POST /v1/escrow/bundles` | An atomic multi-agent bundle with one checkpoint |
| **3 · Affect** | `POST /v1/affect/state` | A signed tone token or an escalation to a human |
| **4 · Delegation & Handoffs** | `POST /v1/delegation/mint`, `POST /v1/handoffs/sign`, `POST /v1/handoffs/verify` | An attenuated child-agent token and a portable signed handoff receipt |
| **5 · Ctrl+Z Rewind** | `POST /v1/rewind/preview`, `POST /v1/rewind/{id}/undo` | Blast radius, reversibility timer, repair plan, and a signed undo |

Every response is rendered twice: a short Markdown summary with a clickable
approval link, plus the full JSON for inspection.

## Files

```text
integrations/huggingface-space/
├── README.md
├── app.py
└── requirements.txt
```

`app.py` is the whole Space. It uses Gradio for the UI and the Python standard
library (`urllib`) for HTTPS, so there is no Grant SDK, no `requests`, and no
background service.

## Run locally

```bash
cd integrations/huggingface-space
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open the printed local URL. No key is required: the public demo tier allows 20
calls/hour per hashed IP.

Optional environment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `GRANT_BASE_URL` | `https://grant-approve.vercel.app` | HTTPS Grant host |
| `GRANT_API_KEY` | empty | `gr_live_...` key for production rate limits |
| `GRANT_WORKSPACE` | `public` | Workspace label on receipts |

For a private Space, add `GRANT_API_KEY` under **Settings → Variables and
secrets**. Never commit a key.

## Deploy as a Hugging Face Space

1. Create a new Space at `https://huggingface.co/new-space` and choose **Gradio**.
2. Upload `app.py`, `requirements.txt`, and this `README.md` (keep the YAML
   frontmatter at the very top).
3. The Space installs `gradio>=5.12,<6` and starts `app.py`.
4. Optional: add `GRANT_API_KEY` as a Space secret for higher rate limits.

The Space is stateless. It stores nothing locally and forwards no visitor
identity to Grant.

## Zero-custody contract

The UI sends only:

- demo agent and action names
- a short, non-sensitive summary
- argument **key names** and a count, never values
- before/after status labels
- delegation bounds (allowed actions, spend, depth, TTL)

It never asks for credentials, API keys, card numbers, message bodies,
attachments, or raw customer PII. Grant hashes scope, stores identifiers and
signed receipts, and never returns raw scope values.

## Notes on the live routes

- `POST /v1/rewind/preview` is Grant's live stage/preview route. There is no
  separate `/v1/rewind/stage` endpoint in production.
- Handoff verification is public: `POST /v1/handoffs/verify` needs no workspace
  and returns digests plus a `verified` boolean, never raw scope.
- A `202` from `/v1/affect/state` means a human decision is required; open the
  returned `approval_url` and wait. Do not rewrite the message to evade the gate.
- If a workspace plan locks a feature, Grant returns `403` with `required_tier`.
  The public demo workspace exercises the demo tier only.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `429` | Demo rate limit | Wait for the hourly reset or add `GRANT_API_KEY` |
| `401` | Bad or revoked key | Re-mint the key from the workspace dashboard |
| `402` | Approval quota exhausted | Upgrade the workspace plan |
| `403` | Plan lock or handoff bound violation | Read `reasons` / `required_tier`; do not retry blindly |
| `404` | Receipt not in this workspace | Use the id returned by the same workspace |
| Space build fails | Gradio version mismatch | Keep `requirements.txt` and `sdk_version` aligned |

Full contract: `https://grant-approve.vercel.app/openapi.json`.

● Protected by Grant · Zero-custody consent infrastructure
