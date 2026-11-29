# Grant gateway starter kits (v2.5)

Two minimal, copy-paste examples show the **strict opt-in** and **auto-repair** patterns for the gateways in this repo:

| Kit | Use with | Example |
| --- | --- | --- |
| Python / LiteLLM | `integrations/litellm/grant_guardrail.py` | `python/grant_guardrail_example.py` |
| TypeScript / Portkey | `integrations/portkey/index.ts` | `typescript/grant_plugin_example.ts` |

Both kits are inert until you explicitly configure them. Neither sends raw argument keys, argument values, credentials, or PII to Grant.

## Strict opt-in (required)

Set **both** an enable signal and a target/credential:

- LiteLLM: `enabled=True` or `GRANT_ENABLED=1`, plus `GRANT_API_KEY` or `grant_base_url` / `GRANT_BASE_URL`.
- Portkey: `grantEnabled: true` or `GRANT_ENABLED=1`, plus `grantBaseUrl` / `GRANT_BASE_URL` or `grantApiKey` / `GRANT_API_KEY`.

`GRANT_ENABLED=false` (or `enabled: false` / `grantEnabled: false`) always wins. With no target and no key, Portkey returns a normal disabled verdict and makes **zero** requests; LiteLLM refuses to construct.

```bash
export GRANT_ENABLED=1
export GRANT_API_KEY="gr_live_..."
export GRANT_BASE_URL="https://grant-approve.vercel.app"   # optional when a key is set
export GRANT_LOCAL_HMAC_SECRET="$(openssl rand -hex 32)"   # stable HMAC across restarts
export GRANT_AUTO_REPAIR=1                                 # optional repair plans
```

## Shared v2.5 guarantees

- **HTTPS-only:** `GRANT_BASE_URL` must be `https://`. Only exact `http://localhost[:port]` is allowed for local development. `http://localhost.evil.example`, userinfo, and non-HTTP(S) schemes are rejected before any connection.
- **Redirects refused:** LiteLLM uses an `httpx` transport that converts 3xx to a local error; Portkey uses `fetch(..., { redirect: 'manual' })` and treats 3xx as an error.
- **64 KiB cap:** responses are bounded by `content-length` and a counting byte reader before JSON parsing. Overflow becomes a normal fail-open/fail-closed outcome (LiteLLM) or an error verdict (Portkey), never a host crash.
- **HMAC only:** scope contains a tool call id, an argument key **count**, and `arguments_hmac_sha256` keyed by `GRANT_LOCAL_HMAC_SECRET` → `GRANT_API_KEY` → an ephemeral Web Crypto/`secrets` key. No key names or values leave the process.
- **Broad exception safety:** every unexpected exception is converted to the adapter's normal verdict/exception shape.

## Auto-repair (opt-in)

Set `GRANT_AUTO_REPAIR=1` (or `auto_repair: true` / `autoRepair: true`). When Grant rejects or rewinds a protected call and returns a receipt id (`rewind_receipt_id`, `receipt_id`, or similar), the adapter calls:

```text
POST /v1/rewind/{receipt_id}/auto-repair
```

The request carries only redacted scope metadata. The allowlisted, length-bounded `repair_plan` is attached to the LiteLLM exception (`exc.repair_plan`, `exc.auto_repair`) or the Portkey verdict (`data.repair_plan`, `data.auto_repair_status`). No receipt id and no opt-in means a clean no-op; repair failures never change the approval decision or crash the host.
