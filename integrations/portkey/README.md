# Grant plugin for Portkey AI Gateway · v2.5 hardened upstream PR package

**Target repo:** `Portkey-AI/gateway`
**Proposed path:** `plugins/grant/` containing `index.ts`, `manifest.json`, `index.test.ts`
**Function id:** `index` — Portkey's `plugins/build.ts` imports `./<plugin>/<functionId>`, so the id must match the TypeScript filename.

`verdict: true` means the request may continue. A pending Grant checkpoint returns `verdict: false` with `data.approval_url`, `data.request_id`, and `data.signed_receipt`, so the caller can render the Grant popup and retry. No new dependency: global `fetch`, `AbortController`, and Web Crypto only.

## Strict opt-in and transport security (v2.5)

The plugin **never runs silently**. It only performs network egress when you explicitly configure `grantBaseUrl` (or `GRANT_BASE_URL`) **or** `grantApiKey` (or `GRANT_API_KEY`). If neither is present, the handler returns a normal `verdict: true` verdict with `data.status: "disabled"` and makes zero requests. `GRANT_ENABLED=false` (or `grantEnabled: false`) disables it even when credentials are present.

- **HTTPS-only:** `grantBaseUrl` must use `https://`. The only plain-HTTP exception is exact `http://localhost` with an optional port; `http://localhost.evil.example`, `http://127.0.0.1`, userinfo, other schemes, and URLs with query/fragment are rejected before any fetch.
- **Redirects refused:** every fetch uses `redirect: 'manual'`; any 3xx is treated as an error. Redirects are never followed, so the API key and receipt cannot be relayed.
- **64 KiB cap:** `content-length` is checked first, then `response.body.getReader()` counts bytes before `JSON.parse`. Oversized responses produce a normal error verdict with `data.status: "error"`; they never crash the gateway.
- **Broad exception safety:** any exception in config, fetch, HMAC, JSON parsing, or repair returns a normal `PluginHandlerResponse` with `error` and `data.error_message`.
- **HMAC digests only:** the old `argument_keys`/`arguments_sha256` fields are gone. `scope` contains only `tool_call_id`, `argument_key_count`, and `arguments_hmac_sha256`, a real Web Crypto HMAC-SHA256 over canonicalized arguments. Key precedence is `GRANT_LOCAL_HMAC_SECRET` → `GRANT_API_KEY` → a module-level random key created with `crypto.getRandomValues` (never `Math.random`). Raw keys, values, credentials, and PII are never sent.

## Gateway config after merge

```json
{
  "guardrails": [
    {
      "id": "grant-approval",
      "type": "guardrail",
      "checks": [
        {
          "id": "grant.index",
          "parameters": {
            "grantEnabled": true,
            "grantBaseUrl": "https://grant-approve.vercel.app",
            "protectedTools": ["*"],
            "agentName": "portkey-gateway",
            "workspace": "production",
            "timeoutMs": 2000,
            "autoRepair": false
          }
        }
      ],
      "config": {
        "default:on": true,
        "on_fail": "block"
      }
    }
  ]
}
```

Use both hooks:

```yaml
beforeRequestHook: [grant-approval]
afterRequestHook: [grant-approval]
```

`grantEnabled: true` is an explicit opt-in but is not sufficient by itself: provide `grantBaseUrl` or `grantApiKey`. With a key alone, the plugin uses the documented HTTPS host `https://grant-approve.vercel.app`. Optional API key: set `credentials.grantApiKey` (or `GRANT_API_KEY` in the gateway environment). Without it, Grant allows 20 calls/hour in demo mode.

### Auto-repair

Set `autoRepair: true` (or `GRANT_AUTO_REPAIR=1`) to request a machine-readable repair plan when a protected call is rejected or rewound and Grant supplied a receipt id (`rewind_receipt_id`, `receipt_id`, or similar). The plugin calls `POST /v1/rewind/{receipt_id}/auto-repair` with the same redacted scope only; the allowlisted, length-bounded plan is returned in `data.repair_plan` with `data.auto_repair_status`. No receipt id or disabled flag means a clean no-op, and a repair failure never changes the approval verdict or crashes the host.

## Local development

```bash
git clone https://github.com/Portkey-AI/gateway.git
cd gateway
mkdir -p plugins/grant
cp integrations/portkey/index.ts plugins/grant/index.ts
cp integrations/portkey/manifest.json plugins/grant/manifest.json
cp integrations/portkey/index.test.ts plugins/grant/index.test.ts
# add {"grant": ["plugins/grant"]} entry to conf.json plugins_enabled if required by your fork
npm run build-plugins
npm run test:plugins
npx tsx --test plugins/grant/index.test.ts
```

## PR checklist for Portkey-AI/gateway

1. Branch from `main`: `git checkout -b feat/grant-approval-plugin`.
2. Add `plugins/grant/index.ts`, `plugins/grant/manifest.json`, and `plugins/grant/index.test.ts`. Keep the function id equal to the filename (`index`).
3. Register `grant` in `conf.json` → `plugins_enabled` so `plugins/build.ts` generates the `grant.index` import. Do not add an npm dependency.
4. Add a short section to `plugins/README.md` listing the new plugin and the config snippet above.
5. Run `npm run build-plugins && npm run test:plugins`; include the output in the PR description.
6. Open **https://github.com/Portkey-AI/gateway/pulls** with title *Add Grant zero-custody human approval guardrail plugin*. State that the endpoint is `https://grant-approve.vercel.app/v1/approvals`, that the gate is strictly opt-in, HTTPS-only, redirect-refusing, 64 KiB-capped, HMAC-only, and that verdict semantics are unchanged.
7. Include a note that pending approvals do not execute the protected tool, that opt-in auto-repair uses `POST /v1/rewind/{receipt_id}/auto-repair`, and that signed receipts are verified by Grant's `/v1/receipts/verify` endpoint downstream.

No fabricated test results, paid reviewers, or fake traffic.
