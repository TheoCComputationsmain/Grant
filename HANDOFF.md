# HANDOFF — Grant (as of 2026-12-18)

## Repo / deployment

- Repo: `https://github.com/TheoCComputationsmain/Grant.git` (`origin`, fetch/push)
- Branch: `main`
- Latest pushed commit: `3e64976` — `v4.9.2: Cashfree orders checkout sessions + order webhook support`
- Previous commits: `a55ab4e` (v4.9.1), `6ffbd75`, `42c230d`, `182c8e2`, `5be36b1`
- Production (Vercel): deployed from v4.9.2 and aliased to `https://grant-approve.vercel.app` (deployment reported as `grant-pied.vercel.app` / `grant-consent-jmgpp6fpo-theoccomputationsmain.vercel.app` ready, aliased to `grant-approve.vercel.app`).
- Live verification (v4.9.2): `GET https://grant-approve.vercel.app/pay/merchant?fn_hash=9fba7f42a2706092bfbab77a` returned `200 text/html; charset=utf-8`, `Cache-Control: no-store`, Cashfree JS SDK (`https://sdk.cashfree.com/js/v3/cashfree.js`), `Cashfree({ mode: "production" })`, `paymentSessionId` present, `redirectTarget: "_self"`, no `feature_not_enabled`, no unavailable fallback.
- No secrets were printed or committed. No `mira_*` files were touched.

## What is shipped (v4.9.2, committed/pushed/deployed)

### Cashfree Orders checkout (fixes disabled `/pg/links`)
- `grant/cashfree.py`
  - Added structured `CashfreeError(status_code, code, error_type)`.
  - Added `create_payment_order(...)` calling `POST {base}/pg/orders` (standard Cashfree Payment Gateway Orders).
  - Order payload includes `order_id`, `order_amount`, `order_currency`, `customer_details.customer_id`, `customer_details.customer_phone`, `order_meta.return_url`, `order_meta.notify_url`, `order_tags` (metadata/notes preserved).
  - Uses same headers: `x-client-id`, `x-client-secret`, `x-api-version` (+ request/idempotency headers).
  - Captures and validates `payment_session_id` from `/pg/orders` response; returns `payment_session_id`, `cf_order_id`, `order_id`, `mode`, `checkout_mode="orders"`.
  - `create_custom_payment_link(...)` now routes directly to Orders (legacy name/signature preserved).
  - `create_payment_link(...)` keeps `/pg/links` primary but auto-falls back to `/pg/orders` when link creation is gated/400 (`feature_not_enabled` / `PaymentLink_link_creation_api_failed` / HTTP 400). Combined fallback error preserves link diagnostic for existing test.
  - Added safe ID/session helpers (`_safe_order_id`, `_safe_customer_id`, `_safe_payment_session_id`).

### Checkout UX
- `main.py`
  - Added Cashfree Checkout page renderer (`_cashfree_checkout_page/_cashfree_checkout_response`) that auto-launches `Cashfree({ mode: "production"|"sandbox" }).checkout({ paymentSessionId, redirectTarget: "_self" })` with SDK `https://sdk.cashfree.com/js/v3/cashfree.js`. Zero extra click.
  - `/pay/topup`, `/pay/merchant`, `/pay/fee` render auto-launch checkout page when `payment_session_id` is present; keep 302 redirect for real `cashfree.com` link URLs; keep styled retry fallback (no raw unavailable dead-end).
  - Holiday checkout fallback (`/checkout/*` / `/checkout/{plan}`) handles Orders `payment_session_id` (no `created["link_url"]` KeyError) and falls back safely.
  - CSP updated to allow Cashfree checkout: script/connect/frame include `https://sdk.cashfree.com` / `https://*.cashfree.com`, img/form-action allow Cashfree.

### Webhook compatibility (Orders + Payment Links)
- `grant/monetization.py`
  - `verify_webhook_signature(...)` accepts legacy dot-hex format and real Cashfree Base64/HMAC format over `timestamp + raw` (also hex), strips optional `sha256=`; no timestamp freshness check (preserves existing tests).
  - Added `paid_event_from_payload(...)` to extract paid custom monetization events from flat payloads, Payment Gateway Orders (`PAYMENT_SUCCESS_WEBHOOK`, `data.order`/`data.payment`/`order_tags`), and Payment Link payloads (`data.link`/`link_notes`).
  - Maps `topup*` to `topup`; supports `verified_merchant`, `escrow_fee`, `handoff_fee`; ignores pending/failed/cancelled/partially-paid and plan-only events.
  - Preserves mapping for `fn_hash`/`target_ref`/`ref`, `kya_id`/`org_id`/`customer_id`, amount/currency, event IDs.
  - `create_topup_link`, `merchant_verify_link`, `create_fee_link` now pass `event_id/kya_id/target_ref/ref` notes, capture/store `payment_session_id`/`cashfree_mode`/`cf_order_id` in pending ledger metadata, and return checkout session fields.
- `grant/billing.py`
  - Normalizes ORDER + PAYMENT_LINK payload shapes (`_map/_notes/_first_text`-style nested lookup), supports `order_tags`, nested `order_meta`/`link_meta`, nested order/payment/link status/amount/email/id extraction.
  - `normalize_event` and `normalize_cashfree_receipt` accept paid order/payment-link success states and keep legacy behavior.
- `main.py`
  - `handle_billing_webhook` (`/v1/billing/webhook`, `/api/webhooks/cashfree`) detects custom paid events after signature verification and records them via `grant_monetization.record_paid_event(...)` (idempotent), returning `ok/applied/purpose/event_id/credited/duplicate`. Plan-tier billing path still runs for non-custom plan events.
  - `/v1/billing/cashfree-v42` refactored to use `paid_event_from_payload` + `record_paid_event`.
  - Inline escrow/handoff fee creation notes include `event_id`, `kya_id`, `target_ref`.

### Version bump (v4.9.2)
- Updated to `5.0.0`? **No — v4.9.2 is the shipped/deployed version.** (See dirty WIP below.)
- v4.9.2 version files committed: `main.py`, `server.json`, `pyproject.toml`, `api/edge.js`, `packages/grant-mcp-bridge-npm/package.json`, `packages/grant-mcp-bridge-pypi/pyproject.toml`, `packages/grant-browser/package.json`, and version-asserting tests.

### Tests added/updated for v4.9.2 (committed)
- `tests/test_billing.py`: Orders session creation payload/headers + returned `payment_session_id`; `/pg/links` 400 gating -> `/pg/orders` fallback; existing disabled-API diagnostic test preserved.
- `tests/test_cashfree_monetization_v420.py`: real Cashfree Base64-signed ORDER `PAYMENT_SUCCESS_WEBHOOK` credits topup; signed PAYMENT_LINK webhook activates `VERIFIED_MERCHANT`; merchant pay route checkout rendering test (later adjusted in WIP for v5 redirect spec).
- Full suite passed before v4.9.2 deploy: `GRANT_DEMO_LIMIT_PER_HOUR=1000 python -m pytest -q` → `342 passed, 19 warnings`.

## Current working tree (UNCOMMITTED v5.0.0 WIP — NOT deployed)

The user requested v5.0.0 Grant Beacon (two spec revisions). Work was started but **not completed**, **not fully tested**, and **not deployed**. The working tree is dirty and should be reviewed before committing.

### Modified files (dirty)
- `api/edge.js` — version bumped to 5.0.0 only (no DoH implementation).
- `main.py` — version bumped to 5.0.0; OpenAPI updated to include `/.well-known/grant-root.json` and `/dns-query`; added beacon helper functions (`_beacon_kya_tier`, `_apply_beacon_headers`, `_maybe_trigger_outreach_bg`); added routes for `GET /.well-known/grant-root.json`, `OPTIONS/GET/POST /dns-query`; added middleware headers `X-Grant-Beacon-DoH/Root/Gate` for MCP/fn/q paths; replaced `/pay/topup` and `/pay/merchant` with **302 redirects** to `/pay/plus` and `/pay/pro` (per latest v5 spec) and added `/pay/plus`, `/pay/pro`, `/pay/enterprise` USD Cashfree-order checkout routes.
- `packages/grant-browser/package.json`, `packages/grant-mcp-bridge-npm/package.json`, `packages/grant-mcp-bridge-pypi/pyproject.toml`, `pyproject.toml`, `server.json` — version bumped to 5.0.0.
- `tests/test_agent_discovery_v311.py`, `tests/test_meta_gateway_v490.py`, `tests/test_neon_cold_vault_v460.py`, `tests/test_v2_5_resilience.py`, `tests/test_verified_handoffs_v280.py` — version assertions bumped to 5.0.0.
- `tests/test_cashfree_monetization_v420.py` — changed `test_pay_merchant_renders_cashfree_checkout_page` to `test_pay_merchant_redirects_to_pro_v5` (matches new redirect spec; conflicts with deployed v4.9.2 behavior).
- `tests/test_mesh_first_v470.py` — replaced old merchant-pay render/redirect tests with redirect-to-plus/pro tests (matches new redirect spec).

### New untracked files (WIP)
- `grant/beacon.py` — new Grant Beacon module (Ed25519 signing via PyNaCl, Blake3 commitment via `blake3` package, gStamp mint/verify, gPass mint/verify, in-memory sequence/day counters, DNS JSON resolver + minimal RFC8484 wire parse/build, root key document). Uses env `GRANT_BEACON_SIGNING_KEY` (hex seed) or deterministic fallback derived from `GRANT_ID_SECRET`/default anchor. **No DB on hot path.**
- `grant/outreach.py` — deduped outreach trigger (30-day per org/domain lock), domain extraction from User-Agent URL patterns, DB-backed `grant_outreach_events` table, AWS SES send when configured (`GRANT_OUTREACH_SES_ENABLED`, `GRANT_OUTREACH_FROM_EMAIL`, `GRANT_OUTREACH_TO_EMAIL`, AWS region vars); safe dry-run/log mode otherwise.
- `grant/toll.py` — zero-custody metered toll prototype (DB tables for meter receipts/state; no prepaid cash balance). Tracks $0.002/resolution and $0.05/commit micros, $10 buffer / 5000 passages, settlement unlock via event id. **Not wired into enforcement paths yet.**

## Known pending bugs / gaps (important)

1. **v5 is not complete or deployable as-is.** Do not deploy current dirty tree without review.
2. **Spec pivot happened mid-build.** First v5 request (merchant/topup paid tiers) differs from second v5 request (USD Plus/Pro/Enterprise $50/$500/$5500, /pay/topup->/pay/plus, /pay/merchant->/pay/pro, zero-custody $0.002 metered toll with 402 on $10). Code is partially aligned to second spec.
3. **MCP `grant_beacon_dns` tool not injected into tools/list.** `_fix_tools.py` was created then deleted; the tool list in `main.py` was not actually patched to include `grant_beacon_dns`. The spec requires injecting `grant_beacon_dns` into `/api/mcp` tools/list and `X-Grant-Beacon-DoH` in responses (middleware header was added, but tool entry is missing).
4. **No MCP `tools/call` handler for `grant_beacon_dns`.** Even if listed, there is no execution branch.
5. **No 402 metered-toll enforcement wired.** `grant/toll.py` exists but is not called by DNS/MCP/commit paths; no HTTP 402 Payment Required response with $10 Cashfree settlement link is emitted on threshold.
6. **/pay/plus/pro/enterprise create USD Orders but do not create/record a clear subscription activation path.** They create Cashfree orders with notes/purpose; webhook can record custom paid events, but plan activation semantics for `subscription_plus/pro/enterprise` need explicit mapping/verification.
7. **Old ₹4999/$60 and ₹2000/$25 copy still exists in landing/mesh/docs/pages.** Spec asked to remove these from `/`, `/mesh`, `/openapi.json`, and checkout routes. Routes changed partially; page copy not fully cleaned.
8. **`/pay/topup` and `/pay/merchant` now redirect (dirty tree).** This matches the latest spec but breaks v4.9.2 deployed behavior and breaks the v4.9.2-era tests that were just adjusted in working tree.
9. **Outreach is only triggered from DNS query handlers.** Spec says trigger when identifiable domain/org crosses threshold request volume (broader). Also DB dependency means dry/no-op when DB unavailable.
10. **No v5 tests added for:** DoH wire/JSON resolution, Ed25519 gStamp sign/verify, zero-custody $0.002 threshold 402 settlement, USD tier checkouts, SES deduplication.
11. **`grant/beacon.py` resolves names with a simple answer model (A/AAAA/CNAME/TXT/NS) and returns NOERROR empty answer for unknown names (direct-pass).** This is safe but limited; not a full recursive resolver.
12. **`grant/beacon.py` imports `url_host` usage inside functions; module compiles, but behavior should be tested.**
13. **Did not run pytest after v5 WIP edits.** Compile/test status unknown for dirty tree.
14. **`_fix_tools.py` leftover temp file was deleted; no other temp files intended.**
15. **Pool max:4 unchanged in edge config; do not regress.**

## Files changed by v4.9.2 commit (safe baseline)

- `api/edge.js`
- `grant/billing.py`
- `grant/cashfree.py`
- `grant/monetization.py`
- `main.py`
- `packages/grant-browser/package.json`
- `packages/grant-mcp-bridge-npm/package.json`
- `packages/grant-mcp-bridge-pypi/pyproject.toml`
- `pyproject.toml`
- `server.json`
- `tests/test_agent_discovery_v311.py`
- `tests/test_billing.py`
- `tests/test_cashfree_monetization_v420.py`
- `tests/test_meta_gateway_v490.py`
- `tests/test_neon_cold_vault_v460.py`
- `tests/test_v2_5_resilience.py`
- `tests/test_verified_handoffs_v280.py`

## Payment / checkout facts (current production = v4.9.2)

- Cashfree mode in code supports sandbox/production via `GRANT_CASHFREE_MODE`; production verified by live `/pay/merchant` checkout page returning `mode: "production"`.
- Required envs (names only, values never printed): `GRANT_CASHFREE_APP_ID`, `GRANT_CASHFREE_SECRET_KEY`, `GRANT_CASHFREE_API_VERSION`, `GRANT_CASHFREE_MODE`, `GRANT_CASHFREE_WEBHOOK_SECRET`, `GRANT_CASHFREE_RETURN_URL`/base URL, optional `GRANT_CASHFREE_CURRENCY`, `GRANT_CASHFREE_PLACEHOLDER_PHONE`, `GRANT_PUBLIC_BASE_URL`.
- `/pg/orders` is the v4.9.2 path for custom checkout links/sessions; `/pg/links` is fallback source only.
- Webhook endpoints: `/v1/billing/webhook` (signed), `/api/webhooks/cashfree` (alias), `/v1/billing/cashfree-v42` (legacy route). Signed Cashfree headers: `x-webhook-signature`, `x-webhook-timestamp`.
- Custom paid event purposes handled: `topup` (credits burst wallet), `verified_merchant` (stamps merchant), `escrow_fee` / `handoff_fee` (marks fee paid / receipt path).
- No card data, no wallet custody inside Grant; Cashfree hosted checkout handles payment.

## Exact next steps (recommended)

1. **Stabilize baseline first**
   - `cd Grant && git stash push -m "wip-v5-beacon"` OR create a WIP branch before further changes.
   - Confirm clean v4.9.2 baseline: `GRANT_DEMO_LIMIT_PER_HOUR=1000 python -m pytest -q`.

2. **Decide spec (important)**
   - Confirm which v5 spec is authoritative:
     - Spec A (earlier): Beacon + gStamp + outreach + keep topup/merchant flows.
     - Spec B (latest): USD tiers $0/$50/$500/$5500, remove ₹4999/$60 and ₹2000/$25, redirect `/pay/topup -> /pay/plus` and `/pay/merchant -> /pay/pro`, zero-custody $0.002 metered toll with 402 on $10 buffer, threshold Cashfree settlement order.

3. **If implementing latest Spec B, do these code changes**
   - Finish MCP beacon wiring:
     - add `grant_beacon_dns` tool to `tools/list` (meta tools) with DoH/root metadata.
     - add `tools/call` handler for `grant_beacon_dns` (call `grant.beacon.resolve` and return stamp/gate/headers info).
     - ensure every `/api/mcp` response includes `X-Grant-Beacon-DoH` (middleware done) and stamp/seq/slot headers where appropriate.
   - Wire zero-custody toll enforcement:
     - on DNS resolution / MCP metered calls, record passage via `grant.toll.record_passage`.
     - when unpaid accrued usage exceeds $10 buffer, return HTTP 402 with Cashfree `POST /pg/orders` link for exact $10 settlement (no stored prepaid balance), include meter receipt info.
     - on successful settlement webhook (`purpose` like `meter_settlement`), call `grant.toll.settle_meter(...)` (idempotent by event_id) and unlock next 5000 passages.
   - Add `/pay/plus`, `/pay/pro`, `/pay/enterprise` as USD Cashfree Orders checkout pages (already scaffolded in dirty tree) and make pricing/landing/mesh/openapi show only Free/$50/$500/$5500.
   - Remove ₹4999/$60 and ₹2000/$25 copy from `/`, `/mesh`, `/openapi.json`, docs/pricing components.
   - Keep backward-compat redirects `/pay/topup -> /pay/plus`, `/pay/merchant -> /pay/pro` (already scaffolded).
   - Ensure `GRANT_CASHFREE_CURRENCY` defaults to USD for these USD tier orders (orders already pass `currency="USD"`).
   - Add `subscription_plus/pro/enterprise` (or chosen purpose) handling in webhook/plan activation logic.

4. **Add required tests (new)**
   - DoH JSON and wire resolution: `GET/POST /dns-query` returns answer + gStamp/gPass headers; wire query round-trip.
   - gStamp signing/verification: `grant.beacon.build_stamp` verifies with `verify_stamp`; root key endpoint exposes pubkey/spec.
   - Zero-custody threshold: accrue $0.002 passages to $10 buffer, next call returns 402 with Cashfree order link; webhook settles and unlocks next 5000.
   - USD tier checkouts: `/pay/plus|pro|enterprise` create USD order/session (mocked Cashfree), `/pay/topup` and `/pay/merchant` redirect.
   - Outreach dedup: same domain triggers once per 30 days; SES dry-run when env vars absent.

5. **Safety checks before deploy**
   - `python -m py_compile main.py grant/beacon.py grant/outreach.py grant/toll.py grant/cashfree.py grant/monetization.py grant/billing.py`
   - `GRANT_DEMO_LIMIT_PER_HOUR=1000 python -m pytest -q`
   - Confirm no `mira_*` changes: `git status --short -- mira_*`
   - Confirm no secrets in diff/logs.

6. **Deploy/verify (when ready)**
   - Commit on `main` (or PR) with clear version/spec.
   - `git push origin main`
   - `vercel deploy --prod --yes`
   - `vercel alias set <deployment> grant-approve.vercel.app`
   - Verify live:
     - `POST https://grant-approve.vercel.app/dns-query` (JSON and wire)
     - `GET https://grant-approve.vercel.app/.well-known/grant-root.json`
     - `POST https://grant-approve.vercel.app/api/mcp` (`initialize`/`tools/list`) includes Beacon headers/tool
     - `/pay/plus` (or chosen flow) returns Cashfree checkout session page (no `feature_not_enabled`).

## Commands used (recent)

```powershell
# v4.9.2 validation
python -m py_compile main.py grant\cashfree.py grant\monetization.py grant\billing.py
$env:GRANT_DEMO_LIMIT_PER_HOUR="1000"; python -m pytest -q
# result: 342 passed, 19 warnings

# v4.9.2 release
git push origin main
vercel deploy --prod --yes
vercel alias set https://grant-pied.vercel.app grant-approve.vercel.app
```

## Notes

- The Vercel CLI reported "Deployment ... ready. Production URL: https://grant-pied.vercel.app" and alias success for `grant-approve.vercel.app`.
- Do not expose Cashfree/SES secrets or signing keys. Root key is intentionally public only via `/.well-known/grant-root.json` when v5 is shipped.
- `grant/toll.py` and `grant/beacon.py` use in-memory/DB state as designed; keep hot-path DNS resolution DB-free.
