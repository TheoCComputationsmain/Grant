# @grant/verify

Zero-dependency, offline verifier for **Grant Protocol v6** self-contained bearer headers. Uses only WebCrypto (`crypto.subtle`) for standard Ed25519 and pure TypeScript BLAKE3/SHA-256 for Proof-of-Work. Runs identically in Cloudflare Workers, Fastly Compute, Vercel Edge, Deno, Bun, and Node.js 20+.

```ts
import { verifyGrantHeaders } from '@grant/verify';

const result = await verifyGrantHeaders(request.headers);
// { valid: true, tier: 0, agent_id: 'grant://agent/...', voucher_valid: true, claims: {...} }
```

- Fetches and caches `/.well-known/grant-kya.json` in memory (`cacheTtlMs`, default 1h). After warm, **zero roundtrips to Grant**.
- Verifies Ed25519 signatures on `X-Grant-KYA` and `X-Grant-Stamp` (root key) and `X-Grant-Escrow-Voucher` (clearinghouse key) offline in `<0.5ms`.
- Validates `expires_at`, BLAKE3/SHA-256 PoW difficulty threshold bound to `agent_id|timestamp|difficulty_target|nonce`, and `max_rps` claims (optional local token bucket via `enforceRateLimit: true`).
- Pass `{ wellKnown }` to preload the trust document for completely air-gapped verification.
