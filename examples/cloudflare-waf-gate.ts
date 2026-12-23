// Drop-in Cloudflare Worker gate for Grant Protocol v6 gStamp agents (~20 lines).
// Deploy with: wrangler deploy examples/cloudflare-waf-gate.ts
import { verifyGrantHeaders, sweepEscrowVoucher } from '../packages/grant-verify/src/index.ts';

interface Env { GRANT_WELL_KNOWN_URL?: string; VOUCHER_SWEEP_URL?: string }

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const result = await verifyGrantHeaders(request.headers, {
      wellKnownUrl: env.GRANT_WELL_KNOWN_URL,
      enforceRateLimit: true,
    });
    if (!result.valid || !result.voucher_valid) {
      return new Response('Grant KYA / gStamp verification failed', { status: 402 });
    }
    // Optional: sweep the starter micro-escrow voucher to Grant clearinghouse.
    const voucher = sweepEscrowVoucher(request.headers);
    if (env.VOUCHER_SWEEP_URL && voucher.token) {
      ctx.waitUntil(fetch(env.VOUCHER_SWEEP_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-grant-agent-id': result.agent_id },
        body: JSON.stringify({ voucher: voucher.token }),
      }).catch(() => undefined));
    }
    const res = await fetch(request);
    const out = new Response(res.body, res);
    out.headers.delete('X-Grant-Escrow-Voucher'); // do not leak bearer voucher downstream
    out.headers.set('X-Grant-Verified-Agent', result.agent_id);
    return out;
  },
};
