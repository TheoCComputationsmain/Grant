/**
 * Minimal Portkey Gateway Grant guardrail wiring (strict opt-in + auto-repair).
 *
 * Copy `parameters` into a guardrail check in your gateway config (or call the
 * handler directly). Nothing is sent until a URL or key is configured.
 *
 *   GRANT_ENABLED=1
 *   GRANT_BASE_URL=https://grant-approve.vercel.app
 *   GRANT_LOCAL_HMAC_SECRET="$(openssl rand -hex 32)"
 *   GRANT_AUTO_REPAIR=1
 */

import { handler as grantGuardrail } from '../../portkey/index';

const grantApiKey = process.env.GRANT_API_KEY;
const credentials: Record<string, string> = grantApiKey ? { grantApiKey } : {};

const parameters = {
  // Explicit opt-in; a URL or key is still mandatory.
  grantEnabled: process.env.GRANT_ENABLED === '1',
  grantBaseUrl: process.env.GRANT_BASE_URL, // HTTPS; exact http://localhost[:port] only
  credentials,
  protectedTools: ['send_email', 'issue_refund', 'create_charge'],
  agentName: 'starter-kit',
  workspace: 'production',
  timeoutMs: 2000,
  // Opt in to POST /v1/rewind/{receipt_id}/auto-repair on rejection/rewind.
  autoRepair: process.env.GRANT_AUTO_REPAIR === '1',
};

export async function runGrantCheck(
  context: Record<string, unknown>,
  eventType: 'beforeRequestHook' | 'afterRequestHook'
) {
  const verdict = await grantGuardrail(context, parameters, eventType);

  // No URL/key => verdict true with data.status === 'disabled', zero egress.
  if (verdict.data?.status === 'disabled') return verdict;

  // Rejection carries a sanitized plan; no raw arguments or keys are included.
  if (verdict.verdict === false && verdict.data?.repair_plan) {
    console.log('Grant repair plan:', verdict.data.repair_plan);
  }
  return verdict;
}
