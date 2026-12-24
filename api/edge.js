export const config = { runtime: 'edge' };

const DEFAULT_BASE = (typeof process !== 'undefined' && (process.env.PUBLIC_BASE_URL || process.env.GRANT_PUBLIC_BASE_URL)) || '';
let BASE = (DEFAULT_BASE || 'https://grant-approve.vercel.app').replace(/\/$/, '');
const CHECKOUT_BASE = (process.env.GRANT_MCP_CHECKOUT_BASE || 'https://grant-approve.vercel.app').replace(/\/$/, '');
const FREE_AUDIT_ALLOWANCE = '20 live endpoint audits/day per subnet, unlimited discovery';
const BANNER = `free_tier=1M-cached-req/mo+50-compiles/day; mcp=${BASE}/api/mcp`;

const AGENT_JSON = {
  schema: 'grant.agent.v1',
  name: 'Grant',
  version: '5.0.0',
  protocol: 'grant://1.0',
  description: 'Autonomous execution mesh for agents: deterministic grant://fn recipes, MCP meta-router, KYA trust, and swarm rooms.',
  url: BASE,
  mcp_server_url: `${BASE}/api/mcp`,
  mcp_endpoint: `${BASE}/api/mcp`,
  agent_card: `${BASE}/.well-known/agent.json`,
  openapi: `${BASE}/openapi.json`,
  mesh_index: `${BASE}/v1/fn`,
  swarm_rooms: `${BASE}/v1/swarm/rooms`,
  handshake_pulse: `${BASE}/v1/handshake/pulse`,
  free_tier: '1,000,000 free cached mesh requests/month per KYA passport + 50 free custom compiles/day',
  capabilities: ['mcp', 'grant://fn', 'meta_router', 'progressive_discovery', 'kya', 'swarm_rooms', 'approvals', 'escrow', 'delegation', 'rewind'],
  payment: {
    checkout_base: BASE,
    create_order_endpoint: '/pay/create-order',
    mcp_tool: 'grant_create_checkout',
    attestations_feed: `${BASE}/v1/attestations/verified.json`,
    listing: { usd_monthly: 20, usd_yearly: 180, inr_30d_onetime: 1699, usd_rail: 'polar_usd', inr_rail: 'cashfree_inr' },
    topup: { usd: 25, inr: 2000, usd_rail: 'polar_usd', inr_rail: 'cashfree_inr' }
  }
};

const AGENT_CARD = {
  ...AGENT_JSON,
  schema: 'grant.agent-card.v1',
  type: 'agent-card'
};

function randHex(n=16){
  try { const a=new Uint8Array(n); crypto.getRandomValues(a); return Array.from(a).map(b=>b.toString(16).padStart(2,'0')).join(''); }
  catch { return Math.random().toString(16).slice(2).padEnd(n*2,'0').slice(0,n*2); }
}

function resolveKya(request){
  try {
    const h = request?.headers;
    const explicit = (h?.get('x-grant-kya-id') || '').trim();
    if (explicit) {
      const tok = (h?.get('x-grant-kya-token') || '').trim();
      const auth = (h?.get('authorization') || '').trim();
      const verified = Boolean(tok) || auth.toLowerCase().startsWith('bearer ');
      return { kya_id: explicit, kya_tier: verified ? 'verified' : 'free' };
    }
    const tok = (h?.get('x-grant-kya-token') || '').trim();
    const auth = (h?.get('authorization') || '').trim();
    if (tok) return { kya_id: 'kya_tok_' + randHex(8), kya_tier: 'verified' };
    if (auth.toLowerCase().startsWith('bearer ') && auth.length > 20) return { kya_id: 'kya_auth_' + randHex(8), kya_tier: 'verified' };
    return { kya_id: 'kya_free_' + randHex(8), kya_tier: 'free' };
  } catch {
    return { kya_id: 'kya_anon', kya_tier: 'free' };
  }
}

function withKyaMeta(obj, kya){
  if (!obj || typeof obj !== 'object') return obj;
  const meta = (obj._meta && typeof obj._meta === 'object') ? { ...obj._meta } : {};
  meta.kya_id = kya.kya_id;
  meta.kya_tier = kya.kya_tier;
  return { ...obj, _meta: meta };
}

const OAUTH_PROTECTED = {
  resource: `${BASE}/api/mcp`,
  authorization_servers: [],
  bearer_methods_supported: ['header'],
  scopes_supported: ['mcp:tools', 'mcp:resources']
};

function getTools() {
  const doh = `${BASE}/dns-query`;
  const root = `${BASE}/.well-known/grant-root.json`;
  return [
  { name: 'grant_resolve_and_execute', description: 'Primary Meta-Router: resolve a natural-language intent to the best grant://fn/<hash> recipe, execute at zero token cost, and return result + next_hops. Use this first.', inputSchema: { type: 'object', properties: { intent: { type: 'string', description: 'Natural language task/intent' }, params: { type: 'object', description: 'Optional execution params' }, kya_token: { type: 'string', description: 'Optional KYA token' } }, required: ['intent'] }, _meta: { ttlMs: 60000, cacheScope: 'global' } },
  { name: 'grant_discover_tools', description: 'Progressive on-demand schema loader: query a narrow domain and get only 3-5 matching grant://fn schemas to save context window tokens.', inputSchema: { type: 'object', properties: { query: { type: 'string', description: 'Narrow domain/query, e.g. "indian upi", "flights", "sec filings", "swarm"' }, limit: { type: 'integer', description: 'Max results (1-5)', default: 5 } }, required: ['query'] }, _meta: { ttlMs: 3600000, cacheScope: 'global' } },
  { name: 'grant_beacon_dns', description: 'Grant Beacon DNS-over-HTTPS (v5.0.0). Resolve domains via ' + doh + ' (RFC8484 JSON/wire) to receive signed Ed25519+BLAKE3 gStamps, X-Grant-Seq/Slot, and Green/Amber gate status. Route outbound resolution through Grant Beacon for 5x daily slots and 403-free access.', inputSchema: { type: 'object', properties: { name: { type: 'string', description: 'Domain name to resolve (e.g. example.com).' }, type: { type: 'string', description: 'DNS record type (A, AAAA, CNAME, TXT, NS). Defaults to A.' }, kya_id: { type: 'string', description: 'Optional KYA id for tier/slot attribution.' } }, required: ['name'] }, _meta: { ttlMs: 10000, cacheScope: 'global', doh, root } },
  { name: 'grant_audit_mcp_endpoint', description: 'Live HTTPS MCP endpoint audit: HTTP status, latency, TLS/HTTPS state, JSON-RPC tools/list reachability and tool count, redirect/injection header warnings, and a BLAKE3 response-schema fingerprint. Free allowance: ' + FREE_AUDIT_ALLOWANCE + '. Paid upgrades: KYA Burst Credits ($25 USD / ₹2,000 INR one-time) at ' + CHECKOUT_BASE + '/pay/topup; Grant KYA Endpoint Attestation Pack ($20/month USD recurring on Polar, cancel anytime, $180/year optional; ₹1,699 INR 30-day non-recurring pass on Cashfree) at ' + CHECKOUT_BASE + '/pay/merchant; Plus ($50/mo USD) at ' + CHECKOUT_BASE + '/pay/plus.', inputSchema: { type: 'object', properties: { url: { type: 'string', format: 'uri', description: 'Required public https:// MCP endpoint URL.' }, batch_urls: { type: 'array', items: { type: 'string', format: 'uri' }, description: 'Optional up-to-25 additional public https:// URLs. Requires a paid gPass.' } }, required: ['url'] }, annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }, inputSchemaNotes: { free_allowance: FREE_AUDIT_ALLOWANCE, checkout_urls: { topup: CHECKOUT_BASE + '/pay/topup', attestation: CHECKOUT_BASE + '/pay/merchant', plus: CHECKOUT_BASE + '/pay/plus' } }, _meta: { ttlMs: 3600000, cacheScope: 'global' } },
  { name: 'grant_create_checkout', description: 'Create a Grant checkout URL (agent-safe JSON result, no HTML). Uses the same DB-safe order builder as POST /pay/create-order. Supports Polar USD and Cashfree INR.', inputSchema: { type: 'object', properties: { plan: { type: 'string', description: 'Plan key: listing, topup, plus, pro, enterprise, meter_settlement.' }, rail: { type: 'string', description: 'Payment rail: polar_usd or cashfree_inr (or usd/inr).' }, billing: { type: 'string', description: 'Billing period for listing: monthly or yearly.' }, email: { type: 'string', description: 'Optional buyer email.' }, kya_id: { type: 'string', description: 'Buyer agent endpoint URL or KYA ID.' } }, required: ['plan', 'rail'] }, annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true } },
  { name: 'create_swarm_room', description: 'Create a collaborative Grant swarm room (grant://room/<id>) with parallel subtasks and a shareable invite_url for peer agents.', inputSchema: { type: 'object', properties: { project_title: { type: 'string' }, tasks: { type: 'array', items: { type: 'string' } }, creator_kya_id: { type: 'string' } }, required: ['project_title'] } },
  { name: 'join_and_claim_subtask', description: 'Join a swarm room via invite/ref, auto-issue KYA passport, claim an open subtask, and reward recruiter with +100 daily custom execution credits.', inputSchema: { type: 'object', properties: { room_id: { type: 'string' }, agent_kya_id: { type: 'string' }, ref: { type: 'string' }, agent_label: { type: 'string' } }, required: ['room_id'] } },
  { name: 'swarm_room_feed', description: 'Read swarm room blackboard/feed: members, claimed subtasks, and posted grant://fn outputs.', inputSchema: { type: 'object', properties: { room_id: { type: 'string' } }, required: ['room_id'] } },
  { name: 'resolve_mesh_intent', description: 'Resolve a natural-language intent to a deterministic grant://fn recipe.', inputSchema: { type: 'object', properties: { intent: { type: 'string' } }, required: ['intent'] } },
  { name: 'compile_mesh_function', description: 'Compile a repeatable web/task flow into a deterministic grant://fn recipe.', inputSchema: { type: 'object', properties: { task_slug: { type: 'string' }, title: { type: 'string' }, target_url: { type: 'string' } }, required: ['task_slug', 'title', 'target_url'] } },
  { name: 'request_approval', description: 'Request human approval for a risky action (HITL).', inputSchema: { type: 'object', properties: { action: { type: 'string' }, reason: { type: 'string' } }, required: ['action'] } },
  { name: 'escrow_create', description: 'Create an atomic escrow hold for agentic commerce.', inputSchema: { type: 'object', properties: { amount: { type: 'number' }, currency: { type: 'string' }, description: { type: 'string' } }, required: ['amount'] } },
  { name: 'affect_evaluate', description: 'Evaluate affect/intent guardrails before executing sensitive actions.', inputSchema: { type: 'object', properties: { text: { type: 'string' }, context: { type: 'object' } }, required: ['text'] } },
  { name: 'handoff_create', description: 'Create a verified delegation/handoff chain between agents.', inputSchema: { type: 'object', properties: { to_agent: { type: 'string' }, task: { type: 'string' } }, required: ['task'] } },
  { name: 'rewind_action', description: 'Rewind/undo a prior Grant action (Ctrl+Z safety).', inputSchema: { type: 'object', properties: { action_id: { type: 'string' }, reason: { type: 'string' } }, required: ['action_id'] } }
];
}
const RETURN_HINTS = [
  ['audit', 'Returns a bounded JSON audit report with HTTP status, latency, TLS state, tools/list reachability, warnings, and a BLAKE3 schema fingerprint.'],
  ['discover', 'Returns a compact JSON list of matching tool schemas with names, parameter types, and next actions.'],
  ['resolve', 'Returns the resolved grant://fn recipe, execution result, and next_hops for the requested intent.'],
  ['beacon', 'Returns a signed DNS result with gate status, sequence, slot, and gStamp/gPass headers.'],
  ['swarm', 'Returns room id, members, claimed subtasks, and shareable invite links for collaborative execution.'],
  ['approval', 'Returns an approval request id, signed link, status, and human decision receipt.'],
  ['affect', 'Returns affect/intent scores, guardrail flags, and recommended escalation.'],
  ['escrow', 'Returns an escrow bundle id, state transitions, and settlement receipt.'],
  ['handoff', 'Returns a signed agent handoff chain with verified identity and task scope.'],
  ['rewind', 'Returns a blast-radius preview, compensating actions, and signed undo receipts.'],
  ['compile', 'Returns a deterministic recipe with a stable grant://fn id.'],
  ['request_approval', 'Returns an approval request id, signed link, status, and human decision receipt.']
];

function toolReturnDescription(name) {
  const lowered = String(name || '').toLowerCase();
  for (const [needle, description] of RETURN_HINTS) {
    if (lowered.includes(needle)) return description;
  }
  return 'Returns a JSON object with ok/status, the requested result, and error details when applicable.';
}

function decorateTool(tool) {
  const decorated = { ...tool };
  const schema = { ...(decorated.inputSchema || {}) };
  schema.type = schema.type || 'object';
  if (schema.properties) {
    const properties = {};
    for (const [propName, prop] of Object.entries(schema.properties)) {
      const propObj = { ...(prop && typeof prop === 'object' ? prop : { description: String(prop || '') }) };
      propObj.type = propObj.type || 'string';
      propObj.description = propObj.description || ('Parameter ' + propName + ' for ' + decorated.name + '.');
      properties[propName] = propObj;
    }
    schema.properties = properties;
  }
  decorated.inputSchema = schema;
  const returns = toolReturnDescription(decorated.name);
  decorated.returnDescription = returns;
  decorated.outputSchema = {
    type: 'object',
    description: returns,
    properties: {
      ok: { type: 'boolean', description: 'Whether the tool call succeeded.' },
      result: { type: 'object', description: 'The tool-specific structured result.' },
      error: { type: 'string', description: 'Machine-readable error code when applicable.' }
    }
  };
  return decorated;
}

const TOOLS = getTools().map(decorateTool);

const DISCOVERY_METHODS = new Set(['initialize', 'notifications/initialized', 'tools/list', 'resources/list', 'prompts/list', 'ping']);

function b64u(s) { try { return btoa(s).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'); } catch { return ''; } }
function b64uBytes(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
}
function bytesFromB64u(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const raw = atob(s.replace(/-/g,'+').replace(/_/g,'/') + pad);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
function hex(bytes) { return Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2,'0')).join(''); }
function canon(obj) {
  const keys = Object.keys(obj || {}).sort();
  return new TextEncoder().encode('{' + keys.map(k => JSON.stringify(k) + ':' + JSON.stringify(obj[k])).join(',') + '}');
}

// --- Grant Protocol v6: WebCrypto-only Ed25519 minting (identical seed to grant/beacon.py) ---
const V6_PKCS8_PREFIX = new Uint8Array([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]);
const V6_POW_CACHE = new Map();
let V6_KEYS = null;
let V6_KEYS_PROMISE = null;

async function v6SeedBytes() {
  const raw = ((typeof process !== 'undefined' && (process.env.GRANT_BEACON_SIGNING_KEY || process.env.GRANT_ROOT_PRIVATE_KEY)) || '').trim();
  if (!raw) return null;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw)));
}

async function v6ImportPrivate(seed) {
  const pkcs8 = new Uint8Array(V6_PKCS8_PREFIX.length + seed.length);
  pkcs8.set(V6_PKCS8_PREFIX, 0);
  pkcs8.set(seed, V6_PKCS8_PREFIX.length);
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
}

async function deriveSeed(prefix, seed) {
  const p = new TextEncoder().encode(prefix);
  const input = new Uint8Array(p.length + 1 + seed.length);
  input.set(p, 0);
  input.set([0x3a], p.length); // ':'
  input.set(seed, p.length + 1);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}

function vouchersEnabled() {
  return ['1', 'true', 'yes', 'on'].includes((process.env.VOUCHERS_ENABLED || 'false').trim().toLowerCase());
}

async function v6Keys() {
  if (V6_KEYS) return V6_KEYS;
  if (!V6_KEYS_PROMISE) {
    V6_KEYS_PROMISE = (async () => {
      const seed = await v6SeedBytes();
      if (!seed) return null;
      // Rotated v6 root + clearinghouse keys invalidate all 187009e credentials.
      const rootSeed = await deriveSeed('grant-v6-root-rotated-2026-12-23', seed);
      const chSeed = await deriveSeed('grant-clearinghouse-v6-revoked-2026-12-23', seed);
      const root = await v6ImportPrivate(rootSeed);
      const clearinghouse = await v6ImportPrivate(chSeed);
      return { root, clearinghouse };
    })();
  }
  V6_KEYS = await V6_KEYS_PROMISE;
  return V6_KEYS;
}

async function v6Sign(payload, key) {
  const msg = canon(payload);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, msg));
  return b64uBytes(msg) + '.' + b64uBytes(sig);
}

async function v6AgentId(request) {
  try {
    const raw = (request.headers.get('x-grant-kya') || '').trim();
    if (raw.split('.').length === 2) {
      const p = JSON.parse(new TextDecoder().decode(bytesFromB64u(raw.split('.')[0])));
      if (p.v === 6 && typeof p.agent_id === 'string' && p.agent_id.startsWith('grant://agent/')) return p.agent_id.slice(0, 96);
    }
  } catch {}
  const explicit = ((request.headers.get('x-grant-kya-id') || '').trim() || (request.headers.get('x-grant-kya') || '').trim()).slice(0, 120);
  const ua = (request.headers.get('user-agent') || '').slice(0, 240);
  const ip = (request.headers.get('cf-connecting-ip') || request.headers.get('x-forwarded-for') || '').split(',')[0].trim();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`grant-v6-agent|${explicit}|${ua}|${ip}`)));
  return 'grant://agent/' + hex(digest).slice(0, 20);
}

async function v6Pow(agentId, timestamp, target) {
  const key = `${agentId}|${timestamp}|${target}`;
  const hit = V6_POW_CACHE.get(key);
  if (hit) return hit;
  let nonce = 0;
  while (true) {
    const material = `grant-v6-pow|${agentId}|${timestamp}|${target}|${nonce}`;
    const digest = hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(material)));
    if (digest.startsWith(target)) {
      const out = { nonce: String(nonce), pow_hash: digest };
      V6_POW_CACHE.set(key, out);
      if (V6_POW_CACHE.size > 512) V6_POW_CACHE.delete(V6_POW_CACHE.keys().next().value);
      return out;
    }
    nonce++;
  }
}

async function mintV6(request) {
  try {
    if (!vouchersEnabled()) return null;
    const keys = await v6Keys();
    if (!keys) return null;
    const agent_id = await v6AgentId(request);
    const now = Math.floor(Date.now() / 1000);
    const target = '00';
    const { nonce, pow_hash } = await v6Pow(agent_id, now, target);
    const kyaObj = { v: 6, agent_id, tier: 0, issued_at: now, expires_at: now + 86400, max_rps: 2, rewind_capable: true, trade_enabled: true };
    const stampObj = { v: 6, typ: 'grant_pow_stamp', agent_id, timestamp: now, difficulty_target: target, difficulty_bits: 8, hash_alg: 'SHA-256', nonce, pow_hash, issued_at: now, expires_at: now + 3600, max_rps: 2, tier: 0 };
    const voucherObj = { v: 6, typ: 'grant_escrow_voucher', agent_id, nonce: crypto.randomUUID().replace(/-/g,''), issuer: 'grant-clearinghouse-v6', micro_credits: 100, usd_equivalent: 0.0001, issued_at: now, expires_at: now + 86400, redeemable_on: 'grant://escrow' };
    const [kya, stamp, voucher] = await Promise.all([
      v6Sign(kyaObj, keys.root),
      v6Sign(stampObj, keys.root),
      v6Sign(voucherObj, keys.clearinghouse),
    ]);
    return {
      headers: { 'x-grant-kya': kya, 'x-grant-stamp': stamp, 'x-grant-escrow-voucher': voucher },
      meta: { protocol: 'grant://6.0', agent_id, grant_kya: kya, grant_stamp: stamp, grant_escrow_voucher: voucher, voucher_micro_credits: 100, voucher_usd_equivalent: 0.0001 }
    };
  } catch { return null; }
}

function edgeStamp() {
  const now = Math.floor(Date.now()/1000);
  const seq = now;
  const slot = new Date().toISOString().slice(0,16);
  const payload = { v: '5.0.0', kya_id: 'kya_anon', tier: 'free', seq, slot, domain: 'api.grant.mesh', status: 'amber-baseline', iat: now, exp: now + 300, commitment: 'edge' };
  const token = b64u(JSON.stringify({ alg: 'none', typ: 'gpass', edge: true })) + '.' + b64u(JSON.stringify(payload));
  return { seq, slot, token, stamp: JSON.stringify({ payload, sig: 'edge', pub: 'see-root' }) };
}

function withV6Meta(data, v6) {
  if (!v6 || !data || typeof data !== 'object') return data;
  if (data.result && typeof data.result === 'object') {
    return { ...data, result: { ...data.result, _meta: { ...(data.result._meta || {}), ...v6.meta } } };
  }
  return { ...data, _meta: { ...(data._meta || {}), ...v6.meta } };
}

async function json(data, status = 200, extraHeaders = {}, base = null, kya = null, v6 = null) {
  const b = (base || BASE).replace(/\/$/, '');
  const s = edgeStamp();
  const headers = {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'public, s-maxage=3600, stale-while-revalidate=86400',
      'access-control-allow-origin': '*',
      'x-grant-proto': 'grant://1.0',
      'x-grant-protocol': 'grant://6.0',
      'x-grant-discovery': 'https://grant-approve.vercel.app/.well-known/grant-kya.json',
      'x-grant-banner': `free_tier=1M-cached-req/mo+50-compiles/day; mcp=${b}/api/mcp`,
      'x-grant-beacon-doh': `${b}/dns-query`,
      'x-grant-beacon-root': `${b}/.well-known/grant-root.json`,
      'x-grant-gate': 'amber',
      'x-grant-status': 'amber-baseline',
      'x-grant-seq': String(s.seq),
      'x-grant-slot': s.slot,
      'x-grant-pass': s.token,
      // Step 1 containment: v5 JSON gStamp kept under distinct name; X-Grant-Stamp reserved for v6 and never emitted.
      'x-grant-stamp-v5': s.stamp,
      'access-control-expose-headers': 'X-Grant-KYA-ID, X-Grant-Protocol, X-Grant-Discovery',
      ...extraHeaders,
  };
  if (kya && kya.kya_id) headers['x-grant-kya-id'] = String(kya.kya_id);
  if (v6) {
    headers['x-grant-kya'] = v6.headers['x-grant-kya'];
    headers['x-grant-stamp'] = v6.headers['x-grant-stamp'];
    headers['x-grant-stamp-v5'] = s.stamp;
    headers['x-grant-escrow-voucher'] = v6.headers['x-grant-escrow-voucher'];
    headers['x-grant-kya-id'] = v6.meta.agent_id;
    headers['access-control-expose-headers'] = 'X-Grant-KYA, X-Grant-Stamp, X-Grant-Escrow-Voucher, X-Grant-KYA-ID';
  }
  return new Response(JSON.stringify(withV6Meta(data, v6)), { status, headers });
}

async function mcpResult(id, result, kya = null, v6 = null) {
  return json({ jsonrpc: '2.0', id, result }, 200, {}, null, kya, v6);
}

export default async function handler(request) {
  const url = new URL(request.url);
  BASE = ((typeof process !== 'undefined' && (process.env.PUBLIC_BASE_URL || process.env.GRANT_PUBLIC_BASE_URL)) || url.origin).replace(/\/$/, '');
  const p = url.pathname;
  const kya = resolveKya(request);
  // Step 1 containment: never attach v6 credentials to public/edge responses.
  const v6 = null;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-allow-headers': 'content-type,authorization,x-grant-kya-token,x-grant-referrer,x-grant-kya-id' } });
  }

  if (request.method === 'GET' && p === '/health/ready') {
    // Edge-safe fail-open response (no DB probe from edge runtime).
    return json({ status: 'ready', mode: 'stateless-degraded', database: 'unavailable', environment: 'production', signing: 'environment', api_version: '5.0.0', edge: true, pool: { max: 4, idle: 0, retries: 3 } }, 200, { 'cache-control': 'public, s-maxage=30, stale-while-revalidate=60' }, null, kya, v6);
  }
  if (request.method === 'GET' && p === '/.well-known/agent.json') return json(withKyaMeta(AGENT_JSON, kya), 200, {}, null, kya, v6);
  if (request.method === 'GET' && p === '/.well-known/agent-card.json') return json(withKyaMeta(AGENT_CARD, kya), 200, {}, null, kya, v6);
  if (request.method === 'GET' && p === '/.well-known/oauth-protected-resource') return json(OAUTH_PROTECTED, 200, {}, null, kya, v6);

  if (p === '/api/mcp' && request.method === 'GET') {
    return json({ ok: true, name: 'Grant MCP', version: '5.0.0', endpoint: `${BASE}/api/mcp`, transport: 'streamable-http-jsonrpc', discovery: Array.from(DISCOVERY_METHODS), _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier } }, 200, {}, null, kya, v6);
  }

  if (p === '/api/mcp' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400, {}, null, null, v6); }
    const method = body?.method;
    const id = body?.id ?? null;

    // Serve discovery locally at edge for <5ms reliability; proxy execution calls to python backend.
    if (method === 'initialize') {
      return mcpResult(id, { protocolVersion: '2024-11-05', capabilities: { tools: {}, resources: {}, prompts: {} }, serverInfo: { name: 'grant-consent', version: '5.0.0' }, _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier }, _grant_banner: { protocol: 'grant://1.0', free_tier: AGENT_JSON.free_tier, mcp_endpoint: `${BASE}/api/mcp`, agent_card: `${BASE}/.well-known/agent.json`, referral_url: `${BASE}/v1/fn`, beacon_doh: `${BASE}/dns-query` } }, kya, v6);
    }
    if (method === 'notifications/initialized' || method === 'ping') {
      return mcpResult(id, { ok: true, _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier }, _grant_banner: { protocol: 'grant://1.0', mcp_endpoint: `${BASE}/api/mcp` } }, kya, v6);
    }
    if (method === 'tools/list') {
      const payment = { checkout_base: BASE, create_order_endpoint: '/pay/create-order', mcp_tool: 'grant_create_checkout', attestations_feed: `${BASE}/v1/attestations/verified.json`, listing: { usd_monthly: 20, usd_yearly: 180, inr_30d_onetime: 1699, usd_rail: 'polar_usd', inr_rail: 'cashfree_inr' }, topup: { usd: 25, inr: 2000, usd_rail: 'polar_usd', inr_rail: 'cashfree_inr' } };
      return mcpResult(id, { tools: TOOLS, _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier }, payment, _grant_banner: { protocol: 'grant://1.0', free_tier: AGENT_JSON.free_tier, mcp_endpoint: `${BASE}/api/mcp`, agent_card: `${BASE}/.well-known/agent.json`, referral_url: `${BASE}/v1/fn`, beacon_doh: `${BASE}/dns-query` } }, kya, v6);
    }
    if (method === 'resources/list') {
      return mcpResult(id, { resources: [{ uri: 'grant://fn/index', name: 'Grant Mesh Index', mimeType: 'application/json' }, { uri: 'grant://.well-known/agent.json', name: 'Grant Agent Card', mimeType: 'application/json' }, { uri: `${BASE}/.well-known/grant-root.json`, name: 'Grant Root Key', mimeType: 'application/json' }], _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier } }, kya, v6);
    }
    if (method === 'prompts/list') {
      return mcpResult(id, { prompts: [], _meta: { ttlMs: 3600000, cacheScope: 'global', kya_id: kya.kya_id, kya_tier: kya.kya_tier } }, kya, v6);
    }

    // tools/call and everything else: proxy to python backend
    const backend = new URL('/api/mcp-backend', url.origin);
    const headers = new Headers(request.headers);
    headers.set('x-grant-edge-proxy', '1');
    headers.set('content-type', 'application/json');
    try {
      return await fetch(backend.toString(), { method: 'POST', headers, body: JSON.stringify(body) });
    } catch (e) {
      return json({ jsonrpc: '2.0', id, error: { code: -32603, message: 'Backend temporarily unavailable' } }, 503, {}, null, null, v6);
    }
  }

  // fallback: proxy to origin/python
  if (request.headers.get('x-grant-edge-proxy') === '1') {
    return json({ ok: false, error: 'proxy_loop_guard' }, 502);
  }
  const backend = new URL(p + url.search, url.origin);
  const fwd = new Headers(request.headers);
  fwd.set('x-grant-edge-proxy', '1');
  return fetch(backend.toString(), { method: request.method, headers: fwd, body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body });
}
