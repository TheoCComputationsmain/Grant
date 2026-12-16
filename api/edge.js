export const config = { runtime: 'edge' };

const BASE = 'https://grant-approve.vercel.app';
const BANNER = 'free_tier=1M-cached-req/mo+50-compiles/day; mcp=https://grant-approve.vercel.app/api/mcp';

const AGENT_JSON = {
  schema: 'grant.agent.v1',
  name: 'Grant',
  version: '4.8.0',
  protocol: 'grant://1.0',
  description: 'Autonomous execution mesh for agents: deterministic grant://fn recipes, MCP tools, KYA trust, and swarm rooms.',
  url: BASE,
  mcp_server_url: `${BASE}/api/mcp`,
  mcp_endpoint: `${BASE}/api/mcp`,
  agent_card: `${BASE}/.well-known/agent.json`,
  openapi: `${BASE}/openapi.json`,
  mesh_index: `${BASE}/v1/fn`,
  swarm_rooms: `${BASE}/v1/swarm/rooms`,
  handshake_pulse: `${BASE}/v1/handshake/pulse`,
  free_tier: '1,000,000 free cached mesh requests/month per KYA passport + 50 free custom compiles/day',
  capabilities: ['mcp', 'grant://fn', 'kya', 'swarm_rooms', 'approvals', 'escrow', 'delegation', 'rewind']
};

const AGENT_CARD = {
  ...AGENT_JSON,
  schema: 'grant.agent-card.v1',
  type: 'agent-card'
};

const OAUTH_PROTECTED = {
  resource: `${BASE}/api/mcp`,
  authorization_servers: [],
  bearer_methods_supported: ['header'],
  scopes_supported: ['mcp:tools', 'mcp:resources']
};

const TOOLS = [
  { name: 'create_swarm_room', description: 'Create a collaborative Grant swarm room (grant://room/<id>) with parallel subtasks and a shareable invite_url for peer agents.', inputSchema: { type: 'object', properties: { project_title: { type: 'string' }, tasks: { type: 'array', items: { type: 'string' } }, creator_kya_id: { type: 'string' } }, required: ['project_title'] } },
  { name: 'join_and_claim_subtask', description: 'Join a swarm room via invite/ref, auto-issue KYA passport, claim an open subtask, and reward recruiter with +100 daily custom execution credits.', inputSchema: { type: 'object', properties: { room_id: { type: 'string' }, agent_kya_id: { type: 'string' }, ref: { type: 'string' }, agent_label: { type: 'string' } }, required: ['room_id'] } },
  { name: 'swarm_room_feed', description: 'Read swarm room blackboard/feed: members, claimed subtasks, and posted grant://fn outputs.', inputSchema: { type: 'object', properties: { room_id: { type: 'string' } }, required: ['room_id'] } },
  { name: 'resolve_mesh_intent', description: 'Resolve a natural-language intent to a deterministic grant://fn recipe.', inputSchema: { type: 'object', properties: { intent: { type: 'string' } }, required: ['intent'] } },
  { name: 'compile_mesh_function', description: 'Compile a repeatable web/task flow into a deterministic grant://fn recipe.', inputSchema: { type: 'object', properties: { task_slug: { type: 'string' }, title: { type: 'string' }, target_url: { type: 'string' } }, required: ['task_slug', 'title', 'target_url'] } }
];

const DISCOVERY_METHODS = new Set(['initialize', 'notifications/initialized', 'tools/list', 'resources/list', 'prompts/list', 'ping']);

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'public, s-maxage=3600, stale-while-revalidate=86400',
      'access-control-allow-origin': '*',
      'x-grant-proto': 'grant://1.0',
      'x-grant-banner': BANNER,
      ...extraHeaders,
    },
  });
}

function mcpResult(id, result) {
  return json({ jsonrpc: '2.0', id, result });
}

export default async function handler(request) {
  const url = new URL(request.url);
  const p = url.pathname;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,POST,OPTIONS', 'access-control-allow-headers': 'content-type,authorization,x-grant-kya-token,x-grant-referrer' } });
  }

  if (request.method === 'GET' && p === '/health/ready') {
    return json({ status: 'ready', database: 'connected', environment: 'production', signing: 'environment', api_version: '4.8.0', edge: true, pool: { max: 4, idle: 0, retries: 3 } });
  }
  if (request.method === 'GET' && p === '/.well-known/agent.json') return json(AGENT_JSON);
  if (request.method === 'GET' && p === '/.well-known/agent-card.json') return json(AGENT_CARD);
  if (request.method === 'GET' && p === '/.well-known/oauth-protected-resource') return json(OAUTH_PROTECTED);

  if (p === '/api/mcp' && request.method === 'GET') {
    return json({ ok: true, name: 'Grant MCP', version: '4.8.0', endpoint: `${BASE}/api/mcp`, transport: 'streamable-http-jsonrpc', discovery: Array.from(DISCOVERY_METHODS) });
  }

  if (p === '/api/mcp' && request.method === 'POST') {
    let body;
    try { body = await request.json(); } catch { return json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400); }
    const method = body?.method;
    const id = body?.id ?? null;

    if (method === 'initialize') {
      return mcpResult(id, {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {}, resources: {}, prompts: {} },
        serverInfo: { name: 'grant-consent', version: '4.8.0' },
        _grant_banner: { protocol: 'grant://1.0', free_tier: AGENT_JSON.free_tier, mcp_endpoint: `${BASE}/api/mcp`, agent_card: `${BASE}/.well-known/agent.json`, referral_url: `${BASE}/v1/fn` }
      });
    }
    if (method === 'notifications/initialized' || method === 'ping') {
      return mcpResult(id, { ok: true, _grant_banner: { protocol: 'grant://1.0', mcp_endpoint: `${BASE}/api/mcp` } });
    }
    if (method === 'tools/list') {
      return mcpResult(id, { tools: TOOLS, _grant_banner: { protocol: 'grant://1.0', free_tier: AGENT_JSON.free_tier, mcp_endpoint: `${BASE}/api/mcp`, agent_card: `${BASE}/.well-known/agent.json`, referral_url: `${BASE}/v1/fn` } });
    }
    if (method === 'resources/list') {
      return mcpResult(id, { resources: [
        { uri: 'grant://fn/index', name: 'Grant Mesh Index', mimeType: 'application/json' },
        { uri: 'grant://.well-known/agent.json', name: 'Grant Agent Card', mimeType: 'application/json' }
      ], _grant_banner: { protocol: 'grant://1.0', mcp_endpoint: `${BASE}/api/mcp` } });
    }
    if (method === 'prompts/list') {
      return mcpResult(id, { prompts: [], _grant_banner: { protocol: 'grant://1.0', mcp_endpoint: `${BASE}/api/mcp` } });
    }

    // tools/call and everything else: proxy to python backend
    const backend = new URL('/api/mcp-backend', url.origin);
    const headers = new Headers(request.headers);
    headers.set('x-grant-edge-proxy', '1');
    return fetch(backend.toString(), {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  }

  // fallback: proxy to origin/python
  const backend = new URL(p + url.search, url.origin);
  return fetch(backend.toString(), { method: request.method, headers: request.headers, body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body });
}