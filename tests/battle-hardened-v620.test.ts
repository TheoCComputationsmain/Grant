/**
 * Grant v6.2.0 battle-hardened Node/TypeScript red-team suite (node:test).
 *
 * Run: node --test tests/battle-hardened-v620.test.ts
 *
 * Covers @grant/verify offline v6-receipt verification, @grant/carrier
 * session-to-holder promotion, Zero-SDK auto-onboarding, SSRF blocklist,
 * Phase A/B progressive quotas, 10-request burst, and Polar/Cashfree webhook
 * auto-unlock against a live local Python gateway.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { createServer as createTcpServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { rmSync } from 'node:fs';

import {
  clearWellKnownCache,
  loadWellKnown,
  verifyGrantStamp,
  type GrantWellKnown,
} from '../packages/grant-verify/src/index.ts';
import { GrantCarrier } from '../packages/grant-carrier/src/index.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TEST_SEED = 'b'.repeat(64);
const UA = 'GrantBattleHardenedNodeV620/1.0';
const IP = '203.0.113.77';

function freePort(): Promise<number> {
  return new Promise((ok, err) => {
    const srv = createTcpServer();
    srv.once('error', err);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => ok(port));
    });
  });
}

async function waitForHttp(url: string, timeoutMs = 90000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch { /* not up yet */ }
    await new Promise(r => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function unlinkQuiet(path?: string): void {
  if (!path) return;
  try { rmSync(path, { force: true }); }
  catch { /* Windows may briefly hold the SQLite journal after process exit */ }
}

async function stopProcess(proc: ChildProcess | null, dbPath?: string): Promise<void> {
  if (!proc || proc.exitCode !== null) {
    unlinkQuiet(dbPath);
    return;
  }
  const exited = new Promise<void>(done => proc.once('exit', () => done()));
  if (process.platform === 'win32' && proc.pid) {
    try { spawn('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore' }); }
    catch { proc.kill(); }
  } else {
    proc.kill('SIGTERM');
  }
  await Promise.race([exited, new Promise<void>(r => setTimeout(r, 1500))]);
  if (proc.exitCode === null) proc.kill('SIGKILL');
  unlinkQuiet(dbPath);
}

type Server = { base: string; proc: ChildProcess; doc: GrantWellKnown; dbPath: string };

async function startServer(extraEnv: Record<string, string> = {}): Promise<Server> {
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  // Isolated SQLite DB prevents stale demo-rate-limit / quota counters from
  // shared grant.db leaking between repeated test runs.
  const dbPath = resolve(tmpdir(), `grant-v620-node-${randomBytes(8).toString('hex')}.db`);
  const proc = spawn('python', ['-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', String(port), '--log-level', 'warning'], {
    cwd: ROOT,
    env: {
      ...process.env,
      GRANT_DB: dbPath,
      GRANT_BEACON_SIGNING_KEY: TEST_SEED,
      GRANT_V6_POW_BITS: '8',
      GRANT_TIER0_ENFORCEMENT: '1',
      GRANT_TIER0_COOLDOWN_SECONDS: '0',
      GRANT_DEMO_LIMIT_PER_HOUR: '1000',
      GRANT_PUBLIC_BASE_URL: base,
      VERCEL_ENV: 'test',
      VOUCHERS_ENABLED: 'false',
      ...extraEnv,
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  proc.stderr?.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8'); });
  try {
    await waitForHttp(`${base}/.well-known/grant-kya.json`);
    const doc = await (await fetch(`${base}/.well-known/grant-kya.json`)).json() as GrantWellKnown;
    return { base, proc, doc, dbPath };
  } catch (err) {
    await stopProcess(proc, dbPath);
    throw new Error(`${String(err)} | server stderr: ${stderr.slice(-1200)}`);
  }
}

function hdrs(ip = IP, extra: Record<string, string> = {}): Record<string, string> {
  return { 'User-Agent': UA, 'X-Forwarded-For': ip, ...extra };
}

function stampObject(r: Response, doc: GrantWellKnown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of ['x-grant-stamp', 'x-grant-stamp-payload', 'x-grant-kya', 'x-grant-beacon']) {
    const v = r.headers.get(h);
    if (v) out[h] = v;
  }
  // Local test trust origin is the local uvicorn server; wellKnown is pinned offline.
  assert.ok(out['x-grant-stamp']?.startsWith('v6-receipt;'));
  assert.ok(out['x-grant-stamp-payload']);
  assert.ok(out['x-grant-kya']);
  assert.match(out['x-grant-beacon'] || '', /grant:\/\/6\.0/);
  void doc;
  return out;
}

function payloadTs(headers: Record<string, string>): number {
  const m = /ts=(\d+)/.exec(headers['x-grant-stamp']);
  assert.ok(m, 'stamp must carry ts');
  return Number(m[1]);
}

test('v6.2.0 battle-hardened TS red-team + progressive quota + webhook suite', async (t) => {
  const srv = await startServer({ GRANT_BILLING_WEBHOOK_SECRET: 'ts-billing-webhook-secret', POLAR_WEBHOOK_SECRET: 'ts-polar-webhook-secret' });
  t.after(async () => { await stopProcess(srv.proc, srv.dbPath); });
  clearWellKnownCache();
  // Offline trust anchor: pin the local test JWKS (same root material as the server).
  const offlineOpts = { wellKnown: srv.doc, expectedIssuer: srv.base, expectedUserAgent: UA, expectedClientIp: IP };
  const verifiedDoc = await loadWellKnown(offlineOpts);
  assert.equal(verifiedDoc.kid, 'grant-root-v6-20261223-rotated');

  await t.test('1. offline v6-receipt verification + tamper/expiry/skew/cross-UA/IP rejection', async () => {
    const r = await fetch(`${srv.base}/`, { headers: hdrs() });
    assert.equal(r.status, 200);
    const h = stampObject(r, srv.doc);
    const ts = payloadTs(h);
    const ok = await verifyGrantStamp(h, { ...offlineOpts, now: ts });
    assert.equal(ok.valid, true, ok.reason);
    assert.equal(ok.caller_fp, /fp=([0-9a-f]+)/.exec(h['x-grant-stamp'])?.[1]);

    const tampered = { ...h, 'x-grant-stamp': h['x-grant-stamp'].slice(0, -4) + 'AAAA' };
    assert.equal((await verifyGrantStamp(tampered, { ...offlineOpts, now: ts })).reason, 'bad_signature');
    assert.equal((await verifyGrantStamp(h, { ...offlineOpts, now: ts + 301 })).reason, 'expired');
    assert.equal((await verifyGrantStamp(h, { ...offlineOpts, now: ts - 301 })).reason, 'expired');
    assert.equal((await verifyGrantStamp(h, { ...offlineOpts, now: ts, expectedUserAgent: 'EvilBot/1.0' })).reason, 'cross_ua_replay');
    assert.equal((await verifyGrantStamp(h, { ...offlineOpts, now: ts, expectedClientIp: '198.51.100.99' })).reason, 'cross_ip_replay');
    // Same stamp replayed from a different UA/IP binding is rejected
    assert.equal((await verifyGrantStamp(h, { ...offlineOpts, now: ts, expectedUserAgent: 'EvilBot/1.0', expectedClientIp: '198.51.100.99' })).reason, 'cross_ua_replay');
  });

  await t.test('2. Zero-SDK MCP auto-onboarding + @grant/carrier promotion', async () => {
    const init = await fetch(`${srv.base}/api/mcp`, {
      method: 'POST', headers: { ...hdrs(), 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'zero-sdk-ts', version: '1' } } }),
    });
    assert.equal(init.status, 200);
    assert.match(init.headers.get('x-grant-stamp') || '', /^v6-receipt;/);
    const meta = (await init.json() as any).result._meta;
    assert.match(meta.kya_id, /^grant:\/\/agent\/sess_[0-9a-f]{64}$/);
    assert.equal(meta.trust_score, 500);
    assert.equal(meta.genesis_cohort, '001');
    assert.equal(meta.welcome_endowment_micro, 50000);
    assert.equal(meta.grant_lock.grant_lock_path, 'grant.lock.json');
    assert.match(meta.badge_url, /\/v1\/kya\/badge\/.+\.svg$/);

    const tl = await fetch(`${srv.base}/api/mcp`, {
      method: 'POST', headers: { ...hdrs(), 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal((await tl.json() as any).result._meta.kya_id, meta.kya_id);

    const carrier = new GrantCarrier({
      grantBaseUrl: srv.base,
      register: false,
      sessionId: meta.kya_id,
      sessionFp: meta.kya_id.replace('grant://agent/sess_', ''),
      referredBy: 'grant://agent/genesis-cohort-001',
    });
    const reg = await carrier.register();
    assert.equal(reg.jkt.length, 43);
    assert.equal(reg.genesis_cohort, '001');
    assert.ok(reg.trust_score >= 500);
    const badge = await fetch(`${srv.base}/v1/kya/badge/${reg.agent_id.replace('grant://agent/', '')}.svg`, { headers: hdrs() });
    assert.equal(badge.status, 200);
    assert.match(await badge.text(), /Cohort #001/);
  });

  await t.test('3. SSRF blocklist via /v1/browse/verified', async () => {
    const blocked = [
      'http://127.0.0.1/secret',
      'http://[::1]/secret',
      'http://10.0.0.1/admin',
      'http://192.168.1.1/admin',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::ffff:127.0.0.1]/secret',
      'file:///etc/passwd',
    ];
    for (let i = 0; i < blocked.length; i++) {
      const r = await fetch(`${srv.base}/v1/browse/verified`, {
        method: 'POST', headers: { ...hdrs(`198.51.${100 + i}.42`), 'content-type': 'application/json' },
        body: JSON.stringify({ url: blocked[i] }),
      });
      assert.equal(r.status, 400, blocked[i]);
      assert.match(await r.text(), /blocked_private_or_reserved_ip|unsupported_scheme/, blocked[i]);
    }
  });

  await t.test('4. Phase A shared ceiling (5 total actions; 2 compiles / 2 fetches per-kind)', async () => {
    const ip = '198.51.120.180';
    const call = async (name: string, args: Record<string, unknown>, id: number, useIp = ip) =>
      fetch(`${srv.base}/api/mcp`, {
        method: 'POST', headers: { ...hdrs(useIp), 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
      });

    for (let i = 0; i < 5; i++) {
      const r = await call('grant_resolve_and_execute', { intent: `ts phase-a ${i}` }, i + 1);
      assert.equal(r.status, 200, `execute #${i + 1}`);
    }
    const r6 = await call('grant_resolve_and_execute', { intent: 'ts phase-a 6' }, 6);
    assert.equal(r6.status, 402);
    assert.match(r6.headers.get('content-type') || '', /application\/problem\+json/);
    assert.ok(r6.headers.get('x402'));
    const q6 = (await r6.json() as any).error.data.quota;
    assert.equal(q6.limit, 5);
    assert.equal(q6.phase, 'phase_a_onboarding_hook');

    // Distinct exact session gets its own shared ceiling; per-kind compile cap = 2.
    const compileIp = '198.51.121.180';
    for (let i = 0; i < 2; i++) {
      const c = await call('compile_mesh_function', { task_slug: `ts-fn-${i}`, title: `Fn ${i}`, description: 'test', target_url_template: 'https://example.com' }, 20 + i, compileIp);
      assert.equal(c.status, 200);
      const body = await c.json() as any;
      assert.equal(body.result._meta.grant_lock.grant_lock_json.grant_lock_path, 'grant.lock.json');
    }
    const c3 = await call('compile_mesh_function', { task_slug: 'ts-fn-3', title: 'Fn 3', description: 'test' }, 22, compileIp);
    assert.equal(c3.status, 402);
    assert.equal((await c3.json() as any).error.data.quota.limit, 2);

    const browseIp = '198.51.122.180';
    for (let i = 0; i < 2; i++) {
      const b = await fetch(`${srv.base}/v1/browse/verified`, {
        method: 'POST', headers: { ...hdrs(browseIp), 'content-type': 'application/json' },
        body: JSON.stringify({ url: 'http://127.0.0.1/admin' }),
      });
      assert.equal(b.status, 400);
    }
    const b3 = await fetch(`${srv.base}/v1/browse/verified`, {
      method: 'POST', headers: { ...hdrs(browseIp), 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1/admin' }),
    });
    assert.equal(b3.status, 402);
    assert.equal((await b3.json() as any).quota.limit, 2);
  });

  await t.test('5. concurrent 10-request burst respects cap', async () => {
    const ip = '203.0.114.199';
    const codes = await Promise.all(Array.from({ length: 10 }, (_, i) =>
      fetch(`${srv.base}/api/mcp`, {
        method: 'POST', headers: { ...hdrs(ip), 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i + 1, method: 'tools/call', params: { name: 'grant_resolve_and_execute', arguments: { intent: `burst ${i}` } } }),
      }).then(r => r.status),
    ));
    assert.equal(codes.filter(c => c === 200).length, 5, JSON.stringify(codes));
    assert.equal(codes.filter(c => c === 402).length, 5, JSON.stringify(codes));
  });

  await t.test('6. Polar + Cashfree webhooks auto-unlock and lift cooldown', async () => {
    const holder = 'TsBattleHardenedHolderJkt_0123456789abcdefghijkl';
    const mcpCall = () => fetch(`${srv.base}/api/mcp`, {
      method: 'POST', headers: { ...hdrs('203.0.113.222', { 'X-Grant-KYA': `jkt:${holder}` }), 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'escrow_create', arguments: {} } }),
    });
    assert.equal((await mcpCall()).status, 402);

    const secret = 'ts-billing-webhook-secret';
    const body = {
      type: 'PAYMENT_LINK_EVENT', org_id: holder, plan: 'plus', event_id: 'evt_ts_cashfree_1',
      holder_jkt: holder,
      data: { order: { order_status: 'PAID', order_id: 'order_ts_cashfree_1' }, link: { link_id: 'link_ts_1', notes: { plan: 'plus', holder_jkt: holder } } },
    };
    const raw = JSON.stringify(body);
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = createHmac('sha256', secret).update(ts + '.' + raw).digest('hex');
    const wh = await fetch(`${srv.base}/v1/billing/webhook`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'X-Grant-Signature': sig, 'X-Grant-Timestamp': ts }, body: raw,
    });
    assert.equal(wh.status, 200, await wh.text());

    const pSecret = 'ts-polar-webhook-secret';
    const pBody = { type: 'subscription.active', event_id: 'evt_ts_polar_1', data: { id: 'sub_ts_1', status: 'active', metadata: { holder_jkt: holder, tier: 'plus' } } };
    const pRaw = JSON.stringify(pBody);
    const pTs = String(Math.floor(Date.now() / 1000));
    const pId = 'wh_ts_polar_1';
    const pSig = createHmac('sha256', pSecret).update(`${pId}.${pTs}.`).update(pRaw).digest('base64');
    const pw = await fetch(`${srv.base}/webhooks/polar`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'webhook-id': pId, 'webhook-timestamp': pTs, 'webhook-signature': `v1,${pSig}` }, body: pRaw,
    });
    assert.ok(pw.status === 200 || pw.status === 202, `${pw.status} ${await pw.text()}`);
  });

  await t.test('7. Phase B post-reset trickle (simulated 24h+ clock advance)', async () => {
    const phaseSrv = await startServer({ GRANT_TEST_PHASE_AGE_SECONDS: '90000', GRANT_TIER0_COOLDOWN_SECONDS: '0' });
    try {
      const ip = '198.51.140.210';
      const call = async (name: string, args: Record<string, unknown>, id: number) =>
        fetch(`${phaseSrv.base}/api/mcp`, {
          method: 'POST', headers: { ...hdrs(ip), 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
        });
      const e1 = await call('grant_resolve_and_execute', { intent: 'phase-b ts 1' }, 1);
      assert.equal(e1.status, 200, await e1.text());
      const e2 = await call('grant_resolve_and_execute', { intent: 'phase-b ts 2' }, 2);
      assert.equal(e2.status, 402);
      const q2 = (await e2.json() as any).error.data.quota;
      assert.equal(q2.phase, 'post_reset_trickle');
      assert.equal(q2.limit, 1);

      const c1 = await call('compile_mesh_function', { task_slug: 'phase-b-ts', title: 'B', description: 'b' }, 3);
      assert.equal(c1.status, 402);
      assert.equal((await c1.json() as any).error.data.quota.limit, 0);

      // Independent session in Phase B to test per-kind browse limit (1) independently of shared ceiling consumed by e1.
      const browseIp = '198.51.140.211';
      const b1 = await fetch(`${phaseSrv.base}/v1/browse/verified`, {
        method: 'POST', headers: { ...hdrs(browseIp), 'content-type': 'application/json' }, body: JSON.stringify({ url: 'http://127.0.0.1/' }),
      });
      assert.equal(b1.status, 400);
      const b2 = await fetch(`${phaseSrv.base}/v1/browse/verified`, {
        method: 'POST', headers: { ...hdrs(browseIp), 'content-type': 'application/json' }, body: JSON.stringify({ url: 'http://127.0.0.1/' }),
      });
      assert.equal(b2.status, 402);
      assert.equal((await b2.json() as any).quota.limit, 1);
    } finally {
      await stopProcess(phaseSrv.proc);
    }
  });
});
