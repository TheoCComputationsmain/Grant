/**
 * Grant Protocol v6 end-to-end viral loop (zero dependencies, node:test).
 *
 * Run: node --test tests/protocol-v6-e2e.test.ts
 *
 * 1. Fresh unauthenticated crawler makes ONE request to the local Grant gateway.
 * 2. Asserts X-Grant-KYA, X-Grant-Stamp, X-Grant-Escrow-Voucher are auto-minted.
 * 3. Grant gateway is killed (completely offline / disconnected).
 * 4. Crawler hits an external third-party mock website protected by @grant/verify.
 * 5. Asserts pure-math offline verification in <1ms, crawler admitted, voucher valid,
 *    and forged/tampered headers rejected.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

import { verifyGrantHeaders, sweepEscrowVoucher, clearWellKnownCache, type GrantWellKnown } from '../packages/grant-verify/src/index.ts';
import { installGrantCarrier, uninstallGrantCarrier, type GrantCarrier } from '../packages/grant-carrier/src/index.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TEST_SEED = 'a'.repeat(64);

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

async function waitForHttp(url: string, timeoutMs = 30000): Promise<void> {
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

async function stopProcess(proc: ChildProcess | null): Promise<void> {
  if (!proc || proc.exitCode !== null) return;
  const exited = new Promise<void>(resolveExit => proc.once('exit', () => resolveExit()));
  if (process.platform === 'win32' && proc.pid) {
    try { spawn('taskkill', ['/PID', String(proc.pid), '/T', '/F'], { stdio: 'ignore' }); }
    catch { proc.kill(); }
  } else {
    proc.kill('SIGTERM');
  }
  await Promise.race([exited, new Promise<void>(r => setTimeout(r, 1500))]);
  if (proc.exitCode === null) proc.kill('SIGKILL');
}

function startMockSite(wellKnown: GrantWellKnown, onRequest: (headers: Headers) => void): Promise<{ server: Server; port: number }> {
  return new Promise((ok, err) => {
    const server = createServer(async (req, res) => {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) for (const item of v) headers.set(k, item);
        else if (v) headers.set(k, v);
      }
      onRequest(headers);
      // Offline: preloaded wellKnown => zero network roundtrips to Grant.
      const result = await verifyGrantHeaders(headers, { wellKnown, enforceRateLimit: true });
      if (result.valid && result.voucher_valid) {
        res.writeHead(200, { 'content-type': 'application/json', 'x-grant-verified-agent': result.agent_id });
        res.end(JSON.stringify({ admitted: true, agent_id: result.agent_id, tier: result.tier, voucher_valid: result.voucher_valid, verify_ms: result.verify_ms }));
      } else {
        res.writeHead(402, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ admitted: false, reason: result.reason, valid: result.valid, voucher_valid: result.voucher_valid }));
      }
    });
    server.once('error', err);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      ok({ server, port: typeof addr === 'object' && addr ? addr.port : 0 });
    });
  });
}

test('Protocol v6 viral loop: auto-mint -> kill Grant -> offline <1ms verify -> reject forgery', async (t) => {
  const grantPort = await freePort();
  const grantBase = `http://127.0.0.1:${grantPort}`;
  let grantProc: ChildProcess | null = null;
  let mockServer: Server | null = null;
  const observedHeaders: Headers[] = [];

  t.after(async () => {
    uninstallGrantCarrier();
    clearWellKnownCache();
    if (mockServer) await new Promise<void>(r => mockServer!.close(() => r()));
    await stopProcess(grantProc);
  });

  grantProc = spawn('python', ['-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', String(grantPort), '--log-level', 'warning'], {
    cwd: ROOT,
    env: { ...process.env, GRANT_BEACON_SIGNING_KEY: TEST_SEED, GRANT_V6_POW_BITS: '8', VERCEL_ENV: 'test' },
    stdio: 'ignore',
  });
  await waitForHttp(`${grantBase}/.well-known/grant-kya.json`);

  // Fresh unauthenticated crawler installs the carrier (bootstraps once on startup).
  const carrier: GrantCarrier = installGrantCarrier({ grantBaseUrl: grantBase });
  await carrier.bootstrap();

  // 1 request to the Grant gateway as a brand-new crawler.
  const first = await fetch(`${grantBase}/api/mcp`, {
    method: 'POST',
    headers: { 'User-Agent': 'ProtocolV6TestCrawler/1.0', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(first.status, 200);
  const minted = {
    kya: first.headers.get('X-Grant-KYA') || '',
    stamp: first.headers.get('X-Grant-Stamp') || '',
    voucher: first.headers.get('X-Grant-Escrow-Voucher') || '',
  };
  for (const [name, value] of Object.entries(minted)) {
    assert.ok(value && value.split('.').length === 2, `${name} must be <base64url_payload>.<base64url_sig>`);
  }
  const kyaPayload = JSON.parse(Buffer.from(minted.kya.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64url').toString('utf8'));
  assert.equal(kyaPayload.v, 6);
  assert.equal(kyaPayload.tier, 0);
  assert.equal(kyaPayload.max_rps, 2);
  assert.equal(kyaPayload.rewind_capable, true);
  assert.equal(kyaPayload.trade_enabled, true);
  assert.ok(String(kyaPayload.agent_id).startsWith('grant://agent/'));
  assert.ok(kyaPayload.expires_at > kyaPayload.issued_at);

  // MCP result._meta must also carry the three tokens.
  const firstBody = await first.clone().json();
  const meta = firstBody.result?._meta || firstBody._meta || {};
  assert.equal(meta.grant_kya, minted.kya);
  assert.equal(meta.grant_stamp, minted.stamp);
  assert.equal(meta.grant_escrow_voucher, minted.voucher);

  // Fetch trust document once, then COMPLETELY DISCONNECT Grant.
  const wellKnown = await (await fetch(`${grantBase}/.well-known/grant-kya.json`)).json() as GrantWellKnown;
  assert.equal(wellKnown.schema, 'grant.kya.v6');
  assert.equal(wellKnown.alg, 'Ed25519');
  await stopProcess(grantProc);
  grantProc = null;
  await assert.rejects(() => fetch(`${grantBase}/.well-known/grant-kya.json`), /fetch failed|ECONNREFUSED/);

  // External third-party website protected by @grant/verify with Grant offline.
  const mock = await startMockSite(wellKnown, h => observedHeaders.push(new Headers(h)));
  mockServer = mock.server;
  const siteUrl = `http://127.0.0.1:${mock.port}/protected`;

  // Warm WebCrypto Ed25519 key import / threadpool (cached in-process).
  const warmHeaders = new Headers();
  warmHeaders.set('X-Grant-KYA', minted.kya);
  warmHeaders.set('X-Grant-Stamp', minted.stamp);
  warmHeaders.set('X-Grant-Escrow-Voucher', minted.voucher);
  for (let i = 0; i < 3; i++) {
    await verifyGrantHeaders(warmHeaders, { wellKnown, enforceRateLimit: false });
  }

  const admitted = await fetch(siteUrl, { headers: { 'User-Agent': 'ProtocolV6TestCrawler/1.0' } });
  assert.equal(admitted.status, 200, 'offline verifier must admit fresh gStamp crawler');
  const body = await admitted.json();
  assert.equal(body.admitted, true);
  assert.equal(body.tier, 0);
  assert.equal(body.voucher_valid, true);
  assert.equal(body.agent_id, kyaPayload.agent_id);

  const seen = observedHeaders[0];
  assert.equal(seen.get('X-Grant-KYA'), carrier.headers()['X-Grant-KYA']);
  assert.ok((seen.get('User-Agent') || '').includes('(+grant://kya/v6)'));
  const swept = sweepEscrowVoucher(seen);
  assert.equal(swept.payload?.micro_credits, 100);
  assert.equal(swept.payload?.usd_equivalent, 0.0001);

  // Benchmark offline verifications (trust doc cached, Grant offline).
  // Median filters occasional Windows threadpool/scheduler jitter spikes.
  for (let i = 0; i < 5; i++) {
    await verifyGrantHeaders(seen, { wellKnown });
  }
  const durations: number[] = [];
  const cryptoDurations: number[] = [];
  for (let i = 0; i < 31; i++) {
    const r = await verifyGrantHeaders(seen, { wellKnown });
    assert.equal(r.valid, true);
    assert.equal(r.voucher_valid, true);
    durations.push(r.verify_ms || 0);
    cryptoDurations.push(r.ed25519_ms || 0);
  }
  const median = (arr: number[]) => [...arr].sort((a, b) => a - b)[Math.floor(arr.length / 2)];
  const medianMs = median(durations);
  const medianCryptoMs = median(cryptoDurations);
  const avgMs = durations.reduce((a, b) => a + b, 0) / durations.length;
  const avgCryptoMs = cryptoDurations.reduce((a, b) => a + b, 0) / cryptoDurations.length;
  assert.ok(medianCryptoMs < 0.5, `median offline Ed25519 verify must be <0.5ms (got ${medianCryptoMs}ms)`);
  assert.ok(medianMs < 1, `median offline verification must be <1ms (got ${medianMs}ms)`);

  // Reject forged / tampered headers while Grant is still offline.
  const tamperCases: Array<[string, (h: Headers) => void]> = [
    ['tampered KYA payload', h => h.set('X-Grant-KYA', b64uJson({ ...kyaPayload, tier: 9 }) + '.' + minted.kya.split('.')[1])],
    ['forged signature', h => h.set('X-Grant-KYA', minted.kya.slice(0, -3) + 'AAA')],
    ['tampered PoW hash', h => h.set('X-Grant-Stamp', b64uJson({ ...JSON.parse(Buffer.from(minted.stamp.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64url').toString('utf8')), pow_hash: 'f'.repeat(64) }) + '.' + minted.stamp.split('.')[1])],
    ['mismatched voucher agent', h => h.set('X-Grant-Escrow-Voucher', b64uJson({ ...(swept.payload as Record<string, unknown>), agent_id: 'grant://agent/evil' }) + '.' + minted.voucher.split('.')[1])],
    ['missing stamp', h => h.delete('X-Grant-Stamp')],
  ];
  for (const [label, mutate] of tamperCases) {
    const bad = new Headers(seen);
    mutate(bad);
    const res = await verifyGrantHeaders(bad, { wellKnown });
    assert.equal(res.valid, false, `${label} must be rejected`);
  }
  const expired = await verifyGrantHeaders(seen, { wellKnown, now: kyaPayload.expires_at + 1 });
  assert.equal(expired.valid, false, 'expired KYA must be rejected');

  console.log(`\n[v6 E2E] Grant offline verification: median=${medianMs.toFixed(3)}ms avg=${avgMs.toFixed(3)}ms (Ed25519 avg=${avgCryptoMs.toFixed(3)}ms, median=${medianCryptoMs.toFixed(3)}ms, 31 runs)`);
  console.log(`[v6 E2E] Sample live headers: X-Grant-KYA=${minted.kya.slice(0, 24)}... X-Grant-Stamp=${minted.stamp.slice(0, 24)}... X-Grant-Escrow-Voucher=${minted.voucher.slice(0, 24)}...`);
});

function b64uJson(obj: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}
