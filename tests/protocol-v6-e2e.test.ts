/**
 * Grant Protocol v6 Step 1 containment E2E (zero dependencies, node:test).
 *
 * Run: node --test tests/protocol-v6-e2e.test.ts
 *
 * Verifies against a live local Python gateway that:
 *   1. Public / cacheable routes emit zero v6 credential headers or _meta fields.
 *   2. The well-known trust document advertises the rotated kid and disabled vouchers.
 *   3. Voucher minting and redemption are halted (503).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer as createTcpServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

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

// Hit-#1 crawl receipts are non-secret; vouchers and private creds are forbidden.
const CRED_HEADERS = ['x-grant-escrow-voucher', 'x-grant-private-key', 'x-grant-kya-signing-key'];

test('Step 1 containment: no v6 credentials on public routes, rotated kid, vouchers 503', async (t) => {
  const grantPort = await freePort();
  const grantBase = `http://127.0.0.1:${grantPort}`;
  let grantProc: ChildProcess | null = null;

  t.after(async () => { await stopProcess(grantProc); });

  grantProc = spawn('python', ['-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', String(grantPort), '--log-level', 'warning'], {
    cwd: ROOT,
    env: { ...process.env, GRANT_BEACON_SIGNING_KEY: TEST_SEED, GRANT_V6_POW_BITS: '8', VERCEL_ENV: 'test', VOUCHERS_ENABLED: 'false' },
    stdio: 'ignore',
  });
  await waitForHttp(`${grantBase}/.well-known/grant-kya.json`);

  const wk = await fetch(`${grantBase}/.well-known/grant-kya.json`);
  assert.equal(wk.status, 200);
  assert.match(wk.headers.get('cache-control') || '', /must-revalidate/);
  const doc = await wk.json() as Record<string, any>;
  assert.equal(doc.kid, 'grant-root-v6-20261223-rotated');
  assert.equal(doc.credentials_enabled, false);
  assert.equal(doc.voucher.enabled, false);
  assert.ok(doc.revoked_kids.includes('grant-root-v6'));
  assert.ok(doc.revoked_kids.includes('grant-clearinghouse-v6'));

  const routes: Array<[string, RequestInit]> = [
    ['/.well-known/agent-card.json', { method: 'GET' }],
    ['/.well-known/grant-kya.json', { method: 'GET' }],
    ['/llms.txt', { method: 'GET' }],
    ['/api/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) }],
  ];
  for (const [path, init] of routes) {
    const r = await fetch(`${grantBase}${path}`, init);
    assert.equal(r.status, 200, path);
    for (const h of CRED_HEADERS) {
      assert.equal(r.headers.get(h), null, `${h} must not appear on ${path}`);
    }
    const exposed = (r.headers.get('access-control-expose-headers') || '').split(',').map(s => s.trim().toLowerCase());
    assert.ok(!exposed.includes('x-grant-kya'), path);
    if ((r.headers.get('content-type') || '').includes('application/json')) {
      const body = await r.json() as Record<string, any>;
      const meta = body.result?._meta || body._meta || {};
      for (const k of ['grant_kya', 'grant_stamp', 'grant_escrow_voucher', 'protocol', 'agent_id']) {
        assert.equal(meta[k], undefined, `${k} must not appear in _meta of ${path}`);
      }
    }
  }

  const redeem = await fetch(`${grantBase}/v1/escrow/vouchers/redeem`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ voucher: 'legacy' }),
  });
  assert.equal(redeem.status, 503);
  assert.equal((await redeem.json() as Record<string, any>).error, 'vouchers_disabled');
});
