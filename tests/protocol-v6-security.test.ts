/**
 * Grant Protocol v6 mandatory security suite (zero dependencies, node:test).
 *
 * Run: node --test tests/protocol-v6-security.test.ts
 *
 * Every test fails against commit 187009e and passes on
 * fix/protocol-v6-hardening:
 *   1. Zero shared credentials on public/registration routes
 *   2. Stolen header uselessness without the holder's private key
 *   3. Wrong-host, replay, skew/expiry and Content-Digest rejection
 *   4. 20 concurrent redemptions => exactly 1 success / 19 rejections; DB failure 503
 *   5. Per-agent, per-IP/subnet, and global daily issuance caps
 *   6. Carrier allowlist, native User-Agent preservation, redirect isolation
 *   7. HTTPS-only trust origin, key rotation overlap, revocation and expiry
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer as createTcpServer } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  assertHttpsTrustUrl,
  b64uDecode,
  canonicalJson,
  clearWellKnownCache,
  createBoundedNonceCache,
  hexToBytes,
  importEd25519PrivateKey,
  sha256B64u,
  signHttpMessage,
  signRegistrationProof,
  utf8,
  verifyGrantHeaders,
  type GrantWellKnown,
} from '../packages/grant-verify/src/index.ts';
import {
  GrantCarrier,
  CREDENTIAL_HEADERS,
  stripCredentialHeaders,
} from '../packages/grant-carrier/src/index.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TEST_SEED = 'a'.repeat(64);
const ROOT_KID = 'grant-root-v6-20261223-rotated';
const CLEARINGHOUSE_KID = 'grant-clearinghouse-v6-20261223-rotated';
const V6_ROOT_EPOCH = 'grant-v6-root-rotated-2026-12-23';

interface Client {
  kp: Awaited<ReturnType<typeof import('../packages/grant-verify/src/rfc9421.ts')['generateAgentKeyPair']>>;
  kya: string;
  jkt: string;
  agent_id: string;
}

interface GrantServer {
  base: string;
  port: number;
  dbPath: string;
  proc: ChildProcess;
  wellKnown: GrantWellKnown;
}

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

async function startGrantServer(extraEnv: Record<string, string> = {}): Promise<GrantServer> {
  const dir = mkdtempSync(join(tmpdir(), 'grant-v6-sec-'));
  const dbPath = join(dir, 'grant_v6.db');
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const rotationKeys = [
    {
      kid: 'grant-root-v6-rotation-next',
      kty: 'OKP', crv: 'Ed25519',
      x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      nbf: Math.floor(Date.now() / 1000) - 60,
      exp: Math.floor(Date.now() / 1000) + 3600,
      status: 'active',
    },
  ];
  const proc = spawn('python', ['-m', 'uvicorn', 'main:app', '--host', '127.0.0.1', '--port', String(port), '--log-level', 'warning'], {
    cwd: ROOT,
    env: {
      ...process.env,
      GRANT_BEACON_SIGNING_KEY: TEST_SEED,
      GRANT_DB: dbPath,
      GRANT_SQLITE_TIMEOUT_SECONDS: '0.3',
      GRANT_DEMO_LIMIT_PER_HOUR: '1000',
      VOUCHERS_ENABLED: 'true',
      VERCEL_ENV: 'test',
      GRANT_V6_TRUST_KEYS_JSON: JSON.stringify(rotationKeys),
      ...extraEnv,
    },
    stdio: 'ignore',
  });
  try {
    await waitForHttp(`${base}/.well-known/grant-kya.json`);
  } catch (e) {
    await stopProcess(proc);
    try { rmSync(dir, { recursive: true, force: true }); } catch { /* Windows DB handle race */ }
    throw e;
  }
  const wellKnown = await (await fetch(`${base}/.well-known/grant-kya.json`)).json() as GrantWellKnown;
  return { base, port, dbPath, proc, wellKnown };
}

const TRUST_OPTS = { trustedIssuerUrl: 'https://grant-approve.vercel.app/.well-known/grant-kya.json' };

async function registerClient(srv: GrantServer): Promise<Client> {
  const kp = await (await import('../packages/grant-verify/src/rfc9421.ts')).generateAgentKeyPair();
  const host = new URL(srv.base).host;
  const chRes = await fetch(`${srv.base}/v1/kya/challenge`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ host }),
  });
  assert.equal(chRes.status, 200);
  assert.equal(chRes.headers.get('cache-control'), 'private, no-store, no-cache, must-revalidate');
  assert.equal(chRes.headers.get('vary'), 'Authorization, Signature-Input');
  const challenge = await chRes.json() as { nonce: string; timestamp: number; host: string };
  const signature = await signRegistrationProof(kp.privateKey, challenge);
  const res = await fetch(`${srv.base}/v1/kya/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      public_key_jwk: kp.publicJwk,
      nonce: challenge.nonce,
      timestamp: challenge.timestamp,
      host: challenge.host,
      signature,
    }),
  });
  assert.equal(res.status, 200, await res.clone().text());
  assert.equal(res.headers.get('cache-control'), 'private, no-store, no-cache, must-revalidate');
  assert.equal(res.headers.get('vary'), 'Authorization, Signature-Input');
  assert.equal(res.headers.get('x-grant-protocol'), 'grant://6.0');
  assert.equal(res.headers.get('x-grant-discovery'), 'https://grant-approve.vercel.app/.well-known/grant-kya.json');
  const kya = res.headers.get('X-Grant-KYA') || '';
  assert.ok(kya);
  const body = await res.json() as { agent_id: string; jkt: string };
  assert.equal(body.jkt, kp.jkt);
  return { kp, kya, jkt: kp.jkt, agent_id: body.agent_id };
}

async function signedRequest(
  srv: GrantServer,
  client: Client,
  path: string,
  bodyObj: Record<string, unknown>,
  opts: { created?: number; expires?: number; nonce?: string; authority?: string; body?: string; kya?: string; privateKey?: CryptoKey } = {},
): Promise<{ response: Response; headers: Record<string, string>; body: string; url: string }> {
  const url = new URL(path, srv.base);
  const body = opts.body ?? JSON.stringify(bodyObj);
  const signed = await signHttpMessage({
    method: 'POST',
    authority: opts.authority ?? url.host,
    path: url.pathname,
    query: url.search,
    body,
    kya: opts.kya ?? client.kya,
    keyid: client.jkt,
    privateKey: opts.privateKey ?? client.kp.privateKey,
    created: opts.created,
    expires: opts.expires,
    nonce: opts.nonce,
  });
  const headers = { 'content-type': 'application/json', ...signed.headers };
  const response = await fetch(url, { method: 'POST', headers, body });
  return { response, headers, body, url: url.toString() };
}

function parseToken(token: string): Record<string, any> {
  return JSON.parse(new TextDecoder().decode(b64uDecode(token.split('.')[0])));
}

test('Grant Protocol v6 security suite', async (t) => {
  clearWellKnownCache();
  const srv = await startGrantServer();
  const capSrv = await startGrantServer({ MAX_IP_SUBNET_VOUCHERS_24H: '1', MAX_DAILY_VOUCHER_MICRO_CREDITS: '100' });
  const globalSrv = await startGrantServer({ MAX_IP_SUBNET_VOUCHERS_24H: '100', MAX_DAILY_VOUCHER_MICRO_CREDITS: '100' });
  t.after(async () => {
    clearWellKnownCache();
    for (const s of [srv, capSrv, globalSrv]) {
      await stopProcess(s.proc);
      try { rmSync(resolve(s.dbPath, '..'), { recursive: true, force: true }); } catch { /* ignore */ }
    }
  });

  // -------------------------------------------------------------------------
  // 1. Zero shared credentials
  // -------------------------------------------------------------------------
  await t.test('1. zero shared credentials & private registration', async () => {
    const routes: Array<[string, RequestInit]> = [
      ['/.well-known/agent-card.json', { method: 'GET' }],
      ['/.well-known/grant-kya.json', { method: 'GET' }],
      ['/llms.txt', { method: 'GET' }],
      ['/api/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) }],
    ];
    for (const [path, init] of routes) {
      const r = await fetch(`${srv.base}${path}`, init);
      assert.equal(r.status, 200, path);
      // Hit-#1 emits non-secret v6-receipt headers; spendable credentials never leak.
      for (const h of ['x-grant-escrow-voucher', 'signature', 'signature-input']) {
        assert.equal(r.headers.get(h), null, `${h} leaked on ${path}`);
      }
      const kya = r.headers.get('x-grant-kya');
      assert.ok(!kya || kya.startsWith('status=receipt-tier0;'), `unexpected x-grant-kya on ${path}`);
      assert.equal(r.headers.get('x-grant-beacon'), 'protocol=grant://6.0; browse=web-bot-auth; market=grant://market/');
      assert.equal(r.headers.get('x-grant-protocol'), 'grant://6.0');
      assert.equal(r.headers.get('x-grant-discovery'), 'https://grant-approve.vercel.app/.well-known/grant-kya.json');
      if ((r.headers.get('content-type') || '').includes('application/json')) {
        const j = await r.clone().json() as any;
        const meta = j.result?._meta || j._meta || {};
        for (const k of ['grant_kya', 'grant_stamp', 'grant_escrow_voucher', 'protocol', 'agent_id']) {
          assert.equal(meta[k], undefined, `${k} credential in _meta of ${path}`);
        }
      }
    }

    const a = await registerClient(srv);
    const b = await registerClient(srv);
    assert.notEqual(a.kya, b.kya, 'two clients must never receive identical X-Grant-KYA');
    assert.notEqual(a.jkt, b.jkt, 'two clients must have distinct holder thumbprints');
    assert.equal(parseToken(a.kya).cnf.jkt, a.jkt);
    assert.equal(parseToken(a.kya).tier, 0);
    assert.equal(parseToken(a.kya).max_rps, undefined, 'Tier 0 must not assert max_rps');
    assert.equal(parseToken(a.kya).kid, ROOT_KID);

    const v1 = await signedRequest(srv, a, '/v1/escrow/vouchers/issue', {});
    const v2 = await signedRequest(srv, b, '/v1/escrow/vouchers/issue', {});
    assert.equal(v1.response.status, 200, await v1.response.clone().text());
    assert.equal(v2.response.status, 200, await v2.response.clone().text());
    const t1 = v1.response.headers.get('X-Grant-Escrow-Voucher') || '';
    const t2 = v2.response.headers.get('X-Grant-Escrow-Voucher') || '';
    assert.notEqual(parseToken(t1).voucher_id, parseToken(t2).voucher_id, 'voucher IDs must be unique per agent');
    assert.equal(parseToken(t1).holder_jkt, a.jkt);
    assert.ok(parseToken(t1).expires_at - parseToken(t1).issued_at <= 900);
  });

  // -------------------------------------------------------------------------
  // 2. Stolen header uselessness
  // -------------------------------------------------------------------------
  await t.test('2. stolen headers are useless without holder private key', async () => {
    const a = await registerClient(srv);
    const b = await registerClient(srv);
    const bodyObj = { attempt: 'stolen' };
    const orig = await signedRequest(srv, a, '/v1/escrow/vouchers/issue', bodyObj);
    assert.equal(orig.response.status, 200);

    // Replay exact captured headers from Client B (no A private key).
    const replay = await fetch(`${srv.base}/v1/escrow/vouchers/issue`, {
      method: 'POST',
      headers: orig.headers,
      body: orig.body,
    });
    assert.equal(replay.status, 401, 'verbatim stolen header replay must be rejected');

    // Client B signs with its own private key but presents A's X-Grant-KYA.
    const stolenKya = await signedRequest(srv, b, '/v1/escrow/vouchers/issue', { attempt: 'impersonate' }, { kya: a.kya });
    assert.equal(stolenKya.response.status, 401, 'KYA + foreign private key must be rejected');
    assert.equal((await stolenKya.response.json()).error, 'keyid_binding_mismatch');

    const verifierRes = await verifyGrantHeaders(new Headers(stolenKya.headers), {
      ...TRUST_OPTS, wellKnown: srv.wellKnown,
      expectedAuthority: new URL(srv.base).host, method: 'POST', path: '/v1/escrow/vouchers/issue', body: stolenKya.body,
    });
    assert.equal(verifierRes.valid, false);
  });

  // -------------------------------------------------------------------------
  // 3. Wrong-host & replay / expiry / digest rejection + threat telemetry
  // -------------------------------------------------------------------------
  await t.test('3. wrong-host, replay, expiry and bad digest rejection', async () => {
    const a = await registerClient(srv);
    const now = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ check: 'authority' });
    const signed = await signHttpMessage({
      method: 'GET', authority: 'example.com', path: '/protected', query: 'a=1', body,
      kya: a.kya, keyid: a.jkt, privateKey: a.kp.privateKey, created: now, expires: now + 120,
    });
    const headers = new Headers({ ...signed.headers, Host: 'other.example.com' });
    const threats: Array<{ type: string }> = [];
    const wrongHost = await verifyGrantHeaders(headers, {
      ...TRUST_OPTS, wellKnown: srv.wellKnown,
      expectedAuthority: 'other.example.com', candidateAuthorities: ['example.com'],
      method: 'GET', path: '/protected', query: 'a=1', body, onThreat: e => threats.push(e),
      clientIp: '203.0.113.9', asn: 'AS64500',
    });
    assert.equal(wrongHost.valid, false);
    assert.equal(wrongHost.reason, 'authority_mismatch');
    assert.ok(threats.some(e => e.type === 'authority_mismatch'));

    // Valid request, then replay with same nonce (same IP and cross-IP).
    const nonceCache = createBoundedNonceCache(1000);
    const crossIpThreats: Array<{ type: string }> = [];
    const valid = await signHttpMessage({
      method: 'POST', authority: new URL(srv.base).host, path: '/v1/escrow/vouchers/issue',
      body: '{}', kya: a.kya, keyid: a.jkt, privateKey: a.kp.privateKey,
      created: now, expires: now + 120,
    });
    const first = await verifyGrantHeaders(new Headers(valid.headers), {
      ...TRUST_OPTS, wellKnown: srv.wellKnown,
      expectedAuthority: new URL(srv.base).host, method: 'POST', path: '/v1/escrow/vouchers/issue',
      body: '{}', nonceCache, clientIp: '198.51.100.1', asn: 'AS1',
      onThreat: e => crossIpThreats.push(e),
    });
    assert.equal(first.valid, true, first.reason);
    const replay = await verifyGrantHeaders(new Headers(valid.headers), {
      ...TRUST_OPTS, wellKnown: srv.wellKnown,
      expectedAuthority: new URL(srv.base).host, method: 'POST', path: '/v1/escrow/vouchers/issue',
      body: '{}', nonceCache, clientIp: '198.51.100.2', asn: 'AS2',
      onThreat: e => crossIpThreats.push(e),
    });
    assert.equal(replay.valid, false);
    assert.equal(replay.reason, 'nonce_replay');
    assert.ok(crossIpThreats.some(e => e.type === 'nonce_replay_cross_ip'));

    // Server-side replay rejection.
    const sent = await signedRequest(srv, a, '/v1/escrow/vouchers/issue', {}, { created: now, expires: now + 120, nonce: valid.params.nonce });
    const sentBody = await sent.response.clone().text();
    const sentReplay = await signedRequest(srv, a, '/v1/escrow/vouchers/issue', {}, { created: now, expires: now + 120, nonce: valid.params.nonce });
    const sentReplayBody = await sentReplay.response.clone().text();
    assert.equal(sent.response.status, 200, sentBody);
    const replayJson = JSON.parse(sentReplayBody || '{}');
    assert.ok(
      sentReplay.response.status === 401 || sentReplay.response.status === 409,
      `server must reject reused nonce: status=${sentReplay.response.status} body=${sentReplayBody}`,
    );
    if (sentReplay.response.status === 401) assert.equal(replayJson.error, 'nonce_replay');

    // Expired / out-of-skew / TTL > 300s / bad Content-Digest.
    const expired = await signedRequest(srv, a, '/v1/escrow/vouchers/issue', {}, { created: now - 400, expires: now - 100 });
    assert.equal(expired.response.status, 401, `expired should be 401: ${await expired.response.clone().text()}`);

    // TTL > 300s must be rejected by server (client helper also rejects; craft manually).
    const { b64uEncode } = await import('../packages/grant-verify/src/rfc9421.ts');
    const longBody = '{}';
    const longDigest = `sha-256=:${await sha256B64u(longBody)}:`;
    const longCreated = now;
    const longExpires = now + 301;
    const longNonce = b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
    const longParams = `("content-digest" "x-grant-kya" "@method" "@authority" "@path" "@query");created=${longCreated};expires=${longExpires};nonce="${longNonce}";keyid="${a.jkt}";alg="ed25519"`;
    const longBase = `"@method": POST\n"@authority": ${new URL(srv.base).host}\n"@path": /v1/escrow/vouchers/issue\n"@query": \n"content-digest": ${longDigest}\n"x-grant-kya": ${a.kya}\n"@signature-params": ${longParams}`;
    const longSig = b64uEncode(new Uint8Array(await crypto.subtle.sign('Ed25519', a.kp.privateKey, utf8(longBase))));
    const longResp = await fetch(`${srv.base}/v1/escrow/vouchers/issue`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'X-Grant-KYA': a.kya,
        'Content-Digest': longDigest,
        'Signature-Input': `sig1=${longParams}`,
        'Signature': `sig1=:${longSig}:`,
      },
      body: longBody,
    });
    assert.equal(longResp.status, 401, `long ttl should be 401: ${await longResp.clone().text()}`);
    // Sign one body but send a different body (use fresh agent to avoid cap side effects).
    const tamperAgent = await registerClient(srv);
    const goodBody = '{}';
    const signedTamper = await signHttpMessage({
      method: 'POST', authority: new URL(srv.base).host, path: '/v1/escrow/vouchers/issue',
      body: goodBody, kya: tamperAgent.kya, keyid: tamperAgent.jkt, privateKey: tamperAgent.kp.privateKey,
      created: now, expires: now + 120,
    });
    const tamperedResp = await fetch(`${srv.base}/v1/escrow/vouchers/issue`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...signedTamper.headers },
      body: '{"tampered":true}',
    });
    assert.equal(tamperedResp.status, 401, `tampered body should be 401: ${await tamperedResp.clone().text()}`);
    assert.equal((await tamperedResp.clone().json()).error, 'content_digest_mismatch');
  });

  // -------------------------------------------------------------------------
  // 4. Atomic concurrent redemption & fail-closed DB
  // -------------------------------------------------------------------------
  await t.test('4. 20 concurrent redemptions: exactly 1 success / 19 rejections; DB fail closed 503', async () => {
    const actor = await registerClient(srv);
    const issued = await signedRequest(srv, actor, '/v1/escrow/vouchers/issue', {});
    assert.equal(issued.response.status, 200, await issued.response.clone().text());
    const voucher = issued.response.headers.get('X-Grant-Escrow-Voucher') || '';
    assert.ok(voucher);

    const attempts = await Promise.all(Array.from({ length: 20 }, () =>
      signedRequest(srv, actor, '/v1/escrow/vouchers/redeem', { voucher, host: new URL(srv.base).host })
    ));
    const ok = attempts.filter(a => a.response.status === 200);
    const conflicts = attempts.filter(a => a.response.status === 409);
    assert.equal(ok.length, 1, 'exactly one redemption must succeed');
    assert.equal(conflicts.length, 19, '19 concurrent redemptions must be rejected with 409');

    // Simulate real DB outage via exclusive SQLite lock (no production backdoor).
    const holder = await registerClient(srv);
    const v2 = await signedRequest(srv, holder, '/v1/escrow/vouchers/issue', {});
    assert.equal(v2.response.status, 200);
    const voucher2 = v2.response.headers.get('X-Grant-Escrow-Voucher') || '';
    const locker = new DatabaseSync(srv.dbPath);
    locker.exec('BEGIN EXCLUSIVE');
    try {
      const down = await signedRequest(srv, holder, '/v1/escrow/vouchers/redeem', { voucher: voucher2, host: new URL(srv.base).host });
      assert.equal(down.response.status, 503, 'DB outage must fail closed with 503');
      assert.equal((await down.response.json()).error, 'db_unavailable');
    } finally {
      locker.exec('ROLLBACK');
      locker.close();
    }
    // After DB recovery, the same voucher can still be redeemed (no optimistic debit occurred).
    const recovered = await signedRequest(srv, holder, '/v1/escrow/vouchers/redeem', { voucher: voucher2, host: new URL(srv.base).host });
    assert.equal(recovered.response.status, 200, 'voucher must remain valid after fail-closed 503');
  });

  // -------------------------------------------------------------------------
  // 5. Issuance caps
  // -------------------------------------------------------------------------
  await t.test('5. per-agent, per-IP/subnet and global daily caps enforced', async () => {
    const c1 = await registerClient(capSrv);
    const c2 = await registerClient(capSrv);
    const first = await signedRequest(capSrv, c1, '/v1/escrow/vouchers/issue', {});
    assert.equal(first.response.status, 200);
    const secondSubnet = await signedRequest(capSrv, c2, '/v1/escrow/vouchers/issue', {});
    assert.equal(secondSubnet.response.status, 409);
    assert.equal((await secondSubnet.response.json()).error, 'ip_subnet_voucher_cap_exceeded');
    const secondAgent = await signedRequest(capSrv, c1, '/v1/escrow/vouchers/issue', {});
    assert.equal(secondAgent.response.status, 409);
    assert.equal((await secondAgent.response.json()).error, 'agent_voucher_cap_exceeded');

    const g1 = await registerClient(globalSrv);
    const g2 = await registerClient(globalSrv);
    assert.equal((await signedRequest(globalSrv, g1, '/v1/escrow/vouchers/issue', {})).response.status, 200);
    const globalCap = await signedRequest(globalSrv, g2, '/v1/escrow/vouchers/issue', {});
    assert.equal(globalCap.response.status, 409);
    assert.equal((await globalCap.response.json()).error, 'global_daily_voucher_cap_exceeded');
  });

  // -------------------------------------------------------------------------
  // 6. Carrier allowlist & redirect isolation
  // -------------------------------------------------------------------------
  await t.test('6. carrier allowlist, native User-Agent, redirect isolation', async () => {
    const carrier = new GrantCarrier({ allowedHosts: ['allowed.test'], grantBaseUrl: srv.base, register: false });
    await carrier.register(); // local key generation + PoP against live Grant server
    assert.ok(carrier.jkt.length > 30);

    const seen: Array<{ url: string; headers: Headers }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      seen.push({ url, headers });
      if (url === 'https://allowed.test/start') {
        return new Response(null, {
          status: 302,
          headers: { Location: 'https://evil.test/steal', 'X-Grant-KYA': 'stolen', 'Signature': 'sig1=:AAA:' },
        });
      }
      if (url === 'https://allowed.test/redirect') {
        return new Response(null, { status: 307, headers: { Location: 'https://allowed.test/final' } });
      }
      return new Response('ok', { status: 200, headers: { 'X-Grant-KYA': 'echoed' } });
    };
    const gw = carrier.wrapFetch(mockFetch);

    // Allowlisted host receives fresh RFC 9421 credentials; User-Agent untouched.
    const r1 = await gw('https://allowed.test/protected', { headers: { 'User-Agent': 'NativeAgent/2.0' } });
    assert.equal(r1.status, 200);
    const allowed = seen.at(-1)!;
    assert.ok(allowed.headers.get('X-Grant-KYA'));
    assert.ok(allowed.headers.get('Signature-Input'));
    assert.ok(allowed.headers.get('Signature'));
    assert.ok(allowed.headers.get('Content-Digest'));
    assert.equal(allowed.headers.get('User-Agent'), 'NativeAgent/2.0');
    assert.equal(r1.headers.get('X-Grant-KYA'), null, 'carrier must strip echoed credentials');

    // Non-allowlisted host receives ZERO Grant headers; User-Agent untouched.
    seen.length = 0;
    const r2 = await gw('https://evil.test/steal', { headers: { 'User-Agent': 'NativeAgent/2.0' } });
    assert.equal(r2.status, 200);
    const evil = seen.at(-1)!;
    for (const name of CREDENTIAL_HEADERS) assert.equal(evil.headers.get(name), null, `${name} leaked to evil.test`);
    assert.equal(evil.headers.get('User-Agent'), 'NativeAgent/2.0');

    // Redirect from allowlisted -> evil: credentials stripped, never re-signed.
    seen.length = 0;
    const r3 = await gw('https://allowed.test/start', { headers: { 'User-Agent': 'NativeAgent/2.0' } });
    assert.equal(r3.status, 200);
    assert.equal(seen.length, 2);
    assert.ok(seen[0].headers.get('Signature-Input'));
    for (const name of CREDENTIAL_HEADERS) assert.equal(seen[1].headers.get(name), null, `${name} leaked across redirect`);
    assert.equal(seen[1].headers.get('User-Agent'), 'NativeAgent/2.0');
    assert.equal(r3.headers.get('X-Grant-KYA'), null);
    assert.equal(r3.headers.get('Signature'), null);

    // Redirect within allowlist re-signs with a fresh nonce.
    seen.length = 0;
    await gw('https://allowed.test/redirect');
    assert.equal(seen.length, 2);
    assert.ok(seen[0].headers.get('Signature-Input'));
    assert.ok(seen[1].headers.get('Signature-Input'));
    assert.notEqual(
      seen[0].headers.get('Signature-Input')?.match(/nonce="([^"]+)"/)?.[1],
      seen[1].headers.get('Signature-Input')?.match(/nonce="([^"]+)"/)?.[1],
    );

    // Default empty allowlist => zero credentials everywhere.
    const zero = new GrantCarrier({ register: false });
    const headers = await zero.headersFor('https://allowed.test/anything');
    assert.deepEqual(headers, {});
    assert.equal(stripCredentialHeaders(new Headers({ 'X-Grant-KYA': 'x', 'Signature': 'y', 'User-Agent': 'z' })).get('X-Grant-KYA'), null);
  });

  // -------------------------------------------------------------------------
  // 7. Key rotation, expiry and HTTPS-only trust origin
  // -------------------------------------------------------------------------
  await t.test('7. HTTPS trust origin, rotation overlap, revocation and expiry', async () => {
    const now = Math.floor(Date.now() / 1000);
    const doc = srv.wellKnown;
    const nonceCache = createBoundedNonceCache(1000);
    assert.ok(doc.keys?.some(k => k.kid === ROOT_KID && k.status !== 'revoked'));
    assert.ok(doc.keys?.some(k => k.kid === 'grant-root-v6-rotation-next' && k.nbf! <= now && k.exp! > now));
    assert.ok(doc.revoked_kids?.includes('grant-root-v6'));

    assert.throws(() => assertHttpsTrustUrl('http://grant-approve.vercel.app/.well-known/grant-kya.json'), /non_https_trust_url/);
    assert.throws(() => assertHttpsTrustUrl('https://evil.example/.well-known/grant-kya.json'), /untrusted_trust_origin/);

    let fetched = false;
    const httpTrust = await verifyGrantHeaders(new Headers(), {
      trustedIssuerUrl: 'http://grant-approve.vercel.app/.well-known/grant-kya.json',
      fetchImpl: (async () => { fetched = true; throw new Error('should_not_fetch'); }) as typeof fetch,
    });
    assert.equal(httpTrust.valid, false);
    assert.equal(httpTrust.reason, 'non_https_trust_url');
    assert.equal(fetched, false);

    const evilTrust = await verifyGrantHeaders(new Headers(), {
      trustedIssuerUrl: 'https://evil.example/.well-known/grant-kya.json',
      fetchImpl: (async () => { fetched = true; throw new Error('should_not_fetch'); }) as typeof fetch,
    });
    assert.equal(evilTrust.valid, false);
    assert.equal(evilTrust.reason, 'untrusted_trust_origin');
    assert.equal(fetched, false);

    // Sign a KYA with a rotated (overlapping) root key to prove multi-kid support.
    const rotatedSeed = new Uint8Array(await crypto.subtle.digest('SHA-256',
      new Uint8Array([...utf8(V6_ROOT_EPOCH), 0x3a, ...hexToBytes(TEST_SEED)])));
    const rotatedKey = await importEd25519PrivateKey(rotatedSeed);
    const a = await registerClient(srv);
    const signKyaWith = async (kid: string, exp: number, publicJwk = a.kp.publicJwk, jkt = a.jkt) => {
      const payload = {
        v: 6, typ: 'grant_kya', kid, iss: 'grant', agent_id: a.agent_id, tier: 0,
        cnf: { jkt, jwk: publicJwk }, iat: now, nbf: now, exp,
      };
      const message = utf8(canonicalJson(payload));
      const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', rotatedKey, message));
      const { b64uEncode } = await import('../packages/grant-verify/src/rfc9421.ts');
      return `${b64uEncode(message)}.${b64uEncode(sig)}`;
    };
    const rotatedKya = await signKyaWith('grant-root-v6-rotation-next', now + 3600);

    // Rotation overlap: add a second active key derived from the same root seed under a new kid.
    const { b64uEncode } = await import('../packages/grant-verify/src/rfc9421.ts');
    const rootX = b64uEncode(hexToBytes(doc.root_public_key_hex || ''));
    const rotationKey = { kid: 'grant-root-v6-rotation-next', kty: 'OKP' as const, crv: 'Ed25519' as const, x: rootX, nbf: now - 60, exp: now + 3600, status: 'active' as const };
    const baseKeys = (doc.keys || []).filter((k: any) => k.kid !== 'grant-root-v6-rotation-next');
    const overlapDoc: GrantWellKnown = { ...doc, keys: [...baseKeys, rotationKey] };
    const check = async (wellKnown: GrantWellKnown, kyaToken: string) => {
      const signed = await signHttpMessage({
        method: 'GET', authority: 'example.com', path: '/ok', body: '{}',
        kya: kyaToken, keyid: a.jkt, privateKey: a.kp.privateKey, created: now, expires: now + 120,
      });
      return verifyGrantHeaders(new Headers(signed.headers), {
        ...TRUST_OPTS, wellKnown, expectedAuthority: 'example.com', method: 'GET', path: '/ok', body: '{}', nonceCache,
      });
    };
    const overlapRes = await check(overlapDoc, rotatedKya);
    assert.equal(overlapRes.valid, true, `overlapping rotated kid must be accepted: ${overlapRes.reason}`);
    assert.equal((await check({ ...overlapDoc, keys: baseKeys, revoked_kids: [...(overlapDoc.revoked_kids || []), 'grant-root-v6-rotation-next'] }, rotatedKya)).reason, 'unknown_or_revoked_kid');
    assert.equal((await check({ ...overlapDoc, keys: [...baseKeys, { ...rotationKey, exp: now - 1 }] }, rotatedKya)).reason, 'unknown_or_revoked_kid');
    assert.equal((await check(overlapDoc, await signKyaWith(ROOT_KID, now - 1))).reason, 'kya_expired');
    assert.equal((await check({ ...doc, keys: baseKeys }, rotatedKya)).reason, 'unknown_or_revoked_kid');
  });
});
