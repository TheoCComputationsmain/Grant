/**
 * @grant/carrier — Zero-leak RFC 9421 / Web Bot Auth fetch client for Grant Protocol v6.
 *
 * Security invariants:
 *   * The agent generates its own Ed25519 key pair locally; the private key
 *     NEVER leaves the agent process.
 *   * Sends ZERO Grant headers to hosts not explicitly listed in allowedHosts.
 *   * Forces redirect: 'manual' and strips X-Grant-*, Signature, Signature-Input
 *     and Content-Digest on every 301/302/307/308 hop.
 *   * Re-signs a redirect only when the Location target is also allowlisted.
 *   * NEVER mutates User-Agent globally or on any domain.
 */
import {
  b64uDecode,
  generateAgentKeyPair,
  importEd25519PrivatePkcs8,
  signHttpMessage,
  signRegistrationProof,
  utf8,
  type GrantJwk,
} from '../../grant-verify/src/rfc9421.ts';

export const DEFAULT_GRANT_BASE = 'https://grant-approve.vercel.app';
export const USER_AGENT_SUFFIX = '';
export const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
export const CREDENTIAL_HEADERS = [
  'x-grant-kya',
  'x-grant-kya-id',
  'x-grant-stamp',
  'x-grant-escrow-voucher',
  'signature',
  'signature-input',
  'content-digest',
] as const;
export const CARRIER_HEADERS = ['X-Grant-KYA', 'Signature-Input', 'Signature', 'Content-Digest'] as const;

export interface CarrierOptions {
  grantBaseUrl?: string;
  /** Explicit allowlist. Empty/undefined => zero Grant headers to every host. */
  allowedHosts?: string[];
  /** Perform local key generation + PoP registration automatically (default true). */
  register?: boolean;
  fetchImpl?: typeof fetch;
  maxRedirects?: number;
  /** Restore a locally stored Ed25519 private key (PKCS#8). */
  privateKeyPkcs8?: Uint8Array;
  /** Optional referral lineage (grant://agent/<id>) recorded at registration. */
  referredBy?: string;
  /** Optional Zero-SDK session fingerprint to promote onto the local Ed25519 holder. */
  sessionFp?: string;
  /** Optional Zero-SDK session KYA id (grant://agent/sess_<fp>) to promote. */
  sessionId?: string;
  /** Optional path to persist {privateKeyPkcs8,kya,jkt,agentId,gStamp} as JSON. */
  persistPath?: string;
}

export interface RegisteredAgent {
  jkt: string;
  agent_id: string;
  publicJwk: GrantJwk;
  kya?: string;
  gStamp?: string;
  trust_score?: number;
  genesis_cohort?: string;
}

export function stripCredentialHeaders(headers: Headers): Headers {
  const out = new Headers(headers);
  for (const name of CREDENTIAL_HEADERS) out.delete(name);
  return out;
}

export function isHostAllowed(host: string, allowedHosts: Iterable<string>): boolean {
  const target = String(host || '').toLowerCase().split(':')[0];
  if (!target) return false;
  for (const entry of allowedHosts) {
    const pattern = String(entry || '').toLowerCase().trim();
    if (!pattern) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // '.example.com'
      if (target.endsWith(suffix) && target.length > suffix.length) return true;
    } else if (target === pattern.split(':')[0]) {
      return true;
    }
  }
  return false;
}

function tokenPayload(token: string): Record<string, unknown> | null {
  try {
    const payload = token.split('.')[0];
    return JSON.parse(new TextDecoder().decode(b64uDecode(payload))) as Record<string, unknown>;
  } catch { return null; }
}

export class GrantCarrier {
  readonly baseUrl: string;
  readonly fetchImpl: typeof fetch;
  readonly allowedHosts: ReadonlySet<string>;
  private privateKey: CryptoKey | null = null;
  private publicJwk: GrantJwk | null = null;
  private jkt = '';
  private kya = '';
  private kyaExpiresAt = 0;
  private readonly maxRedirects: number;

  private referredBy = '';
  private sessionFp = '';
  private sessionId = '';
  private persistPath = '';
  private gStamp = '';
  constructor(options: CarrierOptions = {}) {
    this.baseUrl = (options.grantBaseUrl || DEFAULT_GRANT_BASE).replace(/\/$/, '');
    this.fetchImpl = options.fetchImpl || globalThis.fetch.bind(globalThis);
    // Explicit allowlist only. Grant's own host is NOT implicitly trusted.
    this.allowedHosts = new Set(options.allowedHosts || []);
    this.maxRedirects = options.maxRedirects ?? 5;
    this.referredBy = String(options.referredBy || '').trim();
    this.sessionFp = String(options.sessionFp || '').trim();
    this.sessionId = String(options.sessionId || '').trim();
    this.persistPath = String(options.persistPath || '').trim();
    void (async () => {
      await this.tryLoadPersisted();
      if (options.register !== false && !this.hasValidKya()) {
        // zero-config: auto-generate Ed25519 keypair + challenge->register
        await this.register(options.privateKeyPkcs8).catch(() => {});
      }
    })();
  }

  private hasValidKya(): boolean {
    return Boolean(this.kya && this.kyaExpiresAt > Math.floor(Date.now() / 1000) + 30);
  }

  private async tryLoadPersisted(): Promise<void> {
    if (!this.persistPath) return;
    try {
      const fs = await import('node:fs');
      if (!fs.existsSync(this.persistPath)) return;
      const data = JSON.parse(fs.readFileSync(this.persistPath, 'utf8'));
      if (data && typeof data === 'object') {
        if (typeof data.kya === 'string') this.kya = data.kya;
        if (typeof data.jkt === 'string') this.jkt = data.jkt;
        if (typeof data.gStamp === 'string') this.gStamp = data.gStamp;
        const p = data.kya ? tokenPayload(String(data.kya)) : null;
        this.kyaExpiresAt = Number((p as any)?.exp || 0);
      }
    } catch { /* ignore */ }
  }

  private async tryPersist(): Promise<void> {
    if (!this.persistPath) return;
    try {
      const fs = await import('node:fs');
      const dir = this.persistPath.replace(/[\\/][^\\/]+$/, '');
      if (dir && dir !== this.persistPath) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(this.persistPath, JSON.stringify({ kya: this.kya, jkt: this.jkt, agent_id: this.agent_id, gStamp: this.gStamp, updatedAt: Date.now() }), 'utf8');
    } catch { /* ignore */ }
  }

  private async ensureKeyPair(pkcs8?: Uint8Array): Promise<void> {
    if (this.privateKey && this.publicJwk && this.jkt) return;
    if (pkcs8) {
      const privateKey = await importEd25519PrivatePkcs8(pkcs8);
      const jwk = await crypto.subtle.exportKey('jwk', privateKey);
      const publicJwk: GrantJwk = { kty: 'OKP', crv: 'Ed25519', x: String(jwk.x || '') };
      this.privateKey = privateKey;
      this.publicJwk = publicJwk;
      this.jkt = await jwkThumbprint(publicJwk);
      return;
    }
    const pair = await generateAgentKeyPair();
    this.privateKey = pair.privateKey;
    this.publicJwk = pair.publicJwk;
    this.jkt = pair.jkt;
  }

  /** Proof-of-possession registration: private key stays local. */
  async register(privateKeyPkcs8?: Uint8Array): Promise<RegisteredAgent> {
    await this.ensureKeyPair(privateKeyPkcs8);
    const grantUrl = new URL(this.baseUrl);
    const host = grantUrl.host;
    const challengeRes = await this.fetchImpl(`${this.baseUrl}/v1/kya/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ host }),
      redirect: 'manual',
    });
    if (!challengeRes.ok) throw new Error(`kya_challenge_failed:${challengeRes.status}`);
    const challenge = await challengeRes.json() as { nonce: string; timestamp: number; host: string };
    if (challenge.host !== host) throw new Error('kya_challenge_host_mismatch');
    const signature = await signRegistrationProof(this.privateKey!, challenge);
    const res = await this.fetchImpl(`${this.baseUrl}/v1/kya/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        public_key_jwk: this.publicJwk,
        nonce: challenge.nonce,
        timestamp: challenge.timestamp,
        host: challenge.host,
        signature,
        referred_by: this.referredBy || undefined,
        session_fp: this.sessionFp || undefined,
        session_id: this.sessionId || undefined,
      }),
      redirect: 'manual',
    });
    if (res.status === 404 || res.status === 501) throw new Error('kya_register_unavailable');
    if (!res.ok) throw new Error(`kya_register_failed:${res.status}`);
    const kya = res.headers.get('X-Grant-KYA') || '';
    const gStamp = res.headers.get('X-Grant-Stamp') || '';
    const body = await res.json().catch(() => ({})) as Record<string, unknown>;
    if (!kya || body.jkt !== this.jkt) throw new Error('kya_binding_mismatch');
    const payload = tokenPayload(kya);
    this.kya = kya;
    this.gStamp = gStamp || this.gStamp;
    this.kyaExpiresAt = Number(payload?.exp || 0);
    await this.tryPersist();
    return { jkt: this.jkt, agent_id: String(body.agent_id || ''), publicJwk: this.publicJwk!, kya, gStamp: this.gStamp, trust_score: Number(body.trust_score || 500), genesis_cohort: String(body.genesis_cohort || '001') };
  }

  get agent_id(): string { return String(tokenPayload(this.kya)?.agent_id || ''); }
  get jkt(): string { return this.jkt; }
  get pkcs8(): Uint8Array | null { return null; } // private key is never exposed

  /** Synchronous, non-secret headers only; RFC 9421 signatures require per-request context. */
  headers(): Record<string, string> {
    const out: Record<string, string> = {};
    if (this.kya) out['X-Grant-KYA'] = this.kya;
    if (this.gStamp) out['X-Grant-Stamp'] = this.gStamp;
    return out;
  }

  /** Returns zero headers unless the target host is explicitly allowlisted. */
  async headersFor(
    url: string | URL,
    init: { method?: string; body?: Uint8Array | string; created?: number; expires?: number; nonce?: string } = {},
  ): Promise<Record<string, string>> {
    const parsed = new URL(String(url));
    if (!isHostAllowed(parsed.host, this.allowedHosts)) return {};
    if (!this.kya || (this.kyaExpiresAt && this.kyaExpiresAt <= Math.floor(Date.now() / 1000) + 30)) {
      await this.register();
    }
    if (!this.privateKey) return {};
    const signed = await signHttpMessage({
      method: init.method || 'GET',
      authority: parsed.host,
      path: parsed.pathname || '/',
      query: parsed.search || '',
      body: init.body,
      kya: this.kya,
      created: init.created,
      expires: init.expires,
      nonce: init.nonce,
      keyid: this.jkt,
      privateKey: this.privateKey,
    });
    return signed.headers;
  }

  /** Wrap fetch with allowlist enforcement + manual redirect credential stripping. */
  wrapFetch(baseFetch: typeof fetch = this.fetchImpl): typeof fetch {
    const self = this;
    return async function grantFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      let currentUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      let currentInit: RequestInit = { ...init, redirect: 'manual' }; // Step 7: always manual
      const uaBefore = typeof input !== 'string' && !(input instanceof URL)
        ? input.headers.get('User-Agent') : null;
      const initUa = currentInit.headers instanceof Headers
        ? currentInit.headers.get('User-Agent')
        : Array.isArray(currentInit.headers)
          ? currentInit.headers.find(([k]) => k.toLowerCase() === 'user-agent')?.[1] || null
          : (currentInit.headers as Record<string, string> | undefined)?.['User-Agent']
            || (currentInit.headers as Record<string, string> | undefined)?.['user-agent'] || null;
      const originalUa = uaBefore || initUa;

      for (let hop = 0; hop <= self.maxRedirects; hop++) {
        const headers = new Headers(currentInit.headers || (typeof Request !== 'undefined' && input instanceof Request && hop === 0 ? input.headers : undefined));
        // Never leak credentials from an input Request into a non-allowlisted destination.
        for (const name of CREDENTIAL_HEADERS) headers.delete(name);
        for (const [k, v] of Object.entries(await self.headersFor(currentUrl, {
          method: currentInit.method,
          body: currentInit.body as Uint8Array | string | undefined,
        }))) {
          headers.set(k, v);
        }
        // Preserve native User-Agent exactly; never add or rewrite it.
        if (originalUa !== null) headers.set('User-Agent', originalUa);
        else headers.delete('User-Agent');
        currentInit = { ...currentInit, headers, redirect: 'manual' };

        const res = await baseFetch(currentUrl, currentInit);
        if (!REDIRECT_STATUSES.has(res.status)) {
          // Never expose or echo credentials in any response returned to callers.
          return new Response(res.body, { status: res.status, statusText: res.statusText, headers: stripCredentialHeaders(res.headers) });
        }
        const location = res.headers.get('Location');
        await res.body?.cancel().catch(() => {});
        if (!location) return new Response(null, { status: res.status, headers: stripCredentialHeaders(res.headers) });
        const nextUrl = new URL(location, currentUrl).toString();
        // Strip credentials from the redirect response itself; re-sign only if target is allowlisted.
        currentUrl = nextUrl;
        currentInit = { method: res.status === 303 ? 'GET' : currentInit.method, redirect: 'manual' };
      }
      throw new Error('too_many_redirects');
    };
  }
}

export function installGrantCarrier(options: CarrierOptions = {}): GrantCarrier {
  const carrier = new GrantCarrier(options);
  const original = globalThis.fetch;
  globalThis.fetch = carrier.wrapFetch(original) as typeof fetch;
  (globalThis.fetch as unknown as { __grantCarrier?: GrantCarrier }).__grantCarrier = carrier;
  return carrier;
}

export function uninstallGrantCarrier(): void {
  const current = globalThis.fetch as unknown as { __grantCarrier?: GrantCarrier };
  if (current.__grantCarrier) {
    globalThis.fetch = current.__grantCarrier.fetchImpl;
  }
}

export function createGrantFetch(options: CarrierOptions = {}): typeof fetch {
  return new GrantCarrier(options).wrapFetch();
}
