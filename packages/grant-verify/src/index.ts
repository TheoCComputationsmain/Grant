/**
 * @grant/verify — Hardened RFC 9421 / Web Bot Auth verifier for Grant Protocol v6.
 *
 * Zero dependencies, WebCrypto only. Holder-bound: a Grant-signed X-Grant-KYA
 * certificate carries cnf.jkt/cnf.jwk, and every authenticated request must
 * carry a fresh RFC 9421 signature produced by that exact Ed25519 private key.
 *
 * Trust material is loaded only from a configured HTTPS trustedIssuerUrl.
 */
import {
  ALLOWED_CLOCK_SKEW_SECONDS,
  COVERED_COMPONENTS,
  MAX_SIGNATURE_TTL_SECONDS,
  b64uDecode,
  b64uEncode,
  buildSignatureBase,
  canonicalJson,
  hexToBytes,
  importEd25519PublicKey,
  jwkThumbprint,
  parseContentDigest,
  parseSignature,
  parseSignatureInput,
  sha256B64u,
  type GrantJwk,
  type SignatureParams,
} from './rfc9421.ts';

export * from './rfc9421.ts';

export const DEFAULT_TRUSTED_ISSUER_URL = 'https://grant-approve.vercel.app/.well-known/grant-kya.json';
export const DEFAULT_TRUSTED_HOSTS = ['grant-approve.vercel.app', 'grant-pied.vercel.app'] as const;

export interface GrantTrustKey extends GrantJwk {
  kid: string;
  nbf?: number;
  exp?: number;
  status?: 'active' | 'revoked';
}

export interface GrantWellKnown {
  schema: string;
  protocol: string;
  issuer: string;
  v: number;
  kid: string;
  alg: string;
  keys?: GrantTrustKey[];
  revoked_kids?: string[];
  trustedIssuerUrl?: string;
  root_public_key_hex?: string;
  clearinghouse_public_key_hex?: string;
  credentials_enabled?: boolean;
  voucher?: Record<string, unknown>;
}

export type HeaderSource =
  | Headers
  | Record<string, string | string[] | undefined>
  | { get(name: string): string | null };

export interface GrantThreatEvent {
  type: 'nonce_replay_cross_ip' | 'authority_mismatch' | 'invalid_signature_burst' | 'untrusted_trust_origin';
  agent_id?: string;
  jkt?: string;
  nonce?: string;
  client_ip?: string;
  asn?: string;
  count?: number;
  at: number;
  detail?: string;
}

export interface NonceRecord {
  ip: string;
  asn: string;
  expiresAt: number;
  agentId: string;
}

export interface NonceCache {
  get(nonce: string): NonceRecord | undefined;
  set(nonce: string, record: NonceRecord): void;
  clear?(): void;
  size?: number;
}

export interface GrantVerifyOptions {
  /** HTTPS-only origin of the Grant JWKS trust document. */
  trustedIssuerUrl?: string;
  /** Additional explicitly trusted HTTPS hostnames for trustedIssuerUrl. */
  trustedIssuerHosts?: string[];
  /** Preloaded trust doc for fully offline verification. */
  wellKnown?: GrantWellKnown;
  cacheTtlMs?: number;
  now?: number;
  fetchImpl?: typeof fetch;
  /** Receiving server's exact authority (host[:port]); must match @authority. */
  expectedAuthority?: string;
  /** Known foreign authorities used only for authority-mismatch threat diagnostics. */
  candidateAuthorities?: string[];
  method?: string;
  path?: string;
  query?: string;
  body?: Uint8Array | string;
  nonceCache?: NonceCache;
  onThreat?: (event: GrantThreatEvent) => void;
  clientIp?: string;
  asn?: string;
  skewSeconds?: number;
  invalidBurstThreshold?: number;
  invalidBurstWindowMs?: number;
  /** Expected UA/IP/path/issuer binding for v6-receipt stamp replay protection. */
  expectedUserAgent?: string;
  expectedClientIp?: string;
  expectedPath?: string;
  expectedIssuer?: string;
}

export interface GrantVerification {
  valid: boolean;
  tier: number;
  agent_id: string;
  jkt: string;
  voucher_valid: boolean;
  claims: Record<string, unknown>;
  reason?: string;
  verify_ms?: number;
  ed25519_ms?: number;
  threat_events: GrantThreatEvent[];
}

const WELL_KNOWN_CACHE = new Map<string, { doc: GrantWellKnown; expiresAt: number }>();
const KEY_CACHE = new Map<string, CryptoKey>();
const NONCE_STORE: NonceCache = createBoundedNonceCache(50_000);
const INVALID_SIGNATURE_EVENTS: number[] = [];

export function createBoundedNonceCache(maxEntries = 50_000): NonceCache {
  const map = new Map<string, NonceRecord>();
  return {
    get: (k: string) => map.get(k),
    set: (k: string, v: NonceRecord) => {
      if (map.size >= maxEntries) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) map.delete(oldest);
      }
      map.delete(k);
      map.set(k, v); // LRU refresh
    },
    clear: () => map.clear(),
    get size() { return map.size; },
  };
}

const encoder = new TextEncoder();

export function getHeader(headers: HeaderSource, name: string): string {
  try {
    if (typeof (headers as Headers).get === 'function') {
      return String((headers as Headers).get(name) || '').trim();
    }
  } catch { /* fall through */ }
  const rec = headers as Record<string, string | string[] | undefined>;
  const lower = name.toLowerCase();
  for (const k of Object.keys(rec)) {
    if (k.toLowerCase() === lower) {
      const v = rec[k];
      return String(Array.isArray(v) ? v[0] || '' : v || '').trim();
    }
  }
  return '';
}

/** Step 8: reject plain HTTP and any domain outside the explicit HTTPS allowlist. */
export function assertHttpsTrustUrl(url: string, extraHosts: string[] = []): URL {
  let parsed: URL;
  try {
    parsed = new URL(String(url || ''));
  } catch {
    throw new Error('invalid_trust_url');
  }
  if (parsed.protocol !== 'https:') throw new Error('non_https_trust_url');
  if (parsed.username || parsed.password) throw new Error('untrusted_trust_origin');
  const allowed = new Set<string>([...DEFAULT_TRUSTED_HOSTS, ...extraHosts]);
  if (!allowed.has(parsed.hostname.toLowerCase())) throw new Error('untrusted_trust_origin');
  return parsed;
}

export function validateTrustDoc(doc: GrantWellKnown, now: number): void {
  if (!doc || doc.schema !== 'grant.kya.v6' || doc.protocol !== 'grant://6.0') {
    throw new Error('invalid_well_known');
  }
  if (doc.trustedIssuerUrl) assertHttpsTrustUrl(doc.trustedIssuerUrl);
  const keys = activeTrustKeys(doc, now);
  if (keys.length === 0) throw new Error('no_active_trust_keys');
}

export function activeTrustKeys(doc: GrantWellKnown, now: number): GrantTrustKey[] {
  const revoked = new Set(doc.revoked_kids || []);
  const keys: GrantTrustKey[] = Array.isArray(doc.keys) ? doc.keys : [];
  return keys.filter(k =>
    k.status !== 'revoked' &&
    !revoked.has(k.kid) &&
    (k.nbf === undefined || Number(k.nbf) <= now) &&
    (k.exp === undefined || Number(k.exp) > now)
  );
}

export async function loadWellKnown(options: GrantVerifyOptions = {}, now = Math.floor(Date.now() / 1000)): Promise<GrantWellKnown> {
  if (options.wellKnown) {
    validateTrustDoc(options.wellKnown, now);
    return options.wellKnown;
  }
  const url = options.trustedIssuerUrl || DEFAULT_TRUSTED_ISSUER_URL;
  assertHttpsTrustUrl(url, options.trustedIssuerHosts);
  const ttl = options.cacheTtlMs ?? 300_000;
  const cached = WELL_KNOWN_CACHE.get(url);
  if (cached && cached.expiresAt > Date.now()) return cached.doc;
  const fetcher = options.fetchImpl || globalThis.fetch;
  const res = await fetcher(url, { cache: 'no-store' });
  if (!res.ok) throw new Error('well_known_unavailable');
  const doc = (await res.json()) as GrantWellKnown;
  validateTrustDoc(doc, now);
  WELL_KNOWN_CACHE.set(url, { doc, expiresAt: Date.now() + ttl });
  return doc;
}

export function clearWellKnownCache(): void {
  WELL_KNOWN_CACHE.clear();
  KEY_CACHE.clear();
  NONCE_STORE.clear?.();
  STAMP_REPLAY_STORE.clear?.();
  INVALID_SIGNATURE_EVENTS.length = 0;
}

async function cachedPublicKey(key: GrantTrustKey): Promise<CryptoKey> {
  const cacheId = `${key.kid}:${key.x}`;
  const hit = KEY_CACHE.get(cacheId);
  if (hit) return hit;
  const imported = await importEd25519PublicKey(key);
  KEY_CACHE.set(cacheId, imported);
  return imported;
}

export function splitToken(token: string): { payload: Record<string, unknown>; message: Uint8Array; sig: Uint8Array } {
  const parts = String(token || '').split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new Error('malformed_token');
  const message = b64uDecode(parts[0]);
  const sig = b64uDecode(parts[1]);
  if (sig.length !== 64) throw new Error('invalid_signature_length');
  const payload = JSON.parse(new TextDecoder().decode(message));
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('invalid_payload');
  return { payload, message, sig };
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function emitThreat(options: GrantVerifyOptions, event: GrantThreatEvent): void {
  try { options.onThreat?.(event); } catch { /* telemetry must never break verification */ }
}

function recordInvalidSignatureBurst(options: GrantVerifyOptions, nowMs: number): boolean {
  const threshold = options.invalidBurstThreshold ?? 10;
  const windowMs = options.invalidBurstWindowMs ?? 10_000;
  while (INVALID_SIGNATURE_EVENTS.length && INVALID_SIGNATURE_EVENTS[0] < nowMs - windowMs) {
    INVALID_SIGNATURE_EVENTS.shift();
  }
  INVALID_SIGNATURE_EVENTS.push(nowMs);
  if (INVALID_SIGNATURE_EVENTS.length >= threshold) {
    emitThreat(options, {
      type: 'invalid_signature_burst',
      client_ip: options.clientIp,
      asn: options.asn,
      count: INVALID_SIGNATURE_EVENTS.length,
      at: Math.floor(nowMs / 1000),
    });
    INVALID_SIGNATURE_EVENTS.length = 0;
    return true;
  }
  return false;
}

/**
 * Verify a Grant-signed escrow voucher structure (offline signature + claims).
 * Actual single-use redemption MUST happen online via atomic DB CAS.
 */
export async function verifyVoucherToken(
  voucherToken: string,
  doc: GrantWellKnown,
  now = Math.floor(Date.now() / 1000),
  skew = ALLOWED_CLOCK_SKEW_SECONDS,
): Promise<{ payload: Record<string, unknown> | null; valid: boolean; reason?: string }> {
  try {
    const { payload, message, sig } = splitToken(voucherToken);
    if (payload.v !== 6 || payload.typ !== 'grant_escrow_voucher') return { payload, valid: false, reason: 'unexpected_voucher_claims' };
    const holderJkt = String(payload.holder_jkt || '');
    if (holderJkt.length < 40) return { payload, valid: false, reason: 'missing_holder_jkt' };
    const iat = Number(payload.issued_at);
    const exp = Number(payload.expires_at);
    if (!Number.isFinite(iat) || !Number.isFinite(exp) || exp <= now || iat > now + skew || exp - iat > 900) {
      return { payload, valid: false, reason: 'voucher_expired' };
    }
    const key = doc.keys?.find(k => k.kid === payload.kid && k.status !== 'revoked' && !(doc.revoked_kids || []).includes(k.kid));
    if (!key) return { payload, valid: false, reason: 'unknown_voucher_kid' };
    const pub = await cachedPublicKey(key);
    const ok = await crypto.subtle.verify('Ed25519', pub, sig, message);
    return { payload, valid: ok, reason: ok ? undefined : 'bad_voucher_signature' };
  } catch (e) {
    return { payload: null, valid: false, reason: e instanceof Error ? e.message : 'voucher_error' };
  }
}

export async function verifyGrantHeaders(
  headers: HeaderSource,
  options: GrantVerifyOptions = {},
): Promise<GrantVerification> {
  const started = performance.now();
  const now = options.now ?? Math.floor(Date.now() / 1000);
  const skew = options.skewSeconds ?? ALLOWED_CLOCK_SKEW_SECONDS;
  const threat_events: GrantThreatEvent[] = [];
  const fail = (reason: string, agent_id = '', jkt = '', extra: Record<string, unknown> = {}): GrantVerification => {
    const isSignatureFailure = /signature|digest|nonce|authority|kya|keyid|ttl|skew|expired|covered/i.test(reason);
    if (isSignatureFailure) recordInvalidSignatureBurst(options, performance.now());
    return {
      valid: false,
      tier: -1,
      agent_id,
      jkt,
      voucher_valid: false,
      claims: extra,
      reason,
      verify_ms: performance.now() - started,
      threat_events,
    };
  };

  try {
    // Step 8: HTTPS pinned trust origin; never fetch JWKS over http:// or untrusted domains.
    const trustUrl = options.trustedIssuerUrl || DEFAULT_TRUSTED_ISSUER_URL;
    assertHttpsTrustUrl(trustUrl, options.trustedIssuerHosts);
    const doc = await loadWellKnown(options, now);

    const kyaToken = getHeader(headers, 'X-Grant-KYA');
    const sigInputRaw = getHeader(headers, 'Signature-Input');
    const sigRaw = getHeader(headers, 'Signature');
    if (!kyaToken || !sigInputRaw || !sigRaw) return fail('missing_headers');

    // Step 4: strict @authority enforcement (no cross-site credential forwarding).
    const authority = String(options.expectedAuthority || getHeader(headers, 'Host') || '').toLowerCase();
    if (!authority) return fail('missing_authority');
    const hostHeader = getHeader(headers, 'Host').toLowerCase();
    if (hostHeader && options.expectedAuthority && hostHeader !== authority) {
      emitThreat(options, {
        type: 'authority_mismatch', agent_id: '', client_ip: options.clientIp, asn: options.asn,
        at: now, detail: `Host=${hostHeader} expected=${authority}`,
      });
    }
    const sigInput = parseSignatureInput(sigInputRaw);
    const signatures = parseSignature(sigRaw);
    const rawSig = signatures.get(sigInput.label);
    if (!rawSig) return fail('missing_signature');

    const kya = splitToken(kyaToken);
    const kyaKid = String(kya.payload.kid || '');
    const revoked = new Set(doc.revoked_kids || []);
    const trustKey = (doc.keys || []).find(k =>
      k.kid === kyaKid && k.status !== 'revoked' && !revoked.has(k.kid) &&
      (k.nbf === undefined || Number(k.nbf) <= now) &&
      (k.exp === undefined || Number(k.exp) > now)
    );
    if (!trustKey) return fail('unknown_or_revoked_kid');
    const rootKey = await cachedPublicKey(trustKey);

    const cnf = kya.payload.cnf as { jkt?: string; jwk?: GrantJwk } | undefined;
    const agentId = String(kya.payload.agent_id || '');
    if (kya.payload.v !== 6 || kya.payload.typ !== 'grant_kya' || kya.payload.tier !== 0) {
      return fail('unexpected_kya_claims', agentId);
    }
    if (!cnf?.jwk || !cnf.jkt) return fail('missing_holder_binding', agentId);
    const computedJkt = await jwkThumbprint(cnf.jwk);
    if (computedJkt !== cnf.jkt) return fail('holder_jkt_mismatch', agentId, cnf.jkt);
    if (!agentId.startsWith('grant://agent/')) return fail('invalid_agent_id', agentId, cnf.jkt);

    const kyaNbf = Number(kya.payload.nbf ?? kya.payload.iat ?? 0);
    const kyaExp = Number(kya.payload.exp ?? 0);
    if (!Number.isFinite(kyaNbf) || !Number.isFinite(kyaExp) || kyaNbf > now + skew || kyaExp <= now) {
      return fail('kya_expired', agentId, cnf.jkt);
    }

    const p = sigInput.params;
    const params: SignatureParams = {
      created: Number(p.created),
      expires: Number(p.expires),
      nonce: String(p.nonce || ''),
      keyid: String(p.keyid || ''),
      alg: String(p.alg || '') as 'ed25519',
    };
    if (!Number.isFinite(params.created) || !Number.isFinite(params.expires)) return fail('invalid_signature_params', agentId, cnf.jkt);
    if (params.alg !== 'ed25519') return fail('unsupported_alg', agentId, cnf.jkt);
    if (params.keyid !== cnf.jkt) return fail('keyid_binding_mismatch', agentId, cnf.jkt);
    if (Math.abs(now - params.created) > skew) return fail('created_outside_skew', agentId, cnf.jkt);
    if (params.expires - params.created > MAX_SIGNATURE_TTL_SECONDS) return fail('ttl_exceeds_max', agentId, cnf.jkt);
    if (params.expires <= now) return fail('signature_expired', agentId, cnf.jkt);

    const required = new Set<string>(COVERED_COMPONENTS);
    if (sigInput.covered.length !== required.size || !sigInput.covered.every(c => required.has(c))) {
      return fail('insufficient_covered_components', agentId, cnf.jkt);
    }

    // 128-bit random nonce + bounded replay cache
    let nonceBytes: Uint8Array;
    try { nonceBytes = b64uDecode(params.nonce); } catch { return fail('invalid_nonce', agentId, cnf.jkt); }
    if (nonceBytes.length < 16) return fail('invalid_nonce_entropy', agentId, cnf.jkt);
    const cache = options.nonceCache || NONCE_STORE;
    const ip = String(options.clientIp || '');
    const asn = String(options.asn || '');
    const seen = cache.get(params.nonce);
    if (seen && seen.expiresAt > now) {
      if (seen.ip !== ip || seen.asn !== asn) {
        emitThreat(options, {
          type: 'nonce_replay_cross_ip', agent_id: agentId, jkt: cnf.jkt,
          nonce: params.nonce, client_ip: ip, asn, at: now,
          detail: `first_seen_ip=${seen.ip} first_seen_asn=${seen.asn}`,
        });
      }
      return fail('nonce_replay', agentId, cnf.jkt);
    }
    cache.set(params.nonce, { ip, asn, expiresAt: Math.min(params.expires, now + MAX_SIGNATURE_TTL_SECONDS), agentId });

    // Content-Digest must match the actual body bytes.
    const digestHeader = getHeader(headers, 'Content-Digest');
    const digestBytes = parseContentDigest(digestHeader);
    if (!digestBytes) return fail('invalid_content_digest', agentId, cnf.jkt);
    const actualDigest = b64uDecode(await sha256B64u(options.body ?? new Uint8Array(0)));
    if (!equalBytes(digestBytes, actualDigest)) return fail('content_digest_mismatch', agentId, cnf.jkt);

    // Signature base reconstruction (RFC 9421 §2.3 / §3.2)
    const method = String(options.method || getHeader(headers, 'x-grant-target-method') || 'GET').toUpperCase();
    const path = String(options.path ?? getHeader(headers, 'x-grant-target-path') ?? '/');
    const query = String(options.query ?? '');
    const components: Record<string, string> = {
      '@method': method,
      '@authority': authority,
      '@path': path,
      '@query': query ? (query.startsWith('?') ? query : `?${query}`) : '',
      'content-digest': digestHeader,
      'x-grant-kya': kyaToken,
    };
    const signatureBase = buildSignatureBase(sigInput.covered, sigInput.paramsRaw, components);
    const signatureBaseLine = sigInput.covered.map(c => `"${c}": ${components[c]}`).join('\n') + `\n"@signature-params": ${sigInput.paramsRaw}`;
    if (signatureBase !== signatureBaseLine) return fail('signature_base_error', agentId, cnf.jkt);

    const agentPub = await importEd25519PublicKey(cnf.jwk);
    const [rootOk, agentOk] = await Promise.all([
      crypto.subtle.verify('Ed25519', rootKey, kya.sig, kya.message),
      crypto.subtle.verify('Ed25519', agentPub, rawSig, encoder.encode(signatureBase)),
    ]);
    if (rootOk && !agentOk && options.candidateAuthorities?.length) {
      for (const candidate of options.candidateAuthorities) {
        const altBase = buildSignatureBase(sigInput.covered, sigInput.paramsRaw, {
          ...components, '@authority': candidate.toLowerCase(),
        });
        if (await crypto.subtle.verify('Ed25519', agentPub, rawSig, encoder.encode(altBase))) {
          emitThreat(options, {
            type: 'authority_mismatch', agent_id: agentId, jkt: cnf.jkt,
            client_ip: options.clientIp, asn: options.asn, at: now,
            detail: `signed_authority=${candidate} received_authority=${authority}`,
          });
          return fail('authority_mismatch', agentId, cnf.jkt);
        }
      }
    }
    if (!rootOk || !agentOk) {
      return fail('bad_signature', agentId, cnf.jkt);
    }

    return {
      valid: true,
      tier: 0,
      agent_id: agentId,
      jkt: cnf.jkt,
      voucher_valid: false, // vouchers require online atomic redemption
      claims: {
        cnf: cnf,
        kid: kyaKid,
        created: params.created,
        expires: params.expires,
        nonce: params.nonce,
        authority,
        method,
        path,
        threat_events,
      },
      verify_ms: performance.now() - started,
      threat_events,
    };
  } catch (e) {
    return fail(e instanceof Error ? e.message : 'verification_error');
  }
}


export interface GrantStampVerification {
  valid: boolean;
  reason?: string;
  caller_fp?: string;
  ts?: number;
  cohort?: string;
  verify_ms?: number;
}

async function digest32(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(String(value || '')));
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

function ipPrefix(ip: string): string {
  const s = String(ip || '').trim();
  if (s.includes(':')) return s.split(':').slice(0, 3).join(':');
  const parts = s.split('.');
  return parts.length === 4 ? parts.slice(0, 3).join('.') : s;
}

const STAMP_REPLAY_STORE: NonceCache = createBoundedNonceCache(50_000);

/** Verify a Grant v6-receipt crawl stamp offline. Rejects tampered/expired/cross-binding replay. */
export async function verifyGrantStamp(headers: HeaderSource, options: GrantVerifyOptions = {}): Promise<GrantStampVerification> {
  const started = performance.now();
  try {
    const raw = getHeader(headers, 'x-grant-stamp');
    if (!raw.startsWith('v6-receipt;')) return { valid: false, reason: 'missing_or_not_v6_receipt' };
    const parts: Record<string, string> = {};
    for (const seg of raw.split(';')) {
      const t = seg.trim();
      const i = t.indexOf('=');
      if (i > 0) parts[t.slice(0, i).trim()] = t.slice(i + 1).trim();
    }
    const fp = parts.fp || '';
    const ts = Number(parts.ts || '0');
    const sig = parts.sig || '';
    const cohort = parts.cohort || '';
    const uaDigest = parts.ua || '';
    const ipDigest = parts.ip || '';
    if (!fp || !sig || !Number.isFinite(ts) || ts <= 0) return { valid: false, reason: 'malformed' };
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const maxSkew = options.skewSeconds ?? 300;
    if (Math.abs(now - ts) > maxSkew) return { valid: false, reason: 'expired' };

    if (options.expectedUserAgent !== undefined && uaDigest && uaDigest !== await digest32(options.expectedUserAgent)) {
      return { valid: false, reason: 'cross_ua_replay' };
    }
    if (options.expectedClientIp !== undefined && ipDigest && ipDigest !== await digest32(ipPrefix(options.expectedClientIp))) {
      return { valid: false, reason: 'cross_ip_replay' };
    }

    const payloadB64 = getHeader(headers, 'x-grant-stamp-payload');
    let payload: Record<string, unknown>;
    if (payloadB64) {
      payload = JSON.parse(new TextDecoder().decode(b64uDecode(payloadB64))) as Record<string, unknown>;
      if (String(payload.caller_fp || '') !== fp || Number(payload.ts || 0) !== ts) {
        return { valid: false, reason: 'payload_mismatch' };
      }
      if (uaDigest && String(payload.ua_digest || '') !== uaDigest) return { valid: false, reason: 'ua_binding_mismatch' };
      if (ipDigest && String(payload.ip_digest || '') !== ipDigest) return { valid: false, reason: 'ip_binding_mismatch' };
      const expectedIss = options.expectedIssuer || new URL(DEFAULT_TRUSTED_ISSUER_URL).origin;
      if (payload.iss && String(payload.iss) !== expectedIss) return { valid: false, reason: 'issuer_mismatch' };
      const expectedPath = options.expectedPath ?? options.path;
      if (expectedPath && payload.path && String(payload.path) !== expectedPath) return { valid: false, reason: 'path_mismatch' };
    } else {
      payload = {
        v: 6, typ: 'crawl_receipt', caller_fp: fp, ts, tier: 0, transferable: false,
        genesis_cohort: cohort, iss: options.expectedIssuer || new URL(DEFAULT_TRUSTED_ISSUER_URL).origin,
      };
    }

    const doc = await loadWellKnown(options, now);
    const keys = activeTrustKeys(doc, now);
    const sigBytes = b64uDecode(sig);
    const canon = canonicalize({ ...payload, ...(uaDigest && !payload.ua_digest ? { ua_digest: uaDigest } : {}), ...(ipDigest && !payload.ip_digest ? { ip_digest: ipDigest } : {}) });
    const msg = encoder.encode(canon);
    let ok = false;
    for (const k of keys) {
      try {
        const pub = await importEd25519PublicKey({ kty: 'OKP', crv: 'Ed25519', x: k.x, kid: k.kid });
        if (await crypto.subtle.verify('Ed25519', pub, sigBytes, msg)) { ok = true; break; }
      } catch { /* try next */ }
    }
    if (!ok) return { valid: false, reason: 'bad_signature', caller_fp: fp, ts, cohort, verify_ms: performance.now() - started };

    // Bound replay cache: a receipt may only be presented from the UA/IP it was issued to.
    const seen = STAMP_REPLAY_STORE.get(sig);
    const binding = `${uaDigest}|${ipDigest}`;
    if (seen && seen.expiresAt > now) {
      if (seen.agentId !== binding) {
        emitThreat(options, {
          type: 'nonce_replay_cross_ip', jkt: fp, nonce: sig.slice(0, 24),
          client_ip: options.clientIp, asn: options.asn, at: now,
          detail: `first_binding=${seen.agentId} replay_binding=${binding}`,
        });
        return { valid: false, reason: 'cross_ua_ip_replay', caller_fp: fp, ts, cohort, verify_ms: performance.now() - started };
      }
      return { valid: false, reason: 'stamp_replay', caller_fp: fp, ts, cohort, verify_ms: performance.now() - started };
    }
    STAMP_REPLAY_STORE.set(sig, { ip: options.clientIp || '', asn: options.asn || '', agentId: binding, expiresAt: Math.min(ts + maxSkew, now + 300) });
    return { valid: true, reason: 'ok', caller_fp: fp, ts, cohort, verify_ms: performance.now() - started };
  } catch (e) {
    return { valid: false, reason: e instanceof Error ? e.message : 'stamp_verify_error' };
  }
}

function canonicalize(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalize).join(',') + ']';
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

export { canonicalJson };

