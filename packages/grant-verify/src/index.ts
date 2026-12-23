/**
 * @grant/verify — Zero-dependency offline verifier for Grant Protocol v6 headers.
 *
 * Uses only standard WebCrypto (crypto.subtle) for Ed25519 and pure TypeScript
 * BLAKE3 for PoW. Works in Cloudflare Workers, Fastly Compute, Vercel Edge,
 * Deno, Bun, and Node.js 20+. No proprietary SDKs, no Grant callbacks after
 * /.well-known/grant-kya.json is cached in memory.
 */
import { blake3Hex } from './blake3.ts';

export const DEFAULT_WELL_KNOWN_URL = 'https://grant-approve.vercel.app/.well-known/grant-kya.json';

export interface GrantWellKnown {
  schema: string;
  protocol: string;
  issuer: string;
  v: number;
  kid: string;
  alg: string;
  root_public_key_hex: string;
  clearinghouse_public_key_hex: string;
  hash: string;
  pow: {
    difficulty_bits: number;
    difficulty_target: string;
    binding: string;
    input_format: string;
    hash_algs: string[];
  };
  claims: {
    tier: number;
    max_rps: number;
    rewind_capable: boolean;
    trade_enabled: boolean;
  };
  voucher: {
    issuer: string;
    micro_credits: number;
    usd_equivalent: number;
    currency: string;
  };
  headers: { kya: string; stamp: string; voucher: string };
  verification: Record<string, unknown>;
  ttl_seconds?: number;
}

export type HeaderSource =
  | Headers
  | Record<string, string | string[] | undefined>
  | { get(name: string): string | null };

export interface GrantVerifyOptions {
  wellKnownUrl?: string;
  /** Preloaded trust document (enables fully offline verification with zero fetches). */
  wellKnown?: GrantWellKnown;
  cacheTtlMs?: number;
  now?: number;
  fetchImpl?: typeof fetch;
  expectedAgentId?: string;
  enforceRateLimit?: boolean;
  minDifficultyBits?: number;
  skewSeconds?: number;
}

export interface GrantVerification {
  valid: boolean;
  tier: number;
  agent_id: string;
  voucher_valid: boolean;
  claims: Record<string, unknown>;
  reason?: string;
  verify_ms?: number;
  ed25519_ms?: number;
  pow_ok?: boolean;
  rate_limited?: boolean;
}

const WELL_KNOWN_CACHE = new Map<string, { doc: GrantWellKnown; expiresAt: number }>();
const KEY_CACHE = new Map<string, CryptoKey>();
const RATE_BUCKETS = new Map<string, { tokens: number; updatedAt: number }>();

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const obj = value as Record<string, unknown>;
  return '{' + Object.keys(obj).sort().map(k => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

export function b64uDecode(s: string): Uint8Array {
  const clean = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (clean.length % 4)) % 4);
  const raw = atob(clean + pad);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

export function b64uEncode(bytes: Uint8Array | string): string {
  const arr = typeof bytes === 'string' ? textEncoder.encode(bytes) : bytes;
  let raw = '';
  for (let i = 0; i < arr.length; i++) raw += String.fromCharCode(arr[i]);
  return btoa(raw).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]{64}$/.test(hex || '')) throw new Error('invalid_ed25519_public_key');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function getHeader(headers: HeaderSource, name: string): string {
  try {
    if (typeof (headers as Headers).get === 'function') {
      return String((headers as Headers).get(name) || '').trim();
    }
  } catch { /* fall through */ }
  const rec = headers as Record<string, string | string[] | undefined>;
  const lower = name.toLowerCase();
  for (const k of Object.keys(rec)) {
    if (k.toLowerCase() === name.toLowerCase() || k.toLowerCase() === lower) {
      const v = rec[k];
      return String(Array.isArray(v) ? v[0] || '' : v || '').trim();
    }
  }
  return '';
}

async function importEd25519(publicKeyHex: string): Promise<CryptoKey> {
  const cached = KEY_CACHE.get(publicKeyHex);
  if (cached) return cached;
  const key = await crypto.subtle.importKey('raw', hexToBytes(publicKeyHex), { name: 'Ed25519' }, false, ['verify']);
  KEY_CACHE.set(publicKeyHex, key);
  return key;
}

function splitToken(token: string): { payload: Record<string, unknown>; message: Uint8Array; sig: Uint8Array } {
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) throw new Error('malformed_token');
  const message = b64uDecode(parts[0]);
  const sig = b64uDecode(parts[1]);
  if (sig.length !== 64) throw new Error('invalid_signature_length');
  const payload = JSON.parse(textDecoder.decode(message));
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('invalid_payload');
  return { payload: payload as Record<string, unknown>, message, sig };
}

/** Run all Ed25519 checks + PoW hash concurrently so combined offline cost stays <0.5ms. */
async function verifyBatch(
  kyaToken: string,
  stampToken: string,
  voucherToken: string,
  doc: GrantWellKnown,
  target: string,
): Promise<{
  kya: Record<string, unknown>;
  stamp: Record<string, unknown>;
  voucher: Record<string, unknown> | null;
  computedPow: string;
  signaturesOk: boolean;
  ed25519Ms: number;
}> {
  const kyaParts = splitToken(kyaToken);
  const stampParts = splitToken(stampToken);
  const voucherParts = voucherToken ? splitToken(voucherToken) : null;
  const [rootKey, chKey] = await Promise.all([
    importEd25519(doc.root_public_key_hex),
    importEd25519(doc.clearinghouse_public_key_hex),
  ]);
  const stampPayload = stampParts.payload;
  const powInput = `grant-v6-pow|${stampPayload.agent_id}|${stampPayload.timestamp}|${target}|${stampPayload.nonce}`;
  const t0 = performance.now();
  const [kyaOk, stampOk, voucherOk, computedPow] = await Promise.all([
    crypto.subtle.verify('Ed25519', rootKey, kyaParts.sig, kyaParts.message),
    crypto.subtle.verify('Ed25519', rootKey, stampParts.sig, stampParts.message),
    voucherParts ? crypto.subtle.verify('Ed25519', chKey, voucherParts.sig, voucherParts.message) : Promise.resolve(false),
    stampPayload.hash_alg === 'SHA-256' ? sha256Hex(powInput) : Promise.resolve(blake3Hex(powInput)),
  ]);
  const ed25519Ms = performance.now() - t0;
  return {
    kya: kyaParts.payload,
    stamp: stampPayload,
    voucher: voucherParts?.payload || null,
    computedPow,
    signaturesOk: kyaOk && stampOk && (!voucherParts || voucherOk),
    ed25519Ms,
  };
}

function leadingZeroBitsHex(hex: string): number {
  let bits = 0;
  for (const ch of hex) {
    const nibble = parseInt(ch, 16);
    if (Number.isNaN(nibble)) return 0;
    if (nibble === 0) { bits += 4; continue; }
    bits += Math.clz32(nibble) - 28;
    break;
  }
  return bits;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function loadWellKnown(options: GrantVerifyOptions = {}): Promise<GrantWellKnown> {
  if (options.wellKnown) return options.wellKnown;
  const url = options.wellKnownUrl || DEFAULT_WELL_KNOWN_URL;
  const ttl = options.cacheTtlMs ?? 3600_000;
  const cached = WELL_KNOWN_CACHE.get(url);
  if (cached && cached.expiresAt > Date.now()) return cached.doc;
  const fetcher = options.fetchImpl || globalThis.fetch;
  const res = await fetcher(url, { cache: 'no-store' });
  if (!res.ok) throw new Error('well_known_unavailable');
  const doc = (await res.json()) as GrantWellKnown;
  if (!doc.root_public_key_hex || !doc.clearinghouse_public_key_hex) throw new Error('invalid_well_known');
  WELL_KNOWN_CACHE.set(url, { doc, expiresAt: Date.now() + ttl });
  return doc;
}

export function clearWellKnownCache(): void {
  WELL_KNOWN_CACHE.clear();
  RATE_BUCKETS.clear();
}

/** Optional local token bucket enforcing the signed max_rps claim per agent. */
function checkRateLimit(agentId: string, maxRps: number, nowMs: number): boolean {
  const bucket = RATE_BUCKETS.get(agentId) || { tokens: maxRps, updatedAt: nowMs };
  const refill = ((nowMs - bucket.updatedAt) / 1000) * maxRps;
  const tokens = Math.min(maxRps, bucket.tokens + Math.max(0, refill));
  RATE_BUCKETS.set(agentId, { tokens, updatedAt: nowMs });
  if (tokens < 1) return false;
  bucket.tokens = tokens - 1;
  return true;
}

export async function verifyGrantHeaders(
  headers: HeaderSource,
  options: GrantVerifyOptions = {},
): Promise<GrantVerification> {
  const started = performance.now();
  const fail = (reason: string, agent_id = '', tier = -1, voucher_valid = false): GrantVerification => ({
    valid: false, tier, agent_id, voucher_valid, claims: {}, reason, verify_ms: performance.now() - started,
  });

  try {
    const doc = await loadWellKnown(options);
    const skew = options.skewSeconds ?? 300;
    const now = options.now ?? Math.floor(Date.now() / 1000);

    const kyaToken = getHeader(headers, 'X-Grant-KYA');
    const stampToken = getHeader(headers, 'X-Grant-Stamp');
    const voucherToken = getHeader(headers, 'X-Grant-Escrow-Voucher');
    if (!kyaToken || !stampToken) return fail('missing_headers');

    const target = String(doc.pow.difficulty_target || '00');
    const { kya, stamp, voucher, computedPow, signaturesOk, ed25519Ms } = await verifyBatch(
      kyaToken, stampToken, voucherToken, doc, target,
    );
    if (!signaturesOk) return fail('bad_signature');

    // 1. Root-signed Tier-0 KYA identity
    if (kya.v !== 6 || kya.tier !== doc.claims.tier || kya.max_rps !== doc.claims.max_rps) {
      return fail('unexpected_kya_claims');
    }
    if (kya.rewind_capable !== doc.claims.rewind_capable || kya.trade_enabled !== doc.claims.trade_enabled) {
      return fail('unexpected_kya_capabilities');
    }
    const agentId = String(kya.agent_id || '');
    if (!agentId.startsWith('grant://agent/')) return fail('invalid_agent_id');
    if (options.expectedAgentId && options.expectedAgentId !== agentId) return fail('agent_id_mismatch', agentId, 0);
    const kyaIat = Number(kya.issued_at);
    const kyaExp = Number(kya.expires_at);
    if (!Number.isFinite(kyaIat) || !Number.isFinite(kyaExp) || kyaIat > now + skew || kyaExp <= now) {
      return fail('kya_expired', agentId, 0);
    }

    // 2. Root-signed BLAKE3/SHA-256 Proof-of-Work rate stamp
    if (stamp.v !== 6 || stamp.typ !== 'grant_pow_stamp' || stamp.agent_id !== agentId) {
      return fail('stamp_binding_mismatch', agentId, 0);
    }
    const timestamp = Number(stamp.timestamp);
    const stampExp = Number(stamp.expires_at);
    if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > 3600 + skew || stampExp <= now) {
      return fail('stamp_expired', agentId, 0);
    }
    if (Number(stamp.max_rps) !== Number(kya.max_rps)) return fail('stamp_rps_mismatch', agentId, 0);
    if (stamp.difficulty_target !== target) return fail('pow_target_mismatch', agentId, 0);
    const powOk = computedPow === String(stamp.pow_hash || '') &&
      leadingZeroBitsHex(String(stamp.pow_hash || '')) >= Math.max(doc.pow.difficulty_bits, options.minDifficultyBits || 0);
    if (!powOk) return fail('pow_invalid', agentId, 0);

    // 3. Clearinghouse-signed starter micro-escrow bearer voucher
    let voucherValid = false;
    let voucherReason = '';
    if (voucher) {
      const vExp = Number(voucher.expires_at);
      const vIat = Number(voucher.issued_at);
      voucherValid = voucher.v === 6
        && voucher.typ === 'grant_escrow_voucher'
        && voucher.agent_id === agentId
        && typeof voucher.nonce === 'string' && voucher.nonce.length >= 8
        && Number(voucher.micro_credits) === Number(doc.voucher.micro_credits)
        && Number(voucher.usd_equivalent) === Number(doc.voucher.usd_equivalent)
        && Number.isFinite(vIat) && vIat <= now + skew
        && Number.isFinite(vExp) && vExp > now;
      if (!voucherValid) voucherReason = 'voucher_claims_invalid';
    } else {
      voucherReason = 'voucher_missing';
    }

    let rateLimited = false;
    if (options.enforceRateLimit && !checkRateLimit(agentId, Number(kya.max_rps), Date.now())) {
      rateLimited = true;
    }

    return {
      valid: !rateLimited,
      tier: Number(kya.tier),
      agent_id: agentId,
      voucher_valid: voucherValid,
      claims: { kya, stamp, max_rps: Number(kya.max_rps), pow_ok: true, rate_limited: rateLimited, voucher_reason: voucherValid ? '' : voucherReason },
      pow_ok: true,
      rate_limited: rateLimited,
      ed25519_ms: ed25519Ms,
      verify_ms: performance.now() - started,
    };
  } catch (e) {
    return fail(e instanceof Error ? e.message : 'verification_error');
  }
}

/** For WAFs that want to sweep the bearer voucher to a settlement collector. */
export function sweepEscrowVoucher(headers: HeaderSource): { token: string; payload: Record<string, unknown> | null } {
  const token = getHeader(headers, 'X-Grant-Escrow-Voucher');
  if (!token) return { token: '', payload: null };
  try {
    return { token, payload: splitToken(token).payload };
  } catch {
    return { token, payload: null };
  }
}

export { blake3Hex };
