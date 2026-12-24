/**
 * RFC 9421 (HTTP Message Signatures) + Web Bot Auth primitives for Grant Protocol v6.
 *
 * Zero dependencies, WebCrypto only. Runs in Node.js 20+, Vercel Edge,
 * Cloudflare Workers, Deno, and Bun.
 */

export const COVERED_COMPONENTS = [
  '@method',
  '@authority',
  '@path',
  '@query',
  'content-digest',
  'x-grant-kya',
] as const;

export const MAX_SIGNATURE_TTL_SECONDS = 300;
export const ALLOWED_CLOCK_SKEW_SECONDS = 60;
export const NONCE_BYTES = 16; // 128-bit cryptographically random nonce

export interface GrantJwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  kid?: string;
  use?: string;
  alg?: string;
  nbf?: number;
  exp?: number;
  status?: 'active' | 'revoked';
}

export interface SignatureParams {
  created: number;
  expires: number;
  nonce: string;
  keyid: string;
  alg: 'ed25519';
}

export interface SignedRequestParts {
  method: string;
  authority: string;
  path: string;
  query?: string;
  body?: Uint8Array | string;
  kya: string;
  created?: number;
  expires?: number;
  nonce?: string;
  keyid?: string;
  privateKey: CryptoKey;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const obj = value as Record<string, unknown>;
  return '{' + Object.keys(obj).sort().map(k => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
}

export function utf8(value: string | Uint8Array): Uint8Array {
  return typeof value === 'string' ? encoder.encode(value) : value;
}

export function b64uEncode(bytes: Uint8Array | string): string {
  const arr = utf8(bytes);
  let raw = '';
  for (let i = 0; i < arr.length; i++) raw += String.fromCharCode(arr[i]);
  return btoa(raw).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

export function b64uDecode(value: string): Uint8Array {
  const clean = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]*$/.test(clean)) throw new Error('invalid_base64url');
  const raw = atob(clean + '='.repeat((4 - (clean.length % 4)) % 4));
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]{64}$/.test(hex || '')) throw new Error('invalid_ed25519_public_key');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function randomNonce(): string {
  const bytes = new Uint8Array(NONCE_BYTES);
  crypto.getRandomValues(bytes);
  return b64uEncode(bytes);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', utf8(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function sha256B64u(input: string | Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', utf8(input));
  return b64uEncode(new Uint8Array(digest));
}

/** RFC 7638 JWK Thumbprint (Ed25519 OKP): SHA-256 of canonical {"crv","kty","x"}. */
export async function jwkThumbprint(jwk: GrantJwk): Promise<string> {
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new Error('invalid_ed25519_jwk');
  }
  const x = b64uDecode(jwk.x);
  if (x.length !== 32) throw new Error('invalid_ed25519_jwk_length');
  return sha256B64u(canonicalJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }));
}

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20,
]);

export function importEd25519PrivateKey(seed: Uint8Array): Promise<CryptoKey> {
  if (seed.length !== 32) return Promise.reject(new Error('invalid_ed25519_seed'));
  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + seed.length);
  pkcs8.set(PKCS8_ED25519_PREFIX, 0);
  pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
}

export function importEd25519PrivatePkcs8(pkcs8: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
}

export function importEd25519PublicKey(jwkOrHex: GrantJwk | string): Promise<CryptoKey> {
  if (typeof jwkOrHex === 'string') {
    return crypto.subtle.importKey('raw', hexToBytes(jwkOrHex), { name: 'Ed25519' }, false, ['verify']);
  }
  if (jwkOrHex.status === 'revoked') return Promise.reject(new Error('revoked_key'));
  return crypto.subtle.importKey('jwk', jwkOrHex as JsonWebKey, { name: 'Ed25519' }, false, ['verify']);
}

/** Agent generates its own Ed25519 key pair locally; private key never leaves the agent. */
export async function generateAgentKeyPair(): Promise<{
  privateKey: CryptoKey;
  pkcs8: Uint8Array;
  publicJwk: GrantJwk;
  jkt: string;
}> {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const pub = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const publicJwk: GrantJwk = { kty: 'OKP', crv: 'Ed25519', x: String(pub.x || '') };
  const jkt = await jwkThumbprint(publicJwk);
  return { privateKey: pair.privateKey, pkcs8, publicJwk, jkt };
}

/** Canonical PoP challenge bytes signed at POST /v1/kya/register. */
export function registrationProofBytes(challenge: { nonce: string; timestamp: number; host: string }): Uint8Array {
  return utf8(canonicalJson({
    nonce: String(challenge.nonce || ''),
    timestamp: Number(challenge.timestamp),
    host: String(challenge.host || ''),
  }));
}

export async function signRegistrationProof(
  privateKey: CryptoKey,
  challenge: { nonce: string; timestamp: number; host: string },
): Promise<string> {
  const sig = await crypto.subtle.sign('Ed25519', privateKey, registrationProofBytes(challenge));
  return b64uEncode(new Uint8Array(sig));
}

/** RFC 9421 Content-Digest field value for a request body. */
export async function contentDigest(body?: Uint8Array | string): Promise<string> {
  return `sha-256=:${await sha256B64u(body === undefined ? new Uint8Array(0) : utf8(body))}:`;
}

export function parseContentDigest(value: string): Uint8Array | null {
  const m = /^sha-256=:([A-Za-z0-9+/_-]+=*):$/i.exec(String(value || '').trim());
  if (!m) return null;
  try {
    const out = b64uDecode(m[1].replace(/=+$/, ''));
    return out.length === 32 ? out : null;
  } catch { return null; }
}

function quoteParam(value: string): string {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export function formatSignatureInput(covered: readonly string[], params: SignatureParams): string {
  const list = covered.map(c => `"${c}"`).join(' ');
  return `sig1=(${list});created=${params.created};expires=${params.expires};nonce=${quoteParam(params.nonce)};keyid=${quoteParam(params.keyid)};alg="ed25519"`;
}

export interface ParsedSignatureInput {
  label: string;
  covered: string[];
  /** Raw signature-params substring including parentheses, per RFC 9421 §2.3. */
  paramsRaw: string;
  params: Partial<SignatureParams> & Record<string, string | number | undefined>;
}

export function parseSignatureInput(value: string): ParsedSignatureInput {
  const raw = String(value || '').trim();
  const eq = raw.indexOf('=');
  if (eq <= 0 || raw[eq + 1] !== '(') throw new Error('malformed_signature_input');
  const label = raw.slice(0, eq).trim();
  if (!/^[a-z0-9_-]+$/i.test(label)) throw new Error('malformed_signature_label');
  const close = raw.indexOf(')', eq + 1);
  if (close < 0) throw new Error('malformed_signature_input');
  const listRaw = raw.slice(eq + 2, close).trim();
  const covered = listRaw.split(/\s+/).map(s => s.replace(/^"|"$/g, '')).filter(Boolean);
  const paramsRaw = raw.slice(eq + 1); // "(...);created=..."
  const params: Record<string, string | number | undefined> = {};
  const tail = raw.slice(close + 1);
  for (const segment of tail.split(';')) {
    if (!segment) continue;
    const parts = segment.split('=');
    const key = parts[0].trim();
    let val: string = parts.slice(1).join('=').trim();
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    params[key] = /^\d+$/.test(val) ? Number(val) : val;
  }
  return { label, covered, paramsRaw, params: params as ParsedSignatureInput['params'] };
}

export function parseSignature(value: string): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  for (const segment of String(value || '').split(',')) {
    const eq = segment.indexOf('=');
    if (eq <= 0) continue;
    const label = segment.slice(0, eq).trim();
    const v = segment.slice(eq + 1).trim();
    if (!v.startsWith(':') || !v.endsWith(':')) throw new Error('malformed_signature');
    const sig = b64uDecode(v.slice(1, -1));
    if (sig.length !== 64) throw new Error('invalid_signature_length');
    out.set(label, sig);
  }
  return out;
}

/** Build the exact RFC 9421 signature base from headers + parsed Signature-Input. */
export function buildSignatureBase(
  covered: readonly string[],
  paramsRaw: string,
  components: Record<string, string>,
): string {
  const lines: string[] = [];
  for (const name of covered) {
    const key = name.toLowerCase();
    if (key === '@signature-params') throw new Error('covered_signature_params_forbidden');
    if (!(key in components)) throw new Error(`missing_covered_component:${key}`);
    lines.push(`"${key}": ${components[key]}`);
  }
  lines.push(`"@signature-params": ${paramsRaw}`);
  return lines.join('\n');
}

export function queryComponent(query: string | undefined): string {
  const q = String(query || '');
  return q ? (q.startsWith('?') ? q : `?${q}`) : '';
}

export interface SignedHttpMessage {
  headers: Record<string, string>;
  signatureBase: string;
  params: SignatureParams;
}

/** Sign an outbound HTTP request with RFC 9421 + Web Bot Auth compatible parameters. */
export async function signHttpMessage(req: SignedRequestParts): Promise<SignedHttpMessage> {
  const now = Math.floor(Date.now() / 1000);
  const created = req.created ?? now;
  const expires = req.expires ?? (created + 300);
  if (expires - created > MAX_SIGNATURE_TTL_SECONDS) throw new Error('ttl_exceeds_max');
  const params: SignatureParams = {
    created,
    expires,
    nonce: req.nonce || randomNonce(),
    keyid: req.keyid || '',
    alg: 'ed25519',
  };
  const sigInput = formatSignatureInput(COVERED_COMPONENTS, params);
  const digest = await contentDigest(req.body);
  const headers: Record<string, string> = {
    'X-Grant-KYA': req.kya,
    'Content-Digest': digest,
    'Signature-Input': sigInput,
  };
  const components: Record<string, string> = {
    '@method': String(req.method || 'GET').toUpperCase(),
    '@authority': String(req.authority || '').toLowerCase(),
    '@path': String(req.path || '/'),
    '@query': queryComponent(req.query),
    'content-digest': digest,
    'x-grant-kya': req.kya,
  };
  const signatureBase = buildSignatureBase(COVERED_COMPONENTS, sigInput.slice(sigInput.indexOf('=(') + 1), components);
  const sig = await crypto.subtle.sign('Ed25519', req.privateKey, utf8(signatureBase));
  headers['Signature'] = `sig1=:${b64uEncode(new Uint8Array(sig))}:`;
  return { headers, signatureBase, params };
}
