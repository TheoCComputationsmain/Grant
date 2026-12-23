// Minimal, dependency-free BLAKE3 reference implementation.
// Used solely for offline Proof-of-Work verification; Ed25519 uses WebCrypto.

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;
const BLOCK = 64;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a] + s[b] + mx) | 0;
  s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) | 0;
  s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr(s[b] ^ s[c], 7);
}

function compress(
  cv: Uint32Array,
  words: Uint32Array,
  counter: number,
  blockLen: number,
  flags: number,
): Uint32Array {
  const s = new Uint32Array(16);
  s.set(cv, 0);
  s.set(IV, 8);
  s[12] = counter | 0;
  s[13] = (Math.floor(counter / 0x100000000)) | 0;
  s[14] = blockLen;
  s[15] = flags;
  const m = new Uint32Array(16);
  m.set(words.subarray(0, 16), 0);
  for (let r = 0; r < 7; r++) {
    g(s, 0, 4, 8, 12, m[0], m[1]);
    g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]);
    g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]);
    g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]);
    g(s, 3, 4, 9, 14, m[14], m[15]);
    const next = new Uint32Array(16);
    for (let i = 0; i < 16; i++) next[i] = m[PERM[i]];
    m.set(next);
  }
  for (let i = 0; i < 8; i++) s[i] = (s[i] ^ s[i + 8]) | 0;
  return s.slice(0, 8);
}

function wordsFromBlock(block: Uint8Array): Uint32Array {
  const w = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    w[i] = (
      block[i * 4]
      | (block[i * 4 + 1] << 8)
      | (block[i * 4 + 2] << 16)
      | (block[i * 4 + 3] << 24)
    ) >>> 0;
  }
  return w;
}

function toHex(cv: Uint32Array): string {
  let out = '';
  for (let i = 0; i < 8; i++) {
    const w = cv[i] >>> 0;
    out += (w & 0xff).toString(16).padStart(2, '0');
    out += ((w >>> 8) & 0xff).toString(16).padStart(2, '0');
    out += ((w >>> 16) & 0xff).toString(16).padStart(2, '0');
    out += ((w >>> 24) & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

function parentNode(left: Uint32Array, right: Uint32Array, isRoot: boolean): Uint32Array {
  const merged = new Uint32Array(16);
  merged.set(left, 0);
  merged.set(right, 8);
  return compress(IV, merged, 0, BLOCK, PARENT | (isRoot ? ROOT : 0));
}

function mergeRange(cvs: Uint32Array[], start: number, count: number, isRoot: boolean): Uint32Array {
  if (count === 1) return cvs[start];
  let leftCount = 1;
  while (leftCount * 2 < count) leftCount *= 2;
  const left = mergeRange(cvs, start, leftCount, false);
  const right = mergeRange(cvs, start + leftCount, count - leftCount, false);
  return parentNode(left, right, isRoot);
}

export function blake3Hex(input: Uint8Array | string): string {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const chunkCVs: Uint32Array[] = [];
  let cv = IV.slice();
  let block = new Uint8Array(BLOCK);
  let blockLen = 0;
  let blockIdx = 0;
  let chunkCounter = 0;

  const compressBuffered = (flags: number): Uint32Array => {
    const out = compress(cv, wordsFromBlock(block), chunkCounter, blockLen, flags);
    block = new Uint8Array(BLOCK);
    blockLen = 0;
    return out;
  };

  let offset = 0;
  while (offset < data.length) {
    if (blockLen === BLOCK) {
      const flags = (blockIdx === 0 ? CHUNK_START : 0) | (blockIdx === 15 ? CHUNK_END : 0);
      cv = compressBuffered(flags);
      blockIdx++;
      if (blockIdx === 16) {
        chunkCVs.push(cv);
        chunkCounter++;
        cv = IV.slice();
        blockIdx = 0;
      }
    }
    const take = Math.min(BLOCK - blockLen, data.length - offset);
    block.set(data.subarray(offset, offset + take), blockLen);
    blockLen += take;
    offset += take;
  }

  if (chunkCVs.length === 0) {
    if (blockIdx === 0) {
      return toHex(compress(IV, wordsFromBlock(block), 0, blockLen, CHUNK_START | CHUNK_END | ROOT));
    }
    return toHex(compress(cv, wordsFromBlock(block), 0, blockLen, CHUNK_END | ROOT));
  }
  if (blockLen > 0 || blockIdx > 0) {
    const flags = (blockIdx === 0 ? CHUNK_START : 0) | CHUNK_END;
    chunkCVs.push(compressBuffered(flags));
  }
  if (chunkCVs.length === 1) {
    const rootInput = new Uint32Array(16);
    rootInput.set(chunkCVs[0], 0);
    rootInput.set(IV, 8);
    return toHex(compress(IV, rootInput, 0, BLOCK, ROOT));
  }
  return toHex(mergeRange(chunkCVs, 0, chunkCVs.length, true));
}
