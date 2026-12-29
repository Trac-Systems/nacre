// Spec 00 H for public wire identifiers only. The bundled crypto module has
// SHA-256 but no BLAKE3 derive-key mode. This implements just 32-byte output
// for bounded inputs (at most one IPC frame, so all chunk counters fit u32).
import b4a from 'b4a';
const crypto = (typeof Bare === 'undefined' ? await import('node:crypto') : await import('bare-crypto')).default;

export const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest();

const IV = Uint32Array.of(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19);
const START = 1, END = 2, PARENT = 4, ROOT = 8, CONTEXT = 32, MATERIAL = 64;
const permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const rounds = [Array.from({ length: 16 }, (_, i) => i)];
for (let i = 1; i < 7; i++) rounds.push(permutation.map(j => rounds[i - 1][j]));

function rotate(x, n) { return x >>> n | x << (32 - n); }
function mix(v, a, b, c, d, x, y) {
  v[a] += v[b] + x;
  v[d] = rotate(v[d] ^ v[a], 16);
  v[c] += v[d];
  v[b] = rotate(v[b] ^ v[c], 12);
  v[a] += v[b] + y;
  v[d] = rotate(v[d] ^ v[a], 8);
  v[c] += v[d];
  v[b] = rotate(v[b] ^ v[c], 7);
}

function compress(v, cv, m, counter, size, flags) {
  v.set(cv);
  v.set(IV.subarray(0, 4), 8);
  v[12] = counter;
  v[13] = 0;
  v[14] = size;
  v[15] = flags;
  for (const p of rounds) {
    mix(v, 0, 4,  8, 12, m[p[0]],  m[p[1]]);
    mix(v, 1, 5,  9, 13, m[p[2]],  m[p[3]]);
    mix(v, 2, 6, 10, 14, m[p[4]],  m[p[5]]);
    mix(v, 3, 7, 11, 15, m[p[6]],  m[p[7]]);
    mix(v, 0, 5, 10, 15, m[p[8]],  m[p[9]]);
    mix(v, 1, 6, 11, 12, m[p[10]], m[p[11]]);
    mix(v, 2, 7,  8, 13, m[p[12]], m[p[13]]);
    mix(v, 3, 4,  9, 14, m[p[14]], m[p[15]]);
  }
  for (let i = 0; i < 8; i++) cv[i] = v[i] ^ v[i + 8];
}

function digest(key, bytes, mode) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const state = new Uint32Array(16), block = new Uint32Array(16);
  // A complete left subtree and the remaining right subtree. Only the
  // final compression at the top of the tree receives the ROOT flag.
  function subtree(first, chunks, root) {
    const cv = key.slice();
    if (chunks > 1) {
      const left = 2 ** Math.floor(Math.log2(chunks - 1));
      const a = subtree(first, left, 0);
      const b = subtree(first + left, chunks - left, 0);
      block.set(a);
      block.set(b, 8);
      compress(state, cv, block, 0, 64, mode | PARENT | root);
    } else {
      const start = first * 1024, end = Math.min(start + 1024, bytes.length);
      let offset = start;
      do {
        const size = Math.min(end - offset, 64);
        if (size < 64) block.fill(0);
        let i = 0;
        for (; i + 4 <= size; i += 4) block[i / 4] = view.getUint32(offset + i, true);
        for (; i < size; i++) block[i >> 2] |= bytes[offset + i] << (8 * (i % 4));
        const flags = mode | (offset === start ? START : 0) | (offset + size === end ? END | root : 0);
        compress(state, cv, block, first, size, flags);
        offset += size;
      } while (offset < end);
    }
    return cv;
  }
  return subtree(0, Math.max(1, Math.ceil(bytes.length / 1024)), ROOT);
}

export function h(tag, bytes) {
  const key = digest(IV, b4a.from('nacre/v1/' + tag), CONTEXT);
  const words = digest(key, bytes, MATERIAL);
  const out = b4a.alloc(32);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  for (let i = 0; i < 8; i++) view.setUint32(4 * i, words[i], true);
  return out;
}
