// BLAKE3, and the IDs the network derives with it.

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const ORDER = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const MIX = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];
const [START, END, PARENT, ROOT, CONTEXT, MATERIAL] = [1, 2, 4, 8, 32, 64];
const CHUNK = 1024;

function compress(key, block, counter, length, flags) {
  const v = Uint32Array.of(...key, ...IV.slice(0, 4), counter, 0, length, flags);
  let m = block;
  const turn = (d, a, by) => { const x = v[d] ^ v[a]; v[d] = (x >>> by) | (x << (32 - by)); };
  for (let round = 0; round < 7; round += 1) {
    MIX.forEach(([a, b, c, d], i) => {
      v[a] += v[b] + m[2 * i];
      turn(d, a, 16);
      v[c] += v[d];
      turn(b, c, 12);
      v[a] += v[b] + m[2 * i + 1];
      turn(d, a, 8);
      v[c] += v[d];
      turn(b, c, 7);
    });
    m = ORDER.map(i => m[i]);
  }
  return Array.from({ length: 8 }, (_, i) => (v[i] ^ v[i + 8]) >>> 0);
}

function words(bytes) {
  const block = new Uint8Array(64);
  block.set(bytes);
  const view = new DataView(block.buffer);
  return Array.from({ length: 16 }, (_, i) => view.getUint32(4 * i, true));
}

/** BLAKE3 over a tree of 1 KB chunks. */
function tree(bytes, key, flags, chunk = 0, root = ROOT) {
  if (bytes.length > CHUNK) {
    let left = CHUNK;
    while (2 * left < bytes.length) left *= 2;
    const parts = [...tree(bytes.subarray(0, left), key, flags, chunk, 0), ...tree(bytes.subarray(left), key, flags, chunk + left / CHUNK, 0)];
    return compress(key, parts, 0, 64, flags | PARENT | root);
  }
  const blocks = Math.max(1, Math.ceil(bytes.length / 64));
  let value = key;
  for (let i = 0; i < blocks; i += 1) {
    const part = bytes.subarray(64 * i, 64 * i + 64);
    value = compress(value, words(part), chunk, part.length, flags | (i === 0 ? START : 0) | (i === blocks - 1 ? END | root : 0));
  }
  return value;
}

const text = value => value.map(word => [0, 8, 16, 24].map(by => ((word >>> by) & 255).toString(16).padStart(2, '0')).join('')).join('');

/** The ID of plain bytes. */
export const digest = bytes => text(tree(bytes, IV, 0));

const contexts = new Map();

/** The ID of bytes under one of the network's named contexts. */
export function derive(context, bytes) {
  if (!contexts.has(context)) contexts.set(context, tree(new TextEncoder().encode(context), IV, CONTEXT));
  return text(tree(bytes, contexts.get(context), MATERIAL));
}

/** What a lock keeps of its secret: this network's own hash, or SHA-256, which other chains know too. */
export const lockHash = async (secret, own) => (own ? derive('nacre/v1/htlc', secret)
  : Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', secret)), byte => byte.toString(16).padStart(2, '0')).join(''));

/** What a bounty keeps of its test until someone shows it. */
export const testHash = bytes => derive('nacre/v1/bounty-test', bytes);

/** The ID of a provider's offer, from the part it signed. */
export const quoteId = core => derive('nacre/v1/provider-quote', core);

/** The ID of a question to a provider. */
export const requestId = bytes => derive('nacre/v1/infer-request', bytes);

/** The ID of the record that action `index` of a transaction created. */
export function objectId(tx, index, space) {
  const input = new Uint8Array(39);
  input.set(Array.from({ length: 32 }, (_, i) => parseInt(tx.slice(2 * i, 2 * i + 2), 16)));
  new DataView(input.buffer).setUint16(32, index, true);
  input[38] = space;
  return derive('nacre/v1/object-id', input);
}
