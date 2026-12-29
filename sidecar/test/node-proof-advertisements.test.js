import b4a from 'b4a';
import { h } from '../src/hash.js';
import {
  PART_BYTES, checkHistoricalCopy, checkHistoricalLength, checkHistoricalSelector, checkProofSelector,
  decodeControl, decodeTransfer, encodeControl, encodeTransfer, matchesReply,
} from '../src/nbe.js';
import { Writer } from '../src/nbe-wire.js';

const bare = typeof Bare !== 'undefined';
const fs = (bare ? await import('bare-fs') : await import('node:fs')).default;
const [directory] = (bare ? Bare.argv : process.argv).slice(2);
if (!directory) throw new Error('Pass the directory written by the Rust proof advertisement test');

const zero = b4a.alloc(32);
const anchor = b4a.alloc(32, 7);
const single = b4a.alloc(32);
single[0] = 1;
const route = { network: 4, fork: 0, genesis: b4a.alloc(32, 1) };
const part = BigInt(PART_BYTES);
const supported = new Set([0, 5, 6, 7, 8, 9, ...Array.from({ length: 47 }, (_, i) => 13 + i),
  64, 65, 67, 68, 69, 70, 71, 72, 73, 74]);
const findable = new Set([7, 13, 15, 50, 51, 53, 54, 55, 56, 57, 58, 64, 65, 67, 69, 70, 71, 72]);

function expect(fn, accepted, label) {
  try {
    fn();
  } catch (error) {
    if (accepted) throw new Error('Rejected ' + label, { cause: error });
    return;
  }
  if (!accepted) throw new Error('Accepted ' + label);
}
function find(kind, index = kind === 56 ? 1n : 0n, key = zero) {
  return { type: 'Find', request: 17n, kind, anchor, key, index };
}
function writeInv(w, inv) {
  w.u16(1);
  w.u32(inv.network);
  w.u32(inv.fork);
  w.u8(inv.kind);
  w.hash(inv.id);
  w.u64(inv.length);
}
function writeFind(w, query) {
  w.u16(1);
  w.u64(query.request);
  w.u8(query.kind);
  w.hash(query.anchor);
  w.hash(query.key);
  w.u64(query.index);
}
function writeGet(w, get) {
  w.u16(1);
  w.u64(get.request);
  w.u8(get.kind);
  w.hash(get.id);
  w.u64(get.offset);
  w.u32(get.length);
}
function writePacket(tag, body) {
  const w = new Writer();
  w.u16(1);
  w.u8(tag);
  body(w);
  return w.finish();
}

function admit(inv, allowed) {
  const { kind, id, length } = inv;
  const query = find(kind);
  const count = (length + part - 1n) / part;
  const get = { request: 17n, kind, id, offset: 0n, length: Number(length < part ? length : part) };
  const data = { get, total: length, content: b4a.alloc(get.length) };
  const packets = [
    [3, { type: 'Inv', inv }, w => writeInv(w, inv), allowed],
    [6, { type: 'Feed', inv, key: zero, first: 0n, count }, w => {
      w.u16(1);
      writeInv(w, inv);
      w.hash(zero);
      w.u64(0n);
      w.u64(count);
    }, allowed],
    [8, { ...query, type: 'Found', item: inv }, w => {
      writeFind(w, query);
      w.bool(true);
      writeInv(w, inv);
    }, allowed && findable.has(kind)],
    [5, { type: 'Data', data }, w => {
      writeGet(w, get);
      w.u64(length);
      w.bool(true);
      w.blob(data.content, PART_BYTES);
    }, allowed],
  ];
  for (const [tag, packet, write, valid] of packets) {
    const raw = writePacket(tag, write);
    const encode = tag === 5 ? encodeTransfer : p => encodeControl(p, route);
    const decode = tag === 5 ? decodeTransfer : bytes => decodeControl(bytes, route);
    const label = `${kind} at ${length} bytes in packet ${tag}`;
    expect(() => decode(raw), valid, 'decode ' + label);
    expect(() => {
      if (!b4a.equals(encode(packet), raw)) throw new Error('wire differs');
    }, valid, 'encode ' + label);
  }
}

const fixed = { 0: 274, 5: 591, 16: 7, 18: 82, 23: 131, 31: 112780, 32: 11934, 33: 54118,
  34: 123, 35: 761, 36: 70, 37: 218, 38: 26, 41: 291, 49: 116, 50: 285, 65: 43,
  71: 61, 72: 377, 73: 100 };
for (let kind = 0; kind <= 255; kind++) {
  const base = { ...route, kind, id: anchor };
  admit({ ...base, length: BigInt(fixed[kind] ?? 1) }, supported.has(kind));
  if (supported.has(kind)) admit({ ...base, length: 0n }, false);
}
for (const [kind, floor, former] of [[71, 61n, 55n], [72, 377n, 239n]]) {
  for (const length of [former, floor - 1n, floor, floor + 1n]) {
    admit({ ...route, kind, id: anchor, length }, length >= floor);
  }
}
for (const [kind, length, prepared, active] of [
  [31, 112780n, true, false], [31, 112819n, false, true],
  [70, 2647n, true, true], [70, 2648n, true, true], [70, 2649n, false, true],
  [72, 376n, false, false], [72, 377n, false, true], [72, 378n, false, true],
  [72, 678771n, false, true], [72, 678772n, true, true], [72, 678773n, true, true],
]) {
  const inv = { ...route, kind, id: anchor, length };
  expect(() => checkHistoricalLength(inv, 6), prepared, 'prepared length');
  expect(() => checkHistoricalLength(inv, 7), active, 'active length');
}
for (const [kind, length, max] of [[7, 32772, 32772], [70, 131168, 131168],
  [71, 1050680, 1050680], [72, 4194304, 4194304]]) {
  for (const size of [length - 1, length, length + 1]) {
    admit({ ...route, kind, id: anchor, length: BigInt(size) }, size <= max);
  }
}

for (const [name, kind, length, policy, other] of [
  ['part', 71, 61, 6, 7], ['active', 72, 377, 7, 6], ['prepared', 72, 678772, 6, 7],
]) {
  const bytes = fs.readFileSync(directory + '/' + name + '.nbe');
  if (bytes.length !== length) throw new Error('wrong fixture length for ' + name);
  const id = copy => h('transport-object', b4a.concat([b4a.from([1, 0, kind]), copy]));
  const inv = { ...route, kind, id: id(bytes), length: BigInt(bytes.length) };
  checkHistoricalCopy(inv, route, route, policy, bytes);
  expect(() => checkHistoricalCopy(inv, route, route, other, bytes), kind === 71, name + ' under other policy');
  const changed = b4a.from(bytes);
  changed[0] = 4;
  expect(() => checkHistoricalCopy({ ...inv, id: id(changed) }, route, route, policy, changed), false, 'rebound version');
  admit(inv, true);
  const wanted = name === 'active' ? find(kind, 2055n, single) : find(kind);
  const found = decodeControl(encodeControl({ ...wanted, type: 'Found', item: inv }, route), route);
  const wrong = { ...wanted, index: wanted.index + 1n };
  if (!matchesReply(wanted, found) || matchesReply(wrong, found)) throw new Error('wrong Found echo');
  if (name !== 'prepared') {
    checkProofSelector(wanted, policy, bytes);
    expect(() => checkProofSelector(wrong, policy, bytes), false, 'valid locator for a different leaf');
  }
  expect(() => checkHistoricalCopy({ ...inv, id: zero }, route, route, policy, bytes), false, 'digest');
}
expect(() => checkHistoricalSelector(find(72, 2055n, single), 6), false, 'prepared single-row key');
expect(() => checkHistoricalSelector(find(72, 2055n, b4a.from([1])), 7), false, 'short selector key');

console.log(`Proof advertisements: all 256 kinds, transport envelopes, and 61/377/678772-byte proof copies passed on ${bare ? 'Bare' : 'Node'}`);
