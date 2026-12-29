import b4a from 'b4a';
import { h } from '../src/hash.js';
import { decodeFormats, encodeFormats } from '../src/nbe-objects.js';
import { decodeCore, encodeCore, FOUNDING_HELLO_VERSION, HELLO_VERSION, networkGossip, readGossip } from '../src/nbe.js';
import { Writer } from '../src/nbe-wire.js';
import { route } from './fixtures/gossip.js';

const fs = (typeof Bare === 'undefined' ? await import('node:fs') : await import('bare-fs')).default;
const { URL } = typeof Bare === 'undefined' ? await import('node:url') : await import('bare-url');
const channel = 'nacre/4/0/proposals';
const budget = 1048576;

function check(condition, name) {
  if (!condition) throw new Error(name);
}

function rejects(read, name) {
  try { read(); } catch { return; }
  throw new Error(name);
}

function payload(kind, tag, bytes) {
  const w = new Writer();
  w.u16(1);
  w.u16(1);
  w.u32(route.network);
  w.u32(route.fork);
  w.u8(kind);
  w.hash(h(tag, bytes));
  w.u64(BigInt(bytes.length));
  w.bool(true);
  w.blob(bytes, budget);
  return w.finish();
}

function checkProfiles(kind, tag, founding, earlier) {
  const current = payload(kind, tag, founding);
  const previous = payload(kind, tag, earlier);
  const publish = { type: 'Publish', request: 1n, channel, payload: current };
  check(b4a.equals(decodeCore(encodeCore(publish)).payload, current), 'founding IPC round trip');
  const received = readGossip(channel, current, null, route.genesis, FOUNDING_HELLO_VERSION);
  check(b4a.equals(received.inline, founding) && b4a.equals(received.inv.id, h(tag, founding)), 'founding receipt');
  check(b4a.equals(networkGossip(channel, current, budget, route.genesis, FOUNDING_HELLO_VERSION), current),
    'founding send');
  check(b4a.equals(readGossip(channel, previous, null, route.genesis, HELLO_VERSION).inline, earlier),
    'earlier receipt');
  rejects(() => readGossip(channel, current, null, route.genesis, HELLO_VERSION), 'founding copy on earlier domain');
  rejects(() => networkGossip(channel, current, budget, route.genesis, HELLO_VERSION), 'founding send on earlier domain');
  rejects(() => readGossip(channel, previous, null, route.genesis, FOUNDING_HELLO_VERSION), 'earlier copy on founding domain');
}

function changed(bytes, at, value) {
  const copy = b4a.from(bytes);
  copy[at] = value;
  return copy;
}

function checkPool() {
  const earlier = fs.readFileSync(new URL('../../crates/nacre-rules/tests/fixtures/pool.nbe', import.meta.url));
  const pool = b4a.concat([b4a.from([4, 0, 0, 2, 0]), earlier.subarray(5), b4a.from([1, 0, 8])]);
  check(earlier.length === 304 && pool.length === 307, 'Pool lengths');
  checkProfiles(30, 'exam-pool', pool, earlier);
  for (const bad of [changed(pool, 3, 0), changed(pool, 304, 0), changed(pool, 305, 1),
    changed(pool, 306, 7), pool.subarray(0, 306), b4a.concat([pool, b4a.from([0])])]) {
    rejects(() => readGossip(channel, payload(30, 'exam-pool', bad)), 'invalid Pool suffix or policy');
  }
}

function checkFormats() {
  const trace = JSON.parse(fs.readFileSync(new URL('../../spec/traces/00-genesis.json', import.meta.url), 'utf8'));
  const earlier = b4a.from(trace.objects.find(o => o.type === 'Formats').nbe, 'hex');
  const formats = b4a.from(earlier);
  for (let file = 0; file < 16; file++) formats[4 + 35 * file] = 10;
  check(formats.length === 565, 'Formats length');
  checkProfiles(42, 'formats', formats, earlier);
  const decoded = decodeFormats(formats);
  check(b4a.equals(encodeFormats(decoded), formats), 'founding Formats codec round trip');
  for (const [offset, value] of [[3, 1], [4, 8], [4 + 35 * 15, 8], [563, 1], [564, 1]]) {
    rejects(() => readGossip(channel, payload(42, 'formats', changed(formats, offset, value))), 'invalid Formats copy');
  }
  decoded.catalog[15].version = 8;
  rejects(() => encodeFormats(decoded), 'mixed Formats writer');
}

let failures = 0;
for (const [name, run] of [['founding Pool proposal gossip', checkPool], ['founding Formats proposal gossip', checkFormats]]) {
  try {
    run();
    console.log(`${name} passed`);
  } catch (error) {
    failures++;
    console.error(`${name} failed: ${error.message}`);
  }
}
if (failures) throw new Error(`${failures} founding proposal gossip checks failed`);
