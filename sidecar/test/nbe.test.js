import b4a from 'b4a';
const fs = (typeof Bare === 'undefined' ? await import('node:fs') : await import('bare-fs')).default;
const { URL } = typeof Bare === 'undefined' ? await import('node:url') : await import('bare-url');
import { UNICODE_VERSION } from '../src/unicode16-data.js';
import { MAX_FRAME, MAX_BODY, MAX_INLINE, FrameDecoder, checkHistoricalLength, encodeControl, decodeControl, encodeTransfer, decodeTransfer, encodeCore, decodeCore, encodeSidecar, decodeSidecar, encodeStart, decodeStart, encodeReady, decodeReady, frame, validChannel } from '../src/nbe.js';
import { gossip, body as blockBody, route, hello, locate, page } from './fixtures/gossip.js';

function check(condition, name) { if (!condition) throw new Error(name); }
function equal(actual, expected, name = 'Golden NBE bytes differ') {
  check(b4a.equals(actual, b4a.from(expected)), name);
}
function rejects(fn) {
  try { fn(); } catch { return; }
  throw new Error('Invalid NBE accepted');
}

const peer = b4a.alloc(32, 7);
const channel = 'nacre/3/0/txs';
const secret = b4a.from(Array.from({ length: 32 }, (_, i) => i));
const emptyBlock = gossip(b4a.from([6, 0, 0, 0, 0, 0, 0]));
const get = { request: 13n, kind: 6, id: emptyBlock.subarray(13, 45), offset: 0n, length: 7 };
const data = { get, total: 7n, content: emptyBlock.subarray(-7) };
const inv = { network: 4, fork: 0, kind: 6, id: get.id, length: 7n };
for (const [kind, lengths] of [[31, [112780, 112783, 112819]], [32, [12084, 13287]]]) {
  for (const length of lengths) {
    const item = { ...inv, kind, length: BigInt(length) };
    const packet = { type: 'Inv', inv: item };
    const decoded = decodeControl(encodeControl(packet, route), route);
    check(decoded.inv.length === item.length, 'Inventory retains the exact object length');
    const transfer = { type: 'Data', data: {
      get: { ...get, kind, length },
      total: item.length,
      content: b4a.alloc(length),
    } };
    const copy = decodeTransfer(encodeTransfer(transfer));
    check(copy.data.total === item.length, 'Data retains the exact object length');
    if (kind === 31) {
      const version = length === 112780 ? 6 : length === 112783 ? 8 : 7;
      checkHistoricalLength(item, version);
      for (const other of [6, 7, 8]) {
        if (other !== version) rejects(() => checkHistoricalLength(item, other));
      }
    }
  }
  const invalid = { ...inv, kind, length: BigInt(lengths[0] - 1) };
  rejects(() => encodeControl({ type: 'Inv', inv: invalid }, route));
}
console.log('Draw and parameter table inventory and transfer lengths passed');
const find = { type: 'Find', request: 21n, kind: 70, anchor: peer, key: b4a.alloc(32), index: 24703n };
const found = { ...find, type: 'Found', item: { ...inv, kind: 70, id: peer, length: 592n } };
const core = {
  fetch: { type: 'Fetch', request: 13n, route, get, peers_hint: [peer] },
  serve: { type: 'Serve', request: 25n, route, peer, data },
  publish: { type: 'Publish', request: 3n, channel: 'nacre/4/0/blocks', payload: emptyBlock },
  'send-hello': { type: 'SendControl', request: 11n, route, peer, packet: hello },
  'send-locate': { type: 'SendControl', request: 12n, route, peer, packet: locate },
  'send-inv': { type: 'SendControl', request: 14n, route, peer, packet: { type: 'Inv', inv } },
  'send-feed': { type: 'SendControl', request: 15n, route, peer, packet: { type: 'Feed', inv, key: peer, first: 3n, count: 1n } },
  'send-find': { type: 'SendControl', request: 16n, route, peer, packet: find },
  join: { type: 'Join', request: 0x0102030405060708n, channel },
  leave: { type: 'Leave', request: 0xffffffffffffffffn, channel: 'nacre/4294967295/4294967295/headers' },
  'set-relay-direct': { type: 'SetRelay', request: 5n, mode: 0, list: [] },
  'set-relay-client': { type: 'SetRelay', request: 6n, mode: 1, list: [peer] },
  'set-relay-serve': { type: 'SetRelay', request: 7n, mode: 2, list: [peer] },
  'add-peer': { type: 'AddPeer', request: 8n, key: peer },
  stats: { type: 'Stats', request: 9n },
  shutdown: { type: 'Shutdown', request: 10n },
};
const sidecar = {
  'fetch-result': { type: 'FetchResult', request: 13n, route, peer, data },
  'serve-request': { type: 'ServeRequest', request: 25n, route, peer, get },
  deliver: { type: 'Deliver', request: 0n, channel: 'nacre/4/0/blocks', from_peer: peer, payload: emptyBlock },
  'receive-page': { type: 'ReceiveControl', request: 0n, route, peer, packet: page },
  'receive-found': { type: 'ReceiveControl', request: 0n, route, peer, packet: found },
  'peer-up': { type: 'PeerEvent', request: 0n, peer, up: true, via_relay: false },
  'peer-down-relay': { type: 'PeerEvent', request: 0n, peer, up: false, via_relay: true },
  'stats-reply': { type: 'StatsReply', request: 9n, peers: 4, outbound: 3, relayed: 2,
    in_flight: 0x04030201, sent: 0xfedcba9876543210n, received: 0xffffffffffffffffn },
  log: { type: 'Log', request: 0n, level: 1, text: 'état' },
  'ack-queued': { type: 'Ack', request: 5n, status: 0 },
  'ack-refused': { type: 'Ack', request: 8n, status: 1 },
  'ack-unavailable': { type: 'Ack', request: 6n, status: 2 },
};

// Independently generated by spec 11 §4 and the Python reference NBE.
const fixtures = JSON.parse(fs.readFileSync(new URL('./fixtures/ipc-frames.json', import.meta.url), 'utf8'));
check(fixtures.length === 31, 'Fixture count');
for (const { name, kind, frame: hex } of fixtures) {
  const wire = b4a.from(hex, 'hex');
  const decoder = new FrameDecoder();
  let body;
  decoder.push(wire, bytes => { body = bytes; });
  decoder.finish();
  if (kind === 'start') {
    equal(decodeStart(body), secret);
    equal(frame(encodeStart(secret)), wire, name);
  } else if (kind === 'ready') {
    const accepted = name === 'ready-true';
    check(decodeReady(body) === accepted, name);
    equal(frame(encodeReady(accepted)), wire, name);
  } else {
    const [encode, decode, example, wrongDirection] = kind === 'core'
      ? [encodeCore, decodeCore, core[name], decodeSidecar]
      : [encodeSidecar, decodeSidecar, sidecar[name], decodeCore];
    equal(frame(encode(example)), wire, name);
    equal(frame(encode(decode(body))), wire, name);
    rejects(() => wrongDirection(body));
  }
}

for (const family of ['blocks', 'commits', 'reveals', 'txs', 'proposals', 'disputes', 'releases', 'headers']) {
  for (const domain of ['0', '4294967295']) {
    const name = `nacre/4294967295/${domain}/${family}`;
    check(validChannel(name), name);
    check(decodeCore(encodeCore({ type: 'Join', request: 1n, channel: name })).channel === name, name);
  }
}
for (const family of ['ticks', 'notices', 'registrations', 'headers']) check(!validChannel(`nacre/1/order/${family}`), family);
for (const name of ['nacre/0/0/txs', 'nacre/01/0/txs', 'nacre/1/00/txs', 'nacre/+1/0/txs', 'nacre/1/-1/txs',
  'nacre/4294967296/0/txs', 'nacre/1/4294967296/txs', 'nacre/1/0/ticks', 'nacre/1/order/blocks', 'nacre/1/0/txs/',
  'nacre/1/0/txs\n', 'nacre/1\n/0/txs', 'nacre/1/0/é', 'nacre/1/0/unknown', 'nacre/1/0/nacre-infer/1', 'x'.repeat(128), 'x'.repeat(129)]) {
  check(!validChannel(name), name);
  rejects(() => encodeCore({ type: 'Join', request: 1n, channel: name }));
}

function header(direction, tag, request = 1) { return [1, 0, direction, tag, request, 0, 0, 0, 0, 0, 0, 0]; }
for (const malformed of [
  [0, ...header(0, 7).slice(1)], header(1, 7), header(0, 255), header(0, 3), header(0, 7, 0),
  [...header(0, 7), 0], [...header(0, 0), 0x80, 0], [...header(0, 0), 0x81, 1, ...b4a.alloc(129, 97)],
  [...header(0, 0), 2, 0x61], [...header(0, 0), 1, 0xff],
  [...header(0, 0), 3, 0x65, 0xcc, 0x81], [...header(0, 0), 2, 0xc0, 0xaf],
  [...header(0, 5), 3, 0], [...header(0, 5), 0, 129, 1, ...b4a.alloc(129 * 32)],
]) rejects(() => decodeCore(b4a.from(malformed)));
for (const malformed of [
  [...header(1, 3, 0), ...peer, 1, 2], [...header(1, 3, 0), ...peer, 2, 0],
  [...header(1, 3), ...peer, 1, 0], [...header(1, 5, 0), 3, 0],
  [...header(1, 5, 0), 1, 3, 0x65, 0xcc, 0x81], [...header(1, 7, 0), 0], [...header(1, 7), 3],
  [...header(1, 4, 0), ...b4a.alloc(26)], header(1, 255),
]) rejects(() => decodeSidecar(b4a.from(malformed)));
rejects(() => encodeCore({ type: 'Stats', request: 0n }));
rejects(() => encodeCore({ type: 'Stats', request: 1 }));
rejects(() => encodeCore({ type: 'Stats', request: 0x10000000000000000n }));
rejects(() => encodeSidecar({ type: 'PeerEvent', request: 0n, peer, up: 1, via_relay: false }));
rejects(() => encodeSidecar({ type: 'Log', request: 0n, level: 3, text: '' }));
rejects(() => encodeSidecar({ type: 'Log', request: 0n, level: 0, text: '\ud800' }));
rejects(() => encodeSidecar({ type: 'Log', request: 0n, level: 0, text: 'x'.repeat(4097) }));
rejects(() => decodeReady(b4a.from([1, 0, 1])));
rejects(() => decodeStart(b4a.concat([b4a.from([1, 0]), secret])));
rejects(() => decodeReady(b4a.from([2, 0, 2])));
rejects(() => decodeReady(b4a.from([2, 0, 1, 0])));
rejects(() => decodeStart(b4a.from([2, 0, 0])));
rejects(() => decodeStart(b4a.concat([encodeStart(secret), b4a.from([0])])));
const relay = { type: 'SetRelay', request: 1n, mode: 0, list: Array(128).fill(peer) };
check(decodeCore(encodeCore(relay)).list.length === 128, '128 relay keys');
rejects(() => encodeCore({ ...relay, list: Array(129).fill(peer) }));

// Shared independent Unicode 16 reference vectors (also exercised by Rust's
// BoundedString). Include the actual counted bytes as the Log's text field.
check(UNICODE_VERSION === '16.0.0', 'Unexpected normalization data version');
const unicodeVectors = fs.readFileSync(new URL('./unicode16-vectors.tsv', import.meta.url), 'utf8');
const originalNormalize = String.prototype.normalize;
// The result must remain identical even if the host normalizer is unavailable.
String.prototype.normalize = function () { throw new Error('Host normalizer used'); };
// The Log header comes from the current encoder: everything before the
// (empty) counted text, so these vectors follow the 11 message format.
const emptyLog = encodeSidecar({ type: 'Log', request: 0n, level: 1, text: '' });
check(emptyLog[emptyLog.length - 1] === 0, 'Empty Log text must end with count 0');
const logHeader = emptyLog.subarray(0, emptyLog.length - 1);
try {
  for (const line of unicodeVectors.trim().split('\n')) {
    if (line.startsWith('#')) continue;
    const [name, decision, hex] = line.split('\t');
    check(decision === '0' || decision === '1', 'Malformed vector');
    const accepted = decision === '1';
    const counted = b4a.from(hex, 'hex');
    const body = b4a.concat([logHeader, counted]);
    if (accepted) {
      const message = decodeSidecar(body);
      check(message.type === 'Log' && message.level === 1, name);
      equal(encodeSidecar(message), body);
    } else {
      rejects(() => decodeSidecar(body));
    }

    // All vectors have canonical count prefixes. Extract the raw bytes to
    // exercise the writer separately (even for valid UTF-8 rejected by NFC).
    let prefix = 0;
    while (counted[prefix++] & 0x80) {}
    const bytes = counted.subarray(prefix);
    const text = b4a.toString(bytes, 'utf8');
    if (b4a.equals(b4a.from(text, 'utf8'), bytes)) {
      const message = { type: 'Log', request: 0n, level: 1, text };
      if (accepted) {
        equal(encodeSidecar(message), body);
        check(decodeSidecar(body).text === text, name);
      } else {
        rejects(() => encodeSidecar(message));
      }
    } else {
      check(!accepted, name);
    }
  }
  for (const text of ['\ud800', '\udfff', 'a\ud800b']) {
    rejects(() => encodeSidecar({ type: 'Log', request: 0n, level: 1, text }));
  }
} finally {
  String.prototype.normalize = originalNormalize;
}

// Four-byte LE framing, including fragmented headers and bodies, coalesced
// frames, max size, EOF mid-frame and impossible prefixes before allocation.
const payload = emptyBlock;
const first = encodeCore(core.stats);
const second = encodeCore({ type: 'Publish', request: 10n, channel: 'nacre/4/0/blocks', payload });
const combined = b4a.concat([frame(first), frame(second)]);
equal(combined.subarray(0, 4), [12, 0, 0, 0]);
for (const chunkSize of [1, 3, 5, combined.length]) {
  const decoder = new FrameDecoder();
  const result = [];
  for (let offset = 0; offset < combined.length; offset += chunkSize) decoder.push(combined.subarray(offset, offset + chunkSize), body => result.push(body));
  decoder.finish();
  check(result.length === 2, 'Frame count');
  equal(result[0], first);
  equal(result[1], second);
}
for (const prefix of [[0, 0, 0, 0], [253, 255, 127, 0], [255, 255, 255, 255]]) {
  const decoder = new FrameDecoder();
  rejects(() => decoder.push(b4a.from(prefix), () => { throw new Error('Unexpected delivery'); }));
  check(decoder.body === null, 'Oversize body was allocated');
}
const startup = new FrameDecoder(3);
rejects(() => startup.push(b4a.from([12, 0, 0, 0]), () => {}));
check(startup.body === null, 'Premature application body allocated');
const readyAndStats = b4a.concat([frame(encodeReady(true)), frame(first)]);
for (let split = 0; split <= readyAndStats.length; split++) {
  const decoder = new FrameDecoder(3);
  const startupFrames = [];
  function receive(body) {
    startupFrames.push(body);
    if (startupFrames.length === 1) {
      check(decodeReady(body), 'Ready accepted');
      decoder.expectedBody = null;
    } else {
      const message = decodeCore(body);
      check(message.type === 'Stats' && message.request === core.stats.request, 'First Stats after Ready');
    }
  }
  decoder.push(readyAndStats.subarray(0, split), receive);
  decoder.push(readyAndStats.subarray(split), receive);
  decoder.finish();
  check(startupFrames.length === 2, 'Ready and application frame count');
  equal(startupFrames[1], first);
}
rejects(() => decodeCore(encodeReady(true)));
const logAtCap = { type: 'Log', request: 0n, level: 0, text: 'é'.repeat(2048) };
check(decodeSidecar(encodeSidecar(logAtCap)).text === logAtCap.text, '4096-byte log');
rejects(() => encodeSidecar({ ...logAtCap, text: logAtCap.text + 'a' }));
const truncated = new FrameDecoder();
truncated.push(combined.subarray(0, 6), () => {});
rejects(() => truncated.finish());
rejects(() => frame(b4a.alloc(MAX_BODY + 1)));
rejects(() => frame(b4a.alloc(0)));
const largest = frame(b4a.alloc(MAX_BODY));
check(largest.length === MAX_FRAME, 'Entire frame cap');
equal(largest.subarray(0, 4), [252, 255, 127, 0]);
const decoder = new FrameDecoder();
let delivered = false;
decoder.push(largest, body => { check(body.length === MAX_BODY, 'Max body'); delivered = true; });
decoder.finish();
check(delivered, 'Max frame missing');

// Publish and Deliver embed Gossip without a payload count. Check exact
// independent header and Gossip bytes, and reject malformed nested records.
const gossipChannel = 'nacre/4/0/blocks';
const absent = gossip();
const inline = gossip(b4a.from([6, 0, 0, 0, 0, 0, 0]));
const maximum = gossip(blockBody(MAX_INLINE));
const oversized = gossip(blockBody(MAX_INLINE + 1));
equal(maximum.subarray(54, 58), [0x80, 0x80, 0x80, 0x02]);
const largeLength = gossip();
largeLength.fill(0xff, 45, 53);

const malformedGossip = [
  b4a.concat([b4a.from([0x36]), absent]), // old payload count
  b4a.concat([absent, b4a.from([0])]),
  inline.subarray(0, inline.length - 1),
  b4a.concat([inline.subarray(0, 54), b4a.from([0x87, 0]), inline.subarray(55)]),
  b4a.concat([inline.subarray(0, 54), b4a.from([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2])]),
  largeLength,
  gossip(null, 5, 0n),
  oversized,
  oversized.subarray(0, 58),
];
for (const [offset, value] of [[0, 2], [2, 2], [4, 0], [53, 2]]) {
  const bytes = gossip();
  bytes[offset] = value;
  malformedGossip.push(bytes);
}
const wrongLength = b4a.from(inline);
wrongLength[45] = 8;
malformedGossip.push(wrongLength);
for (let end = 0; end < absent.length; end++) malformedGossip.push(absent.subarray(0, end));

for (const [encode, decode, message, headerHex, lengthHex] of [
  [encodeCore, decodeCore, { type: 'Publish', request: 1n, channel: gossipChannel },
    '010000020100000000000000106e616372652f342f302f626c6f636b73', '53000000'],
  [encodeSidecar, decodeSidecar, { type: 'Deliver', request: 0n, channel: gossipChannel, from_peer: peer },
    '010001000000000000000000106e616372652f342f302f626c6f636b73' +
    '0707070707070707070707070707070707070707070707070707070707070707', '73000000'],
]) {
  const messageHeader = b4a.from(headerHex, 'hex');
  const expectedFrame = b4a.concat([b4a.from(lengthHex, 'hex'), messageHeader, absent]);
  equal(frame(encode({ ...message, payload: absent })), expectedFrame, message.type);
  for (const raw of [absent, inline, maximum]) {
    const body = b4a.concat([messageHeader, raw]);
    equal(encode({ ...message, payload: raw }), body);
    const decoded = decode(body);
    check(decoded.type === message.type && decoded.request === message.request && decoded.channel === gossipChannel, message.type);
    if (message.from_peer) equal(decoded.from_peer, message.from_peer);
    equal(decoded.payload, raw);
    equal(encode(decoded), body);
  }
  for (const raw of malformedGossip) {
    rejects(() => encode({ ...message, payload: raw }));
    rejects(() => decode(b4a.concat([messageHeader, raw])));
  }
}
console.log('Bare NBE and framing tests passed');
