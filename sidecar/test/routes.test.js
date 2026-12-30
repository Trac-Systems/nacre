import b4a from 'b4a';
import { h } from '../src/hash.js';
import { Writer } from '../src/nbe-wire.js';
import {
  MIN_IMPROVEMENT_DECLARATION_BYTES, decodeBlockBody, decodeBlockHeader, decodeCommitment, decodeCommitmentCore, decodeDeclaration, decodeEditOpening,
  decodeFormats, decodeGenesis, decodeParameterTable, decodeReveal, decodeRevealCore, decodeRewardTable,
  decodeRuleSet, decodeState, encodeBlockBody, encodeBlockHeader, encodeCommitment, encodeCommitmentCore,
  encodeEditOpening, encodeFormats, encodeGenesis, encodeParameterTable, encodeReveal, encodeRevealCore,
  encodeRewardTable, encodeRuleSet, encodeState,
} from '../src/nbe-objects.js';
import {
  FOUNDING_HELLO_VERSION, FOUNDING_PROTOCOL, PART_BYTES, PROTOCOL, checkHistoricalCopy, checkProofSelector, controlKind,
  dataProtocol, decodeControl, decodeCore, decodeSidecar, decodeTransfer, enabled, encodeControl, encodeCore, encodeSidecar,
  encodeTransfer, gossipId, helloVersion, matchesReply, networkGossip, protocolEnabled, readGossip, sameDomain, topic,
  validChannel,
} from '../src/nbe.js';
import { decodeProvisionalOffer, encodeProvisionalOffer } from '../src/provisional.js';
import { body, gossip, hello, locate, page, point, route } from './fixtures/gossip.js';
import './founding-proposals.test.js';
import './parameter-schema.test.js';

const fs = (typeof Bare === 'undefined' ? await import('node:fs') : await import('bare-fs')).default;
const { URL } = typeof Bare === 'undefined' ? await import('node:url') : await import('bare-url');
const hashes = JSON.parse(fs.readFileSync(new URL('./fixtures/hashes.json', import.meta.url), 'utf8'));
const selectors = JSON.parse(fs.readFileSync(new URL('./fixtures/selectors.json', import.meta.url), 'utf8'));
const hex = data => b4a.toString(data, 'hex');
const peer = b4a.alloc(32, 7);
const zero = b4a.alloc(32);
const max = 0xffffffffffffffffn;
const channel = family => 'nacre/4/0/' + family;
function check(condition, name) { if (!condition) throw new Error(name); }
function accepts(fn) {
  try { fn(); return true; } catch { return false; }
}
function rejects(fn, name) { check(!accepts(fn), name); }
function changed(bytes, offset, value) {
  const copy = b4a.from(bytes);
  copy[offset] = value;
  return copy;
}

const recovery = JSON.parse(fs.readFileSync(new URL('./fixtures/recovery-d21.json', import.meta.url), 'utf8'));
const recoveredHeader = decodeBlockHeader(b4a.from(recovery.header.nbe, 'hex'));
check(recoveredHeader.height === BigInt(recovery.height) && hex(recoveredHeader.bodyId) === recovery.body.id &&
  hex(recoveredHeader.itemRoot) === recovery.item_root, 'recovered header commitments');
check(decodeBlockBody(b4a.from(recovery.body.nbe, 'hex')).items.length === recovery.item_count, 'recovered block body');
for (const [kind, entry] of [[5, recovery.header], [6, recovery.body], [70, recovery.claim]]) {
  check(hex(gossipId(recoveredHeader, kind, b4a.from(entry.nbe, 'hex'))) === entry.id, 'recovered object digest for kind ' + kind);
}

const conformance = JSON.parse(fs.readFileSync(new URL('./fixtures/conformance-11.json', import.meta.url), 'utf8'));
for (const { name, wire, valid } of conformance) {
  const bytes = b4a.from(wire, 'hex');
  const transfer = bytes[2] === 4 || bytes[2] === 5;
  const roundTrip = () => transfer ? encodeTransfer(decodeTransfer(bytes)) :
    encodeControl(decodeControl(bytes, route), route);
  if (valid) check(b4a.equals(roundTrip(), bytes), name);
  else rejects(roundTrip, name);
}

// Spec 11 streaming and direct-proof metadata. Each Data carries only one part.
for (const [kind, total] of [[17, 2n ** 32n + 1n], [19, 2n ** 33n + 1n],
  [20, 2199737025n], [21, 5636111n], [52, 2n ** 28n + 1n], [71, 1050680n], [72, 4194304n], [73, 100n]]) {
  const part = BigInt(PART_BYTES);
  const offset = (total - 1n) / part * part;
  const length = Number(total - offset);
  const get = { request: 7n, kind, id: peer, offset, length };
  const wire = encodeTransfer({ type: 'Data', data: { get, total, content: b4a.alloc(length) } });
  check(b4a.equals(encodeTransfer(decodeTransfer(wire)), wire), 'large Data kind ' + kind);
}
const proofHello = { ...hello, kinds: [5, 6, 70, 71, 72, 73] };
check(decodeControl(encodeControl(proofHello, route), route).kinds.at(-1) === 73, 'prepared Hello');
for (const [kind, minimum] of [[71, 61n], [72, 377n]]) {
  for (const [length, valid] of [[1n, false], [minimum - 1n, false], [minimum, true]]) {
    const inv = { ...route, kind, id: peer, length };
    const get = { request: 1n, kind, id: peer, offset: 0n, length: Number(length) };
    check(accepts(() => encodeControl({ type: 'Inv', inv }, route)) === valid, 'proof inventory ' + kind + '/' + length);
    check(accepts(() => encodeTransfer({ type: 'Data', data: { get, total: length, content: b4a.alloc(Number(length)) } })) === valid,
      'proof Data ' + kind + '/' + length);
  }
}
for (const [kind, length] of [[5, 591n], [5, 3997n], [31, 112780n], [31, 112819n], [35, 761n], [65, 43n], [73, 100n]]) {
  const packet = { type: 'Inv', inv: { ...route, kind, id: peer, length } };
  check(decodeControl(encodeControl(packet, route), route).inv.length === length, 'possible exact length');
  rejects(() => encodeControl({ ...packet, inv: { ...packet.inv, length: length - 1n } }, route), 'impossible exact length');
}
const expandedDraw = { type: 'Inv', inv: { ...route, kind: 31, id: peer, length: 112916n } };
check(decodeControl(encodeControl(expandedDraw, route), route).inv.length === 112916n, 'expanded Draw length');
rejects(() => encodeControl({ ...expandedDraw, inv: { ...expandedDraw.inv, length: 112915n } }, route),
  'impossible Draw count width');
for (const [length, valid] of [[200143n, true], [200144n, false]]) {
  const packet = { ...expandedDraw, inv: { ...expandedDraw.inv, length } };
  check(accepts(() => encodeControl(packet, route)) === valid, 'Pool-bounded Draw length ' + length);
}
const bridge = b4a.concat([b4a.from([1, 0]), b4a.alloc(96, 7), b4a.from([1, 1])]);
check(b4a.equals(gossipId(route, 73, bridge), h('exam-bridge', bridge)), 'ExamBridge owner ID');
rejects(() => gossipId(route, 73, changed(bridge, 99, 2)), 'ExamBridge conversion');
const pool2 = fs.readFileSync(new URL('../../crates/nacre-rules/tests/fixtures/pool.nbe', import.meta.url));
const registry = b4a.alloc(403);
registry.set([2, 0, 1, 0, 2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 64, 0, 126, 0, 32]);
for (let id = 0; id < 32; id++) {
  const start = 19 + 12 * id;
  registry[start] = id;
  registry[start + 8] = 1;
  registry[start + 10] = Number(id === 3);
  registry[start + 11] = Number(id === 0);
}
const pool3 = b4a.concat([b4a.from([3, 0, 0, 1, 0]), pool2.subarray(5), registry]);
const linkedBridge = b4a.concat([bridge.subarray(0, 34), h('exam-pool', pool3), bridge.subarray(66)]);
const linkedRules = b4a.alloc(323);
linkedRules[0] = 1;
linkedRules.set(linkedBridge.subarray(2, 34), 2);
linkedRules.set(linkedBridge.subarray(34, 66), 194);
linkedRules[290] = 1;
linkedRules.set(h('exam-bridge', linkedBridge), 291);
check(readGossip(channel('proposals'), gossip(null, 41, 323n)).inv.length === 323n, 'linked RuleSet inventory');
rejects(() => readGossip(channel('proposals'), gossip(null, 41, 1n)), 'one-byte RuleSet inventory');
check(b4a.equals(encodeRuleSet(decodeRuleSet(linkedRules)), linkedRules), 'linked RuleSet codec');
for (const [kind, bytes, tag] of [[41, linkedRules, 'rules'], [30, pool3, 'exam-pool']]) {
  const packet = readGossip(channel('proposals'), gossip(bytes, kind));
  check(b4a.equals(packet.inv.id, h(tag, bytes)) && b4a.equals(packet.inline, bytes), 'prepared proposal object ' + kind);
}
rejects(() => gossipId(route, 30, changed(pool3, 3, 0)), 'Pool 3 with policy 0');
rejects(() => gossipId(route, 17, b4a.from([1, 0, 0, 0])), 'historical production manifest');
const productionExport = b4a.alloc(88);
productionExport.set([1, 0, 1, 0, 4]);
productionExport.set([0, 1, 50, 0], 84);
check(gossipId(route, 52, productionExport).length === 32, 'production F32 codec');

for (const [size, expected] of Object.entries(hashes)) {
  check(hex(h('block-body', b4a.alloc(Number(size), 0xa5))) === expected, 'BLAKE3 ' + size);
}
check(hex(h('chunk', b4a.alloc(4))) === 'de7bd180117e30d09dfb397be9d1db715987138562af62b86cc7ae1a5354be07', '00 chunk');
check(hex(topic(route)) === 'a2f3e0aca982418497de377aa40d28b310074425b174df758f50b6e175bfbbec', 'swarm-topic');
check(PROTOCOL === 'nacre-data/7', 'protocol version');
check(!b4a.equals(topic(route), topic({ ...route, genesis: peer })), 'genesis topic');
check(!b4a.equals(topic(route), topic({ ...route, fork: 1 })), 'fork topic');

function publish(name, payload) { return { type: 'Publish', request: 1n, channel: name, payload }; }
function deliver(name, payload) { return { type: 'Deliver', request: 0n, channel: name, from_peer: peer, payload }; }
function rawFrame(name, dir, tag, payload) {
  const hdr = b4a.from([1, 0, dir, tag, 1 - dir, 0, 0, 0, 0, 0, 0, 0, name.length]);
  return b4a.concat([hdr, b4a.from(name), dir ? peer : b4a.alloc(0), payload ?? b4a.alloc(0)]);
}

for (const name of ['order/ticks', 'order/registrations', 'order/headers', 'order/notices', '0/ticks',
  '0/micro', '0/conflicts', '0/providers', '0/relays', '0/notices', '0/registrations'].map(x => 'nacre/4/' + x)) {
  check(!validChannel(name), name);
  for (const [tag, type] of ['Join', 'Leave', 'Publish'].entries()) {
    rejects(() => encodeCore({ type, request: 1n, channel: name, payload: gossip() }), name);
    rejects(() => decodeCore(rawFrame(name, 0, tag, tag === 2 ? gossip() : null)), name);
  }
  rejects(() => encodeSidecar(deliver(name, gossip())), name);
  rejects(() => decodeSidecar(rawFrame(name, 1, 0, gossip())), name);
}

const validLength = kind => BigInt(({ 0: 274, 5: 591, 16: 7, 18: 82, 23: 131, 31: 112780, 32: 12084, 33: 54118,
  34: 123, 35: 761, 36: 70, 37: 218, 38: 26, 41: 291, 49: 116, 50: 285, 65: 43, 71: 61, 72: 377, 73: 100 })[kind] ?? 1);
const families = {
  blocks: [5, 6], headers: [5], commits: [8], reveals: [9], txs: [13],
  proposals: [16, 17, 24, 25, 26, 27, 28, 29, 30, 32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 44, 45, 46, 47, 73],
  disputes: [70], releases: [18, 19, 50, 52],
};
for (const [family, kinds] of Object.entries(families)) {
  const name = channel(family);
  for (let kind = 0; kind < 256; kind++) {
    const raw = gossip(null, kind, validLength(kind));
    const ok = kinds.includes(kind);
    check(accepts(() => encodeCore(publish(name, raw))) === ok, family + ' publish ' + kind);
    check(accepts(() => encodeSidecar(deliver(name, raw))) === ok, family + ' deliver ' + kind);
    check(accepts(() => decodeCore(rawFrame(name, 0, 2, raw))) === ok, family + ' core ' + kind);
    check(accepts(() => decodeSidecar(rawFrame(name, 1, 0, raw))) === ok, family + ' child ' + kind);
  }
  const valid = gossip(null, kinds[0], validLength(kinds[0]));
  for (const raw of [changed(valid, 4, 5), changed(valid, 8, 1)]) {
    rejects(() => encodeCore(publish(name, raw)), 'wrong domain');
    rejects(() => decodeSidecar(rawFrame(name, 1, 0, raw)), 'wrong domain');
  }
}

for (const [family, kind, threshold, maxLength] of [
  ['blocks', 5, 3997, 3997n], ['blocks', 6, 4194304, max], ['txs', 13, 65536, 196608n], ['proposals', 17, 1048576, max],
  ['releases', 52, 65536, max],
]) {
  const name = channel(family);
  const bytes = kind === 6 ? body(threshold) : b4a.alloc(threshold);
  bytes[0] = kind <= 9 ? 6 : kind === 70 ? 2 : 1;
  if (kind === 5) {
    bytes[2] = 4;
    bytes.set([8, 6], 422);
    bytes[518] = 7;
    bytes[558] = 1;
    bytes[574] = 1;
  }
  if (kind === 13) bytes[105] = 1;
  if ([13, 52].includes(kind)) { bytes[2] = 1; bytes[4] = 4; }
  if (kind === 17) bytes[2] = 1;
  if (kind === 52) bytes.set([0, 1, 49, 0], 84);
  const atCap = gossip(bytes, kind);
  check(readGossip(name, atCap).inline.length === threshold, family + ' inclusive');
  const over = gossip(b4a.concat([bytes, b4a.from([1])]), kind);
  const invalid = [over, changed(atCap, 13, atCap[13] ^ 1), gossip(null, kind, 0n)];
  if (maxLength < max) invalid.push(gossip(null, kind, maxLength + 1n));
  for (const raw of invalid) {
    rejects(() => encodeCore(publish(name, raw)), family + ' publish cap');
    rejects(() => decodeSidecar(rawFrame(name, 1, 0, raw)), family + ' deliver cap');
  }
  if (kind === 5) rejects(() => readGossip(channel('headers'), atCap), 'inline header');
  if (kind === 6) {
    const fallback = networkGossip(name, atCap, atCap.length - 1);
    check(fallback.length === 54 && b4a.equals(fallback.subarray(0, 53), atCap.subarray(0, 53)) && !fallback[53], 'inv only');
    rejects(() => networkGossip(name, atCap, 53), 'no room');
  }
  check(readGossip(name, gossip(null, kind, maxLength)).inline === null, family + ' inv cap');
}
const chunk = b4a.from([1, 0, 4, 0, 0, 0, 1]);
check(b4a.equals(gossipId(route, 16, chunk), h('chunk', chunk.subarray(3))), 'raw chunk');
for (const bad of [changed(chunk, 2, 3), changed(chunk, 6, 0), changed(chunk, 0, 2)]) {
  rejects(() => gossipId(route, 16, bad), 'chunk selector');
}
check(hex(gossipId(route, 35, b4a.from('abc'))) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'raw sha256');
check(hex(gossipId(route, 35, b4a.alloc(20217442))) === 'cafde23e5d052a0bd73ada776d71e41d937f1e259bc436587b8a2dc2b5b1d3c3',
  'raw tokenizer bytes above the IPC frame cap');
for (const kind of [43, 44, 46, 47]) rejects(() => gossipId(route, kind, b4a.from([255])), 'raw UTF-8');
for (const kind of [5, 6, 8, 9, 27, 28, 29, 30, 50, 70]) {
  rejects(() => gossipId(route, kind, b4a.from([1, 0, 4, 0, 0, 0, 0, 0, 0, 0])), 'stale version');
}
for (const { kind, id, data, offsets } of selectors) {
  const bytes = b4a.from(data, 'hex');
  if (kind === 42 || kind === 19 && bytes[0] === 1 && bytes[168] === 0) {
    rejectStaged(bytes, kind, kind === 42 ? 'formats' : 'patch', 'historical selector fixture');
    continue;
  }
  check(hex(gossipId(route, kind, bytes)) === id, 'staging ID ' + kind);
  const family = kind === 5 ? 'blocks' : families.releases.includes(kind) ? 'releases' : 'proposals';
  check(readGossip(channel(family), gossip(bytes, kind)).inv.kind === kind, 'selector ' + kind);
  for (const at of offsets) {
    rejects(() => gossipId(route, kind, changed(bytes, at, 255)), 'future selector ' + kind);
    rejects(() => gossipId(route, kind, bytes.subarray(0, at)), 'missing selector ' + kind);
  }
}

// Check the codec and relay path independently against the prepared Python traces.
const traceCodecs = {
  Genesis: [decodeGenesis, encodeGenesis],
  State: [decodeState, encodeState],
  BlockHeader: [decodeBlockHeader, encodeBlockHeader, 5, 'blocks'],
  BlockBody: [decodeBlockBody, encodeBlockBody, 6, 'blocks'],
  Commitment: [decodeCommitment, encodeCommitment, 8, 'commits'],
  CommitmentCore: [decodeCommitmentCore, encodeCommitmentCore],
  StampInput: [decodeCommitmentCore, encodeCommitmentCore],
  Reveal: [decodeReveal, encodeReveal, 9, 'reveals'],
  RevealCore: [decodeRevealCore, encodeRevealCore],
  EditOpening: [decodeEditOpening, encodeEditOpening],
  ParameterTable: [decodeParameterTable, encodeParameterTable, 32, 'proposals'],
  RewardTable: [decodeRewardTable, encodeRewardTable, 33, 'proposals'],
  RuleSet: [decodeRuleSet, encodeRuleSet, 41, 'proposals'],
  Formats: [decodeFormats, encodeFormats, 42, 'proposals'],
};
const traceGossip = {
  Manifest: [17, 'proposals'], Patch: [19, 'releases'], Scorer: [36, 'proposals'],
  InverseRoot: [38, 'proposals'], FormatDefinition: [44, 'proposals'],
};
const seen = {};
const traceBytes = new Map();
const definitionIds = new Map();
const headerInputs = new Map();
let scoredBodies = 0;
let scoredBody;
const traceRoot = new URL('../../spec/traces/', import.meta.url);
function readTrace(file) {
  return JSON.parse(fs.readFileSync(new URL(file + '.json', traceRoot), 'utf8'));
}
for (const file of ['00-genesis', '01', '02', '01-retry']) {
  const trace = readTrace(file);
  const registrations = new Map(trace.objects.filter(entry => entry.type === 'Commitment')
    .map(entry => [entry.id, entry.nbe]));
  for (const { type, id, nbe, tag, inputs } of trace.objects) {
    const codec = traceCodecs[type];
    const [kind, family] = codec ? codec.slice(2) : traceGossip[type] ?? [];
    if (!codec && !kind) continue;
    const name = file + ' ' + type + ' ' + id;
    const bytes = b4a.from(nbe, 'hex');
    let net = { network: 0x31544e, fork: 0 };
    if (codec) {
      const [decode, encode] = codec;
      seen[type] = (seen[type] ?? 0) + 1;
      if (!traceBytes.has(type)) traceBytes.set(type, bytes);
      const object = decode(bytes);
      check(b4a.equals(encode(object), bytes), name + ' round trip');
      check(hex(h(tag, bytes)) === id, name + ' ID');
      if (type === 'BlockHeader') {
        net = object;
        headerInputs.set(hex(object.bodyId), object);
        check(object.packageBytes === BigInt(inputs.package_bytes) && hex(object.partRoot) === inputs.part_root &&
          object.itemCount === BigInt(inputs.item_count), name + ' v6 header fields');
      } else if (type === 'CommitmentCore') {
        check(hex(object.hidden) === inputs.hidden && (object.expected && hex(object.expected)) === inputs.expected,
          name + ' commitment fields');
      } else if (type === 'RevealCore' || type === 'EditOpening') {
        check(hex(object.salt) === inputs.salt && hex(object.payload) === inputs.payload, name + ' salted opening fields');
        if (type === 'RevealCore') {
          const registered = decodeCommitment(b4a.from(registrations.get(hex(object.commit)), 'hex'));
          check(b4a.equals(h('commit-hide', encodeEditOpening(object)), registered.hidden), name + ' registered hiding digest');
        }
      } else if (type === 'BlockBody') {
        check(object.items.length === inputs.item_count && (object.improvement !== null) === inputs.improvement,
          name + ' v6 body fields');
        if (object.items.some(item => item.kind >= 17)) {
          scoredBodies++;
          scoredBody ??= object;
        }
      }
    }
    if (type === 'FormatDefinition') definitionIds.set(inputs.file, id);
    if (kind) {
      if (kind === 8 || kind === 9) {
        const domain = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        net = { network: domain.getUint32(2, true), fork: domain.getUint32(6, true) };
      }
      check(hex(gossipId(net, kind, bytes)) === id, name + ' gossip ID');
      const channelName = 'nacre/' + net.network + '/' + net.fork + '/' + family;
      const packet = gossip(bytes, kind, undefined, net);
      const wire = encodeCore(publish(channelName, packet));
      check(b4a.equals(decodeCore(wire).payload, packet), name + ' IPC payload');
      const record = readGossip(channelName, packet, null, net.genesis);
      check(b4a.equals(record.inline, bytes), name + ' gossip bytes');
    }
  }
}
for (const [type, count] of Object.entries({
  Genesis: 1, State: 73, BlockHeader: 84, BlockBody: 23, Commitment: 8, CommitmentCore: 8, StampInput: 8,
  Reveal: 3, RevealCore: 3, EditOpening: 8, ParameterTable: 1, RewardTable: 1, RuleSet: 1, Formats: 1,
})) check(seen[type] === count, type + ' prepared trace coverage');
check(scoredBodies > 0, 'scored bodies with live histories');
const archived = { ...scoredBody, items: scoredBody.items.map(item => ({ ...item, histories: null })) };
const archivedWire = encodeBlockBody(archived, { traceWithoutHistories: true });
rejects(() => decodeBlockBody(archivedWire), 'omitted histories rejected by live decoder');
rejects(() => encodeBlockBody(archived), 'omitted histories rejected by live encoder');
check(b4a.equals(encodeBlockBody(decodeBlockBody(archivedWire, { traceWithoutHistories: true }),
  { traceWithoutHistories: true }), archivedWire), 'explicit archival histories option');
const migration = { ...scoredBody, registrations: [], transition: peer, improvement: null,
  items: scoredBody.items.map(item => ({ ...item, comparison: 0n })) };
const migrationWire = encodeBlockBody(migration, { executedMigration: true });
check(decodeBlockBody(migrationWire, { executedMigration: true }).items.length === 1544, 'migration rows');
rejects(() => decodeBlockBody(migrationWire, { executedMigration: false }), 'migration context required at use');
rejects(() => encodeBlockBody({ ...migration, items: migration.items.toReversed() }), 'migration item order');

for (const [type, [decode]] of Object.entries(traceCodecs)) {
  const bytes = traceBytes.get(type);
  rejects(() => decode(changed(bytes, 0, bytes[0] === 1 ? 2 : 1)), type + ' wrong version');
  rejects(() => decode(bytes.subarray(0, -1)), type + ' truncated');
  rejects(() => decode(b4a.concat([bytes, b4a.alloc(1)])), type + ' trailing byte');
}
const header = decodeBlockHeader(traceBytes.get('BlockHeader'));
check(header.height === 1n && header.work === 8n && header.nonce === 16n && header.scoreAuth === null,
  'initial header work fields');
const headerBytes = traceBytes.get('BlockHeader');
rejects(() => decodeBlockHeader(changed(headerBytes, 574, 2)), 'v6 header authority option tag');

const scoreAuth = b4a.alloc(3406, 7);
scoreAuth[32] = 0;
const bonded = { ...header, scoreAuth, bond: 1n, itemCount: 1544n };
const wide = { ...bonded, work: max, nonce: (1n << 128n) - 1n,
  itemCount: 1544n * (1n << 32n), packageBytes: max };
const bondedWire = encodeBlockHeader(wide);
const decodedWide = decodeBlockHeader(bondedWire);
check(bondedWire.length === 3997 && bondedWire[575] === 7 &&
  decodedWide.work === wide.work && decodedWide.nonce === wide.nonce &&
  decodedWide.itemCount === wide.itemCount && decodedWide.packageBytes === max &&
  b4a.equals(decodedWide.scoreAuth, scoreAuth), 'fixed MiningProof and full-width header fields');
for (const bad of [{ ...header, itemCount: 3088n }, { ...header, txCount: 65537 }, { ...header, packageBytes: 0n }, { ...header, bond: 1n },
  { ...bonded, itemCount: 1n }, { ...bonded, itemCount: 0n }, { ...bonded, bond: 0n },
  { ...bonded, scoreAuth: null }, { ...bonded, scoreAuth: b4a.alloc(3405) },
  { ...bonded, scoreAuth: changed(scoreAuth, 32, 1) }]) {
  rejects(() => encodeBlockHeader(bad), 'v6 header structural limits');
}
const unbonded = { ...header, itemCount: 1544n };
check(decodeBlockHeader(encodeBlockHeader(unbonded)).itemCount === 1544n, 'unbonded improving header');

const expected = b4a.alloc(32, 26);
const commitmentBytes = traceBytes.get('Commitment');
const commitment = decodeCommitment(commitmentBytes);
const predicted = encodeCommitment({ ...commitment, expected });
check(b4a.equals(decodeCommitment(predicted).expected, expected) && predicted.length === commitmentBytes.length + 32 &&
  predicted[219] === 1 && b4a.equals(predicted.subarray(220, 252), expected), 'commitment expected model option');
rejects(() => decodeCommitment(changed(predicted, 219, 2)), 'invalid expected model tag');
const invalidTraining = changed(predicted, 219, 2);
const trainingRoute = { network: commitment.network, fork: commitment.fork };
rejects(() => readGossip(`nacre/${commitment.network}/${commitment.fork}/commits`,
  gossip(invalidTraining, 8, undefined, trainingRoute)), 'inline commitment with invalid expected option');
rejects(() => readGossip(channel('blocks'), gossip(b4a.from([6, 0, 0, 0, 0, 0, 0, 0]))),
  'inline empty body with trailing byte');
rejects(() => readGossip(channel('proposals'), gossip(b4a.from([1, 0, 0]), 40)),
  'inline proposal with missing fields');
rejects(() => decodeCommitment(b4a.concat([predicted.subarray(0, 252), expected, predicted.subarray(252)])),
  'duplicate expected hash');

const skippedBody = fs.readFileSync(new URL('./fixtures/skipped-registration.body', import.meta.url));
const skipped = decodeBlockBody(skippedBody);
check(b4a.equals(skipped.registrations[0].declaration, b4a.from([2, ...Array(12).fill(0)])),
  'body retains the candidate with empty change and use lists');
check(b4a.equals(encodeBlockBody(skipped), skippedBody), 'skipped registration body round trip');
const skippedRoute = { network: skipped.registrations[0].network, fork: skipped.registrations[0].fork };
check(b4a.equals(readGossip(`nacre/${skippedRoute.network}/${skippedRoute.fork}/blocks`,
  gossip(skippedBody, 6, undefined, skippedRoute)).inline, skippedBody), 'inline body accepts a skipped registration');
rejects(() => decodeCommitment(skippedBody.subarray(3, -4)), 'standalone commitment requires an eligible declaration');

const rankOneDeclaration = fs.readFileSync(new URL('./fixtures/rank-one-declaration.nbe', import.meta.url));
check(BigInt(decodeDeclaration(rankOneDeclaration).length) === MIN_IMPROVEMENT_DECLARATION_BYTES,
  'minimum improvement estimate matches a rank-one declaration');

const controlBody = encodeBlockBody({ ...skipped, registrations: [commitment] });
for (const units of [2 ** 29, 2 ** 30, 2 ** 40, 1n << 64n]) {
  const profile = { registrationUnits: units };
  const bodyOptions = { registrationLimits: () => profile };
  const decoded = decodeBlockBody(controlBody, bodyOptions);
  check(b4a.equals(encodeBlockBody(decoded, bodyOptions), controlBody), 'wide registration profile in body');
  check(b4a.equals(encodeCommitment(decodeCommitment(commitmentBytes, profile), profile), commitmentBytes),
    'wide registration profile in commitment');
  check(b4a.equals(decodeDeclaration(rankOneDeclaration, profile), rankOneDeclaration),
    'wide registration profile in declaration');
}

const readUses = 127000;
const scaledCount = readUses + 65537;
const scaledDeclaration = b4a.alloc(15 + scaledCount * 47);
scaledDeclaration.set([2, 0]);
scaledDeclaration.set([(scaledCount & 127) | 128, ((scaledCount >> 7) & 127) | 128, scaledCount >> 14], 12);
const declarationView = new DataView(scaledDeclaration.buffer, scaledDeclaration.byteOffset, scaledDeclaration.length);
for (let index = 0, offset = 15; index < scaledCount; index++, offset += 47) {
  scaledDeclaration[offset] = index >= readUses ? 1 : 0;
  declarationView.setUint32(offset + 1, index);
  scaledDeclaration[offset + 9] = 1;
  scaledDeclaration[offset + 14] = 3;
  for (const hi of [19, 27, 35]) declarationView.setUint32(offset + hi, 1, true);
}
rejects(() => decodeDeclaration(scaledDeclaration), 'declaration one-unit count limit');
check(b4a.equals(decodeDeclaration(scaledDeclaration, { registrationUnits: 2 }), scaledDeclaration),
  'declaration scaled count');
const scaledCommitment = { ...commitment, declaration: scaledDeclaration };
const registrationLimits = { registrationUnits: 2 };
const scaledWire = encodeCommitment(scaledCommitment, registrationLimits);
rejects(() => decodeCommitment(scaledWire), 'commitment one-unit count limit');
check(b4a.equals(decodeCommitment(scaledWire, registrationLimits).declaration, scaledDeclaration),
  'nested scaled declaration');
const scaledBody = { registrations: [scaledCommitment], transactions: [], transition: null, improvement: null, items: [] };
const scaledBodyOptions = { maxBytes: scaledWire.length + 32, registrationLimits: start => {
  check(start === commitment.start, 'registration limit start');
  return registrationLimits;
} };
const scaledBodyWire = encodeBlockBody(scaledBody, scaledBodyOptions);
check(b4a.equals(decodeBlockBody(scaledBodyWire, scaledBodyOptions).registrations[0].declaration, scaledDeclaration),
  'body uses frozen registration limits');

for (const count of [65537, 131073]) {
  const declaration = b4a.alloc(15 + count * 27);
  declaration.set([2, 0]);
  declaration.set([(count & 127) | 128, ((count >> 7) & 127) | 128, count >> 14], 12);
  const fields = new DataView(declaration.buffer, declaration.byteOffset, declaration.byteLength);
  for (let index = 0, offset = 15; index < count; index++, offset += 27) {
    declaration[offset] = 1;
    fields.setUint32(offset + 1, index);
    declaration[offset + 10] = 1;
    fields.setUint32(offset + 15, 1, true);
  }
  const bytes = encodeBlockBody({ ...skipped, registrations: [{ ...skipped.registrations[0], declaration }] });
  check(b4a.equals(readGossip(`nacre/${skippedRoute.network}/${skippedRoute.fork}/blocks`,
    gossip(bytes, 6, undefined, skippedRoute)).inline, bytes), 'inline body with ' + count + ' writes');
  if (count > 131072) {
    rejects(() => decodeBlockBody(bytes, { registrationLimits: () => ({ registrationUnits: 1 }) }),
      'body respects a supplied start Uses limit');
  }
}

const targetHeader = headerInputs.get(hex(h('block-body', traceBytes.get('BlockBody'))));
check(targetHeader?.packageBytes === BigInt(traceBytes.get('BlockBody').length), 'registration package byte length');

function rejectStaged(bytes, kind, tag, name) {
  // Give the malformed bytes their own correct digest and size in Inv.
  const packet = gossip(null, kind, BigInt(bytes.length));
  packet.set(h(tag, bytes), 13);
  packet[53] = 1;
  const count = [];
  for (let length = bytes.length; ; length = Math.floor(length / 128)) {
    count.push(length < 128 ? length : (length % 128) | 128);
    if (length < 128) break;
  }
  const payload = b4a.concat([packet, b4a.from(count), bytes]);
  rejects(() => gossipId(route, kind, bytes), name + ' digest admission');
  rejects(() => decodeCore(rawFrame(channel('proposals'), 0, 2, payload)), name + ' IPC admission');
}

const formats = traceBytes.get('Formats');
check(definitionIds.size === 16, 'all prepared definition preimages');
for (const { file, definition } of decodeFormats(formats).catalog) {
  check(hex(definition) === definitionIds.get(file), 'prepared catalog definition ' + file);
}
const previousFormats = b4a.from(formats);
for (let file = 0; file < 16; file++) {
  const offset = 4 + file * 35;
  previousFormats[offset]--;
  rejectStaged(changed(formats, offset, previousFormats[offset]), 42, 'formats', 'old format selector ' + file);
}
rejectStaged(previousFormats, 42, 'formats', 'previous catalog');
rejectStaged(changed(formats, 2, 15), 42, 'formats', 'short catalog');

const reward = traceBytes.get('RewardTable');
check(reward.length === 54118 &&
  hex(gossipId(route, 33, reward)) === '69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a',
  'immutable RewardTable');
for (const [offset, value, name] of [[0, 1, 'old reward version'], [2, 1, 'old reward formula'],
  [109, reward[109] ^ 1, 'altered reward rate'], [reward.length - 1, 1, 'altered reward check']]) {
  rejectStaged(changed(reward, offset, value), 33, 'reward-table', name);
}

const tiny = traceBytes.get('ParameterTable');
const defaults = b4a.from(fs.readFileSync(new URL('../../spec/parameters-v1.hex', import.meta.url), 'utf8').replace(/\s/g, ''), 'hex');
rejectStaged(defaults, 32, 'parameters', 'historical parameter fixture');
check(tiny.length === 12084 && hex(gossipId(route, 32, tiny)) ===
  '4127c1db83e2135c6b1744f766061f4a497fd09b4eaef9fc98107f8b17f03fe7', 'prepared parameter fixture');
const tinyRows = decodeParameterTable(tiny);
check(tinyRows.length === 176, 'prepared parameter row count');
let rowOffset = 4;
const paramOffsets = new Map();
for (const { name, unit } of tinyRows) {
  paramOffsets.set(name, rowOffset + 2 + name.length);
  rowOffset += 51 + name.length + unit.length;
}
const updatedRows = tinyRows.map(row => row.name === 'InitialWork' ? { ...row, value: 9n } : row);
const custom = encodeParameterTable(updatedRows);
check(!b4a.equals(custom, tiny) && b4a.equals(readGossip(channel('proposals'), gossip(custom, 32)).inline, custom),
  'valid nondefault parameter change');
for (const [offset, value, name] of [
  [0, 2, 'unknown parameter version'], [2, 158, 'previous row count'], [6, 90, 'unknown key'],
  [paramOffsets.get('Axes'), 4, 'fixed value'], [paramOffsets.get('Axes') + 16, 2, 'altered bound'],
  [paramOffsets.get('Axes') + 49, 90, 'altered unit'], [paramOffsets.get('Median'), 4, '06 joint constraint'],
  [paramOffsets.get('FeeTarget'), tiny[paramOffsets.get('FeeTarget')] ^ 1, '07 joint constraint'],
]) rejectStaged(changed(tiny, offset, value), 32, 'parameters', name);
const shortText = b4a.from(tiny);
shortText.fill(0, paramOffsets.get('TextBytes'), paramOffsets.get('TextBytes') + 16);
shortText[paramOffsets.get('TextBytes')] = 3;
rejectStaged(shortText, 32, 'parameters', 'minimum improvement capacity');
const firstRowEnd = 4 + 51 + tinyRows[0].name.length + tinyRows[0].unit.length;
const secondRowEnd = firstRowEnd + 51 + tinyRows[1].name.length + tinyRows[1].unit.length;
const swappedRows = b4a.concat([tiny.subarray(0, 4), tiny.subarray(firstRowEnd, secondRowEnd),
  tiny.subarray(4, firstRowEnd), tiny.subarray(secondRowEnd)]);
rejectStaged(swappedRows, 32, 'parameters', 'noncanonical parameter order');
rejectStaged(b4a.concat([tiny.subarray(0, firstRowEnd), tiny.subarray(4, firstRowEnd),
  tiny.subarray(secondRowEnd)]), 32, 'parameters', 'duplicate parameter key');

// The 193-row founding table: 06 Version (8,8,8), the seventeen founding rows
// with the bound money values, canonical key order. Same ID as the
// Rust founding tiny table.
const foundingRow = (file, name, value, unit) => ({ file, name, value, low: value, high: value, unit });
const foundingAdded = [
  foundingRow(6, 'CoveragePage', 4n, 'entries'), foundingRow(7, 'AuthorVesting', 1n, 'flag'),
  foundingRow(7, 'ReviewBlocks', 2016n, 'blocks'), foundingRow(7, 'VestStep', 4383n, 'blocks'),
  foundingRow(7, 'VestSteps', 6n, 'entries'), foundingRow(7, 'SafetyFundBps', 100n, 'basis-points'),
  foundingRow(7, 'SafetyFinderBps', 2500n, 'basis-points'), foundingRow(7, 'FinderMinimum', 1000000n, 'units'),
  foundingRow(7, 'RepairPayment', 2000000n, 'units'), foundingRow(7, 'AuthorPledge', 4000000n, 'units'),
  foundingRow(7, 'ReporterPrincipal', 1000000n, 'units'), foundingRow(8, 'SafetyCommits', 4n, 'transactions'),
  foundingRow(8, 'SafetyOpens', 1n, 'transactions'), foundingRow(8, 'SafetyLifetime', 32n, 'blocks'),
  foundingRow(10, 'UpgradeBootstrap', 0n, 'blocks'), foundingRow(10, 'UpgradeStreak', 1n, 'windows'),
  foundingRow(14, 'StableMax', 4032n, 'blocks'),
];
const byKey = (a, b) => a.file - b.file || a.name.length - b.name.length || (a.name < b.name ? -1 : 1);
const foundingRows = [
  ...tinyRows.map(row => row.file === 6 && row.name === 'Version' ? { ...row, value: 8n, low: 8n, high: 8n } : row),
  ...foundingAdded,
].sort(byKey);
const founding = encodeParameterTable(foundingRows);
check(founding.length === 13287 && hex(gossipId(route, 32, founding)) ===
  'ab69a64937399236fe78c6fd200367f695c5e7bd59c09a7a1a736574797bdd00', 'founding parameter table');
check(decodeParameterTable(founding).length === 193, 'founding parameter row count');
const foundingChange = (change) => foundingRows.map(row => change(row) ?? row);
for (const [rows, name] of [
  [foundingChange(row => row.name === 'Version' && row.file === 6 ? { ...row, value: 7n, low: 7n, high: 7n } : undefined),
    'founding rows under Version 7'],
  [foundingChange(row => row.name === 'OutcomeEnabled' ? { ...row, value: 1n } : undefined), 'founding answers enabled'],
  [foundingChange(row => row.name === 'AuthorPledge' ? { ...row, low: 1000000n, high: 100000000n } : undefined),
    'ranged money row'],
  [foundingChange(row => row.name === 'AuthorPledge' ? foundingRow(7, 'AuthorPledge', 4000001n, 'units') : undefined),
    'money value above its bound value'],
  [foundingChange(row => row.name === 'AuthorPledge' ? foundingRow(7, 'AuthorPledge', 3999999n, 'units') : undefined),
    'money value below its bound value'],
  [foundingChange(row => row.name === 'RepairPayment' ? foundingRow(7, 'RepairPayment', 3000000n, 'units') : undefined),
    'repair payment other than its bound value'],
  [foundingChange(row => row.name === 'SampleDenominator' ? { ...row, value: 16n } : undefined), 'founding sample'],
  [foundingChange(row => row.name === 'StableMax' ? { ...row, value: 4031n } : undefined), 'fixed founding row'],
  [foundingChange(row => row.name === 'UpgradeStreak' ? foundingRow(10, 'UpgradeStreak', 3n, 'windows') : undefined),
    'upgrade rows from two profiles'],
  [foundingChange(row => row.name === 'UpgradeBootstrap' ? foundingRow(10, 'UpgradeBootstrap', 100n, 'blocks') : undefined),
    'upgrade bootstrap other than its bound values'],
]) rejects(() => encodeParameterTable(rows), name);
// The production founding table binds the bootstrap period and three windows.
const productionUpgrade = foundingChange(row => row.name === 'UpgradeBootstrap'
  ? foundingRow(10, 'UpgradeBootstrap', 52560n, 'blocks')
  : row.name === 'UpgradeStreak' ? foundingRow(10, 'UpgradeStreak', 3n, 'windows') : undefined);
check(decodeParameterTable(encodeParameterTable(productionUpgrade)).length === 193, 'production founding upgrade rows');
// Plain tables with founding rows are no founding table.
const plainWithVesting = [...tinyRows, foundingRow(7, 'AuthorVesting', 1n, 'flag')].sort(byKey);
rejects(() => encodeParameterTable(plainWithVesting), 'plain table with a founding row');
rejectStaged(b4a.concat([founding.subarray(0, 2), b4a.from([0xbe, 0x01]), founding.subarray(4)]), 32, 'parameters',
  'founding table row count');
const missing = foundingRows.filter(row => row.name !== 'CoveragePage');
rejects(() => encodeParameterTable(missing), 'founding table without one row');

// Production and tiny use different staged selectors, with the same relay grammar.
const manifestV2 = b4a.from([2, 0, 0, 0]);
const patchV2 = b4a.from(selectors.find(entry => entry.kind === 19).data, 'hex');
patchV2[0] = 2;
patchV2.set(manifestV2, 166);
const scorerV2 = b4a.from(selectors.find(entry => entry.kind === 36).data, 'hex');
scorerV2.set([2, 0, 2, 0], 66);
const inverseV2 = b4a.alloc(34);
inverseV2[0] = 2;
for (const [kind, family, bytes] of [
  [17, 'proposals', manifestV2], [19, 'releases', patchV2], [36, 'proposals', scorerV2],
  [38, 'proposals', inverseV2],
]) check(b4a.equals(readGossip(channel(family), gossip(bytes, kind)).inline, bytes), 'production selector ' + kind);
rejects(() => gossipId(route, 17, changed(manifestV2, 2, 1)), 'tiny profile under Manifest 2');
rejects(() => gossipId(route, 19, changed(patchV2, 166, 1)), 'old embedded Manifest under Patch 2');
rejects(() => gossipId(route, 36, changed(scorerV2, 68, 1)), 'mixed scorer versions');
rejects(() => gossipId(route, 38, inverseV2.subarray(0, 26)), 'short InverseRoot 2');
rejects(() => gossipId(route, 38, changed(inverseV2, 0, 1)), 'long InverseRoot 1');
for (const [kind, cap] of [[32, 12084n], [33, 54118n], [38, 34n]]) {
  check(readGossip(channel('proposals'), gossip(null, kind, cap)).inline === null, 'inventory at the byte cap for kind ' + kind);
  rejects(() => readGossip(channel('proposals'), gossip(null, kind, cap + 1n)), 'inventory over the byte cap for kind ' + kind);
}

const inv = { network: 4, fork: 0, kind: 70, id: peer, length: 592n };
const find = { type: 'Find', request: max, kind: 70, anchor: peer, key: zero, index: 24703n };
const found = { ...find, type: 'Found', item: inv };
const feed = { type: 'Feed', inv: { ...inv, kind: 19, length: 1048577n }, key: peer, first: max - 1n, count: 2n };
const full = Array.from({ length: 128 }, (_, i) => point(i + 1));
const helloWire = encodeControl(hello, route);
check(hex(helloWire.subarray(0, 5)) === '0100000700', 'Hello v7 payload selector');
rejects(() => decodeControl(changed(helloWire, 3, 6), route), 'old Hello selector');
for (const version of [1, 2, 5, 9]) {
  rejects(() => decodeControl(changed(helloWire, 3, version), route), 'stale Hello ' + version);
}
// Spec 16: a founding domain negotiates nacre-data/8 with Hello 8 first in
// the same envelope. Hello 7 and data/7 stay with earlier networks.
const foundingHello = { ...hello, version: FOUNDING_HELLO_VERSION, kinds: [5, 6, 20, 70, 71, 72] };
const foundingWire = encodeControl(foundingHello, route);
check(hex(foundingWire.subarray(0, 5)) === '0100000800', 'Hello v8 payload selector');
check(b4a.equals(foundingWire.subarray(5), encodeControl({ ...foundingHello, version: 7 }, route).subarray(5)),
  'Hello 8 keeps the Hello 7 fields');
const decodedFounding = decodeControl(foundingWire, route);
check(decodedFounding.version === 8 && helloVersion(decodedFounding) === 8 &&
  helloVersion(decodeControl(helloWire, route)) === 7 && helloVersion(hello) === 7, 'Hello version field');
check(b4a.equals(encodeControl(decodedFounding, route), foundingWire), 'Hello 8 round trip');
check(dataProtocol(foundingHello) === FOUNDING_PROTOCOL && FOUNDING_PROTOCOL === 'nacre-data/8' &&
  dataProtocol(hello) === PROTOCOL && dataProtocol(decodeControl(helloWire, route)) === PROTOCOL, 'data protocol by Hello');
rejects(() => dataProtocol({ ...hello, version: 6 }), 'unknown Hello version protocol');
check(sameDomain(foundingHello, decodedFounding) && !sameDomain(foundingHello, { ...foundingHello, version: 7 }) &&
  !sameDomain(hello, { ...hello, version: 8 }), 'Hello version is part of the domain');
// Kind 73 is disabled on a founding domain, enabled on earlier ones.
rejects(() => encodeControl({ ...foundingHello, kinds: [5, 73] }, route), 'founding bridge kind');
rejects(() => decodeControl(changed(encodeControl({ ...hello, kinds: [5, 73] }, route), 3, 8), route), 'decoded founding bridge kind');
rejects(() => encodeControl({ ...foundingHello, version: 9 }, route), 'Hello 9');
for (let kind = 0; kind < 256; kind++) {
  check(protocolEnabled(8, kind) === (enabled(kind) && kind !== 73), 'founding kind ' + kind);
  check(protocolEnabled(7, kind) === enabled(kind), 'origin kind ' + kind);
}
check(controlKind({ type: 'Inv', inv: { kind: 73 } }) === 73 && controlKind({ type: 'Found', kind: 72 }) === 72 &&
  controlKind(foundingHello) === null && controlKind(locate) === null, 'control kinds');
check(hex(encodeControl(locate, route).subarray(0, 5)) === '0100010200' &&
  hex(encodeControl(page, route).subarray(0, 5)) === '0100020200', 'Locate and Page v2');
check(decodeControl(encodeControl({ ...find, index: max }, route), route).index === max,
  'ItemDispute index is a u64 transport selector');

const offer = { ...route, rules: b4a.alloc(32, 3), before: b4a.alloc(32, 11),
  after: b4a.alloc(32, 12), manifestBytes: 1024n };
const context = { ...offer, maxManifestBytes: 1024n };
const offerWire = encodeProvisionalOffer(offer, context);
check(hex(offerWire) === '01000400000000000000' + '00'.repeat(32) + '03'.repeat(32) +
  '0b'.repeat(32) + '0c'.repeat(32) + '0004000000000000', 'fixed 146-byte Provisional offer');
check(b4a.equals(encodeProvisionalOffer(decodeProvisionalOffer(offerWire, context), context), offerWire),
  'Provisional round trip');
for (const [bad, name] of [
  [offerWire.subarray(0, 145), '145 bytes'], [b4a.concat([offerWire, peer]), 'attached chunk bytes'],
  [changed(offerWire, 0, 2), 'unknown version'], [changed(offerWire, 2, 5), 'wrong network'],
  [changed(offerWire, 6, 1), 'wrong fork'], [changed(offerWire, 10, 1), 'wrong genesis'],
  [changed(offerWire, 42, 4), 'wrong rules'],
  [b4a.concat([offerWire.subarray(0, 74), offer.after, offer.before, offerWire.subarray(138)]), 'exchanged endpoints'],
  [changed(offerWire, 138, 1), 'oversized length'], [changed(offerWire, 139, 0), 'zero length'],
]) rejects(() => decodeProvisionalOffer(bad, context), 'Provisional ' + name);
rejects(() => encodeProvisionalOffer({ ...offer, manifestBytes: 1025n }, context), 'oversized offer on encode');
rejects(() => decodeControl(offerWire, route), 'Provisional on consensus control');
rejects(() => decodeTransfer(offerWire), 'Provisional on consensus data');
rejects(() => readGossip(channel('blocks'), offerWire), 'Provisional on consensus gossip');
const sendHello = encodeCore({ type: 'SendControl', request: 1n, route, peer, packet: hello });
rejects(() => decodeCore(b4a.concat([sendHello.subarray(0, 84), offerWire])), 'Provisional in IPC');

const fullPage = { ...page, common: point(0), entries: full };
const packets = [hello, locate, page, { type: 'Inv', inv }, feed, find, found, { ...found, item: null },
  { ...locate, anchors: full.slice().reverse(), limit: 128 }, fullPage, { ...page, common: null, entries: [], more: false }];
check(encodeControl(fullPage, route).length === 5177, 'maximum Page size');
for (const packet of packets) {
  const bytes = encodeControl(packet, route);
  check(b4a.equals(encodeControl(decodeControl(bytes, route), route), bytes), packet.type);
  for (const [type, request, encode, decode] of [
    ['SendControl', 3n, encodeCore, decodeCore], ['ReceiveControl', 0n, encodeSidecar, decodeSidecar],
  ]) {
    const message = { type, request, route, peer, packet };
    const wire = encode(message);
    check(b4a.equals(encode(decode(wire)), wire), type);
    check(b4a.equals(wire.subarray(84), bytes), type + ' header');
    rejects(() => encode({ ...message, request: request ? 0n : 1n }), type + ' handle');
    for (const bad of [changed(wire, 12, 0), changed(wire, 84, 2), changed(wire, 86, 4), changed(wire, 86, 5),
      changed(wire, 86, 9), changed(wire, 87, bytes[3] === 2 ? 1 : 2), wire.subarray(0, -1), b4a.concat([wire, zero])]) {
      rejects(() => decode(bad), type + ' invalid');
    }
  }
}

for (let kind = 0; kind < 256; kind++) {
  const allowed = kind <= 74 && ![1, 2, 3, 4, 10, 11, 12, 60, 61, 62, 63, 66].includes(kind);
  check(enabled(kind) === allowed, 'kind ' + kind);
  check(accepts(() => encodeControl({ ...hello, kinds: [kind] }, route)) === allowed, 'hello kind ' + kind);
  check(accepts(() => encodeControl({ type: 'Inv', inv: { ...inv, kind, length: validLength(kind) } }, route)) === allowed, 'inv kind ' + kind);
  const valid = [7, 13, 15, 50, 51, 53, 54, 55, 56, 57, 58, 64, 65, 67, 69, 70, 71, 72].includes(kind);
  const selector = { ...find, kind, index: kind === 56 ? 1n : 0n };
  check(accepts(() => encodeControl(selector, route)) === valid, 'selector ' + kind);
  check(accepts(() => encodeControl({ ...selector, key: peer }, route)) ===
    (valid && ![7, 50, 51, 69, 70, 71, 72].includes(kind)), 'selector key ' + kind);
}
for (const [p, offset] of [[hello, 47], [{ type: 'Inv', inv }, 13], [feed, 15], [find, 13], [found, 97]]) {
  rejects(() => decodeControl(changed(encodeControl(p, route), offset, 60), route), 'nested Relay ' + p.type);
}
for (const invalid of [
  { ...hello, kinds: [59, 58] }, { ...hello, kinds: [58, 58] }, { ...hello, kinds: [58, 59, 60] },
  { ...hello, split: zero }, { ...hello, route: { ...route, genesis: peer } },
  { ...locate, anchors: [] }, { ...locate, anchors: [point(2), point(2)] }, { ...locate, anchors: [point(1), point(2)] },
  { ...locate, anchors: [...full, point(129)].reverse() }, { ...locate, limit: 0 }, { ...locate, limit: 129 },
  { ...locate, anchors: [{ index: 0n, id: peer }] }, { ...page, entries: [...full, point(129)] },
  { ...page, entries: [] }, { ...page, common: null }, { ...page, entries: [point(4)] },
  { ...page, common: { index: max, id: peer }, entries: [point(0)] },
  { ...page, common: { index: max - 1n, id: peer }, entries: [{ index: max, id: peer }] },
  { ...feed, count: 0n }, { ...feed, count: 1n }, { ...feed, first: max },
  { ...feed, inv: { ...feed.inv, fork: 1 } },
  { ...find, kind: 56, index: 129n }, { ...find, kind: 56, index: 0n },
  { ...found, item: { ...inv, kind: 13 } }, { ...found, item: { ...inv, length: 131169n } },
]) rejects(() => encodeControl(invalid, route), 'invalid ' + invalid.type);

const split = { ...hello, split: changed(zero, 0, 5), route: { ...route, fork: 5 } };
check(sameDomain(split, decodeControl(encodeControl(split, split.route), split.route)), 'split');
check(!sameDomain(split, { ...split, split: changed(split.split, 31, 5) }), 'full split');
rejects(() => encodeControl({ ...split, split: peer }, split.route), 'bad short fork');
check(matchesReply(locate, page) && matchesReply(find, found), 'remote echoes');
for (const bad of [{ ...page, request: 1n }, { ...page, common: point(3) }, { ...page, entries: full }]) {
  check(!matchesReply(locate, bad), 'bad page echo');
}
for (const bad of [{ ...found, key: peer }, { ...found, anchor: zero }, { ...found, index: 0n }]) {
  check(!matchesReply(find, bad), 'bad found echo');
}
const part = BigInt(PART_BYTES);
const get = { request: 17n, kind: 6, id: peer, offset: 0n, length: PART_BYTES };
const tail = { ...get, offset: part, length: 1 };
const last = { get: tail, total: part + 1n, content: b4a.from([7]) };
const first = { get, total: last.total, content: b4a.alloc(PART_BYTES, 9) };
const claim = { ...get, kind: 70, length: 2648 };
const absent = { get: claim, total: 0n, content: null };
for (const data of [first, last, absent, { get: claim, total: 2648n, content: b4a.alloc(2648) }]) {
  for (const packet of [{ type: 'Get', get: data.get }, { type: 'Data', data }]) {
    const bytes = encodeTransfer(packet);
    check(b4a.equals(encodeTransfer(decodeTransfer(bytes)), bytes), packet.type);
    if (packet.data === first) check(bytes.length === PART_BYTES + 70, 'full Data packet');
    for (const bad of [changed(bytes, 0, 2), changed(bytes, 2, 6), changed(bytes, 3, 2),
      changed(bytes, 13, 60), bytes.subarray(0, -1), b4a.concat([bytes, zero])]) {
      rejects(() => decodeTransfer(bad), 'invalid ' + packet.type);
    }
    rejects(() => decodeControl(bytes, route), 'direct packet via Control');
  }
}
const finalRange = { ...tail, offset: max - part + 1n, length: PART_BYTES - 1 };
check(decodeTransfer(encodeTransfer({ type: 'Get', get: finalRange })).get.offset === finalRange.offset,
  'streaming range ending at u64 max');
for (const query of [{ ...get, offset: 1n }, { ...finalRange, length: PART_BYTES }, { ...get, length: 0 },
  { ...get, length: PART_BYTES + 1 }, { ...claim, length: 131169 }, { ...claim, length: PART_BYTES }, { ...get, kind: 60 }]) {
  rejects(() => encodeTransfer({ type: 'Get', get: query }), 'invalid Get');
}
for (const data of [{ ...absent, total: 1n }, { ...absent, content: b4a.alloc(0) },
  { ...last, total: part }, { ...last, total: part + 2n }, { ...last, content: b4a.alloc(2) },
  { ...last, get: { ...tail, length: 2 } }, { ...first, content: b4a.alloc(PART_BYTES + 1) },
  { get: claim, total: 2649n, content: b4a.alloc(2649) }]) {
  rejects(() => encodeTransfer({ type: 'Data', data }), 'invalid Data');
}
const fetch = { type: 'Fetch', route, request: tail.request, get: tail, peers_hint: Array(16).fill(peer) };
rejects(() => encodeCore({ ...fetch, peers_hint: Array(17).fill(peer) }), 'Fetch peer count');
for (const [message, encode, decode, start] of [
  [fetch, encodeCore, decodeCore, 52],
  [{ type: 'Serve', request: 3n, route, peer, data: last }, encodeCore, decodeCore, 84],
  [{ type: 'ServeRequest', request: 3n, route, peer, get: tail }, encodeSidecar, decodeSidecar, 84],
  [{ type: 'FetchResult', request: tail.request, route, peer, data: last }, encodeSidecar, decodeSidecar, 84],
]) {
  const wire = encode(message);
  check(b4a.equals(encode(decode(wire)), wire), message.type);
  for (const bad of [changed(wire, 4, 0), changed(wire, start, 2), changed(wire, start + 10, 60),
    changed(wire, 12, 0), changed(wire, 2, 1 - wire[2]), wire.subarray(0, -1), b4a.concat([wire, zero])]) {
    rejects(() => decode(bad), 'invalid ' + message.type);
  }
  if (message.type.startsWith('Fetch')) {
    rejects(() => decode(changed(wire, 4, 18)), 'nested request');
    rejects(() => encode({ ...message, request: 18n }), 'nested request');
  }
}
const safetyBlock = b4a.alloc(32, 42);
function safetyDispute(position, index, leaves, historyIds) {
  const w = new Writer();
  w.u16(4);
  w.hash(safetyBlock);
  w.u64(1n);
  w.u64(position);
  w.u8(26);
  w.u32(Number(position - 1544n));
  for (let side = 0; side < 2; side++) {
    w.u64(0n);
    w.varint(0);
  }
  for (const ids of [64, historyIds]) {
    w.varint(ids);
    for (let i = 0; i < ids; i++) w.u32(i);
  }
  w.u16(1);
  w.u64(index);
  w.u64(leaves);
  let siblings = 0;
  while (leaves > 1n) {
    if ((index ^ 1n) < leaves) siblings++;
    index /= 2n;
    leaves = (leaves + 1n) / 2n;
  }
  w.varint(siblings);
  for (let i = 0; i < siblings; i++) w.hash(zero);
  return w.finish();
}
function safetyInventory(kind, bytes) {
  const id = h('transport-object', b4a.concat([b4a.from([1, 0, kind]), bytes]));
  return { ...route, kind, id, length: BigInt(bytes.length) };
}
const pageWriter = new Writer();
pageWriter.u16(3);
for (const id of [safetyBlock, zero, zero, zero]) pageWriter.hash(id);
pageWriter.u64(0n);
pageWriter.u64(1550n);
pageWriter.varint(2);
const safetyPage = b4a.concat([
  pageWriter.finish(), safetyDispute(1550n, 1550n, 3104n, 64), safetyDispute(1551n, 1551n, 3104n, 64),
]);
const safetyFind = { request: 1n, kind: 72, key: zero, anchor: safetyBlock, index: 1550n };
checkHistoricalCopy(safetyInventory(72, safetyPage), route, route, 8, safetyPage);
checkProofSelector(safetyFind, 8, safetyPage);
rejects(() => checkProofSelector({ ...safetyFind, key: changed(zero, 0, 1) }, 8, safetyPage), 'single row selector');
rejects(() => checkHistoricalCopy(safetyInventory(72, safetyPage), route, route, 7, safetyPage), 'historical page profile');
for (const [historyIds, size] of [[62, 2646], [63, 2650], [64, 2654]]) {
  const wire = safetyDispute(1550n, 0n, max, historyIds);
  check(wire.length === size, 'dispute wire size');
  const inv = safetyInventory(70, wire);
  checkHistoricalCopy(inv, route, route, 8, wire);
  check(b4a.equals(gossipId(route, 70, wire), inv.id), 'dispute ID');
  const receive = () => readGossip(channel('disputes'), gossip(wire, 70));
  if (size <= 2648) check(b4a.equals(receive().inline, wire), 'inline dispute framing');
  else rejects(receive, 'oversize inline dispute');
}

const signedRecords = JSON.parse(fs.readFileSync(new URL('./fixtures/signed-records.json', import.meta.url), 'utf8'));
for (const { kind, family, nbe, id } of signedRecords) {
  const net = { network: 3, fork: 0 };
  const wire = b4a.from(nbe, 'hex');
  check(hex(gossipId(net, kind, wire)) === id, 'signed record ID kind ' + kind);
  const channel = 'nacre/3/0/' + family;
  const payload = gossip(wire, kind, BigInt(wire.length), net);
  check(b4a.equals(readGossip(channel, payload).inline, wire), 'signed record payload kind ' + kind);
  const inv = { ...net, kind, length: BigInt(wire.length), id: b4a.from(id, 'hex') };
  checkHistoricalCopy(inv, { ...route, ...net }, net, 8, wire);
  rejects(() => checkHistoricalCopy(inv, { ...route, ...net }, net, 7, wire), 'historical record profile');
  if (kind === 8) {
    const committed = decodeCommitment(wire, { version: 8 });
    check(b4a.equals(encodeCommitment(committed, { version: 8 }), wire), 'pledged commitment round trip');
    const truncated = wire.subarray(0, -1);
    rejects(() => readGossip(channel, gossip(truncated, kind, BigInt(truncated.length), net)), 'missing pledge bytes');
  }
}

console.log('Single-chain control, data, gossip admission and digest vectors passed');
console.log('Safety proof transport and signed record vectors passed');
