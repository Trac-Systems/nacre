// Spec 11 §4 startup and application NBE. Keep in sync with nacre-p2p/src/message.rs.
import { h, sha256 } from './hash.js';
import b4a from 'b4a';
import { checkHistoricalObject, checkInlineObject, checkProofLocation, checkSafetySelector, decodeFormats, decodeParameterTable, decodeRuleSet, rewardTableId, wireBlockVersion, wireTrainingVersion } from './nbe-objects.js';
import { MAX_BODY, MAX_FRAME, Reader as WireReader, Writer as WireWriter, invalid, view } from './nbe-wire.js';

export { MAX_BODY, MAX_FRAME };

export const VERSION = 1;
export const HANDSHAKE_VERSION = 2;
export const MAX_CHANNEL = 128;
export const MAX_LOG = 4096;
export const MAX_INLINE = 4 * 1024 * 1024;

class Reader extends WireReader {
  channel() {
    const name = this.string(MAX_CHANNEL);
    if (!validChannel(name)) throw invalid();
    return name;
  }
  route() {
    const route = { network: this.u32(), fork: this.u32(), genesis: this.fixed(32) };
    if (!route.network) throw invalid();
    return route;
  }
  control(_, message) {
    return decodeControl(this.fixed(this.bytes.length - this.offset), message.route);
  }
  gossip(_, message) {
    const bytes = this.fixed(this.bytes.length - this.offset);
    readGossip(message.channel, bytes);
    return bytes;
  }
  get() {
    if (this.u16() !== VERSION) throw invalid();
    const get = { request: this.u64(), kind: this.u8(), id: this.fixed(32), offset: this.u64(), length: this.u32() };
    checkGet(get);
    return get;
  }
  data() {
    const data = { get: this.get(), total: this.u64(), content: this.bool() ? this.blob(PART_BYTES) : null };
    checkData(data);
    return data;
  }
  keys(limit = 128) {
    const count = this.varint();
    if (count > BigInt(limit) || count * 32n > BigInt(this.bytes.length - this.offset)) throw invalid();
    return Array.from({ length: Number(count) }, () => this.fixed(32));
  }
}

class Writer extends WireWriter {
  channel(name) {
    if (!validChannel(name)) throw invalid();
    this.string(name, MAX_CHANNEL);
  }
  route(route) {
    if (!route.network) throw invalid();
    this.u32(route.network);
    this.u32(route.fork);
    this.fixed(route.genesis, 32);
  }
  control(packet, _, message) {
    const bytes = encodeControl(packet, message.route);
    this.fixed(bytes, bytes.length);
  }
  gossip(bytes, _, message) {
    readGossip(message.channel, bytes);
    this.fixed(bytes, bytes.length);
  }
  get(get) {
    checkGet(get);
    this.u16(VERSION);
    this.u64(get.request);
    this.u8(get.kind);
    this.fixed(get.id, 32);
    this.u64(get.offset);
    this.u32(get.length);
  }
  data(data) {
    checkData(data);
    this.get(data.get);
    this.u64(data.total);
    this.bool(data.content !== null);
    if (data.content !== null) this.blob(data.content, PART_BYTES);
  }
  keys(value, limit = 128) {
    if (!Array.isArray(value) || value.length > limit) throw invalid();
    this.varint(value.length);
    for (const key of value) this.fixed(key, 32);
  }
}

const thresholds = new Map([
  ['blocks', MAX_INLINE], ['commits', 8192], ['reveals', 16384], ['txs', 65536],
  ['proposals', 1048576], ['disputes', 2648], ['releases', 65536], ['headers', 0],
  // Names in §3, disabled until the separate §5/§7 gates pass.
  ['providers', null], ['relays', null],
]);

function decimal(value) {
  return value.length > 0 && value.length <= 10 && !/[^0-9]/.test(value) &&
    (value.length === 1 || value[0] !== '0') && Number(value) <= 0xffffffff;
}

export function parseChannel(name) {
  if (typeof name !== 'string' || name.length > MAX_CHANNEL) return null;
  const parts = name.split('/');
  if (parts.length !== 4) return null;
  const [prefix, network, fork, family] = parts;
  if (prefix !== 'nacre' || !decimal(network) || network === '0' || !decimal(fork) || !thresholds.has(family)) return null;
  return { network: Number(network), fork: Number(fork), family, limit: thresholds.get(family) };
}

export function validChannel(name) {
  return parseChannel(name)?.limit != null;
}

export function enabled(kind) {
  return Number.isInteger(kind) && (kind === 0 || kind >= 5 && kind <= 9 || kind >= 13 && kind <= 59 ||
    kind === 64 || kind === 65 || kind >= 67 && kind <= 74);
}

// Spec 11 §2.2: a pending signed item, announced by inventory and fetched
// by Get. The core checks it against its checked branch. Never gossip.
export const PENDING_KIND = 74;

const MAX_U64 = 0xffffffffffffffffn;
const LIST_PROOF_BYTES = 19 + 64 * 32;
const LEDGER_PROOF_BYTES = 2 + 32 + 1 + 3 + 1048576 + 2 + 256 * 32 + 65;
const TX_PROOF_BYTES = 34 + 196608 + 2 * LIST_PROOF_BYTES;
const RECEIPT_BYTES = 79 + 32 * 290;
// Minimum framing for a nonempty part and for a v2 single-row response.
const MIN_PART_PROOF_BYTES = 34n + 1n + 7n + 19n;
const MIN_COMPARISON_PROOF_BYTES = 147n + 34n + 49n + 19n + 4n * 32n;
const MIN_PREPARED_COMPARISON_BYTES = 132n + 1544n * (34n + 19n) + 54856n + 16936n * 32n;
const BASE_DRAW_BYTES = 112780;
const FOUNDING_DRAW_BYTES = 112783n;
const PREPARED_PARAMETER_BYTES = 11934n;
const FOUNDING_PARAMETER_BYTES = 13137n;
const MIN_POOL_PREFIX_BYTES = 5 + 1 + 7 * (1 + 4 + 1 + 32) + 32;
const MAX_DRAW_FAMILIES = Math.floor((1048576 - MIN_POOL_PREFIX_BYTES - 18 - 3) / 12);
// Complete logical objects. Never allocate from an inventory length.
const limits = {
  0: 274, 5: 3997, 6: MAX_U64, 7: 32772, 8: MAX_U64, 9: 262144,
  13: 196608, 14: 196608, 15: 196608, 16: 262149, 17: MAX_U64, 18: 82, 19: MAX_U64,
  20: MAX_U64, 21: MAX_U64, 22: 16483, 23: 131, 24: 16777222, 25: 16384, 26: 16777216, 27: 1048576,
  28: 65541, 29: 1048576, 30: 1048576, 31: BASE_DRAW_BYTES + 6 + 3 + MAX_DRAW_FAMILIES, 32: FOUNDING_PARAMETER_BYTES, 33: 54118, 34: 123,
  35: 20217442, 36: 70, 37: 218, 38: 34, 39: 8388608, 40: 2323, 41: 323, 42: 565,
  43: 1048576, 44: 1048576, 45: 179, 46: 1048576, 47: 1048576, 50: 285, 51: 1048576,
  48: 3011, 49: 148, 52: MAX_U64, 53: LEDGER_PROOF_BYTES, 54: 165 + LEDGER_PROOF_BYTES,
  55: 2 + TX_PROOF_BYTES + RECEIPT_BYTES + LIST_PROOF_BYTES, 56: 36 + 128 * 3997, 57: RECEIPT_BYTES,
  58: 463 + 2 + 1 + 7856 + 64, 59: 1274 + 3 + 131072, 64: 196608, 65: 43,
  67: TX_PROOF_BYTES, 68: 2 ** 44, 69: 44 + 128 * (45 + LIST_PROOF_BYTES),
  70: 131168, 71: 1050680, 72: 4194304, 73: 100, 74: 4194304,
};

const objectLimit = kind => BigInt(limits[kind] ?? 1073741824);
const exactLengthKinds = new Set([0, 18, 23, 33, 34, 36, 37, 50, 65, 73]);
function possibleLength(kind, length) {
  const cap = objectLimit(kind);
  if (!enabled(kind) || length <= 0n || length > cap) return false;
  if (exactLengthKinds.has(kind)) return length === cap;
  switch (kind) {
    case 5: return length === 591n || length === 3997n;
    case 31: {
      if (length === BigInt(BASE_DRAW_BYTES) || length === FOUNDING_DRAW_BYTES) return true;
      const countAndLevels = Number(length) - BASE_DRAW_BYTES - 6; // Plan version and scale
      return [1, 2, 3].some(width => {
        const count = countAndLevels - width;
        const minimum = Math.max(32, 2 ** (7 * (width - 1)));
        const maximum = Math.min(MAX_DRAW_FAMILIES, 2 ** (7 * width) - 1);
        return count >= minimum && count <= maximum;
      });
    }
    case 32: return length === PREPARED_PARAMETER_BYTES || length === FOUNDING_PARAMETER_BYTES;
    case 16: return [1n, 2n, 3n].some(count => {
      const raw = length - 2n - count;
      return raw >= 4n && raw <= 262144n && raw % 4n === 0n &&
        (raw < 128n ? 1n : raw < 16384n ? 2n : 3n) === count;
    });
    case 35: return length === 761n || length === 10950n || length === 20217442n;
    case 38: return length === 26n || length === 34n;
    case 41: return length === 291n || length === 323n;
    case 49: return length === 116n || length === 148n;
    case 71: return length >= MIN_PART_PROOF_BYTES;
    case 72: return length >= MIN_COMPARISON_PROOF_BYTES;
    default: return true;
  }
}

function familyFor(kind) {
  if (kind === 5 || kind === 6) return 'blocks';
  if (kind === 8) return 'commits';
  if (kind === 9) return 'reveals';
  if (kind === 13) return 'txs';
  if (kind === 70) return 'disputes';
  if ([18, 19, 50, 52].includes(kind)) return 'releases';
  if (kind === 16 || kind === 17 || kind >= 24 && kind <= 30 ||
      kind >= 32 && kind <= 38 || kind >= 40 && kind <= 47 || kind === 73) return 'proposals';
  return null;
}

function checkInv(inv) {
  if (!inv.network || !possibleLength(inv.kind, inv.length)) throw invalid();
}

function readInv(r) {
  if (r.u16() !== VERSION) throw invalid();
  const inv = { network: r.u32(), fork: r.u32(), kind: r.u8(), id: r.fixed(32), length: r.u64() };
  checkInv(inv);
  return inv;
}

function writeInv(w, inv) {
  checkInv(inv);
  w.u16(VERSION);
  w.u32(inv.network);
  w.u32(inv.fork);
  w.u8(inv.kind);
  w.fixed(inv.id, 32);
  w.u64(inv.length);
}

const tags = {
  5: 'block-header', 6: 'block-body', 8: 'commit', 9: 'reveal',
  17: 'manifest', 18: 'release', 19: 'patch', 24: 'exam-blob', 25: 'exam-source',
  26: 'exam-document', 27: 'exam-problem', 28: 'exam-shard', 29: 'exam-suites', 30: 'exam-pool',
  34: 'tokenizer', 36: 'scorer', 37: 'coefficients',
  38: 'inverse-root', 40: 'proposal', 43: 'upgrade-spec',
  44: 'format-definition', 45: 'migration', 46: 'migration-transform', 47: 'retirement',
  50: 'snapshot-index', 52: 'export-index', 73: 'exam-bridge',
};

// The predecessor's fixed wire selectors (10 §2.1). Owners verify the
// referenced catalog, staging predicates and object semantics.
function stagingSelectors(kind, format, r) {
  switch (kind) {
    case 27: {
      r.fixed(32);
      const count = r.varint();
      if (!count || count > 4096n) throw invalid();
      r.fixed(Number(count) * 32);
      if (r.u8() > 24) throw invalid();
      break;
    }
    case 28:
      if (r.u8() > 24) throw invalid();
      break;
    case 29:
    case 30: {
      const pool = kind === 30;
      if (pool && (r.u8() !== 0 || r.u16() !== format - 2)) throw invalid();
      if (r.varint() !== (pool ? 7n : 18n)) throw invalid();
      for (let i = pool ? 0 : 7; i < (pool ? 7 : 25); i++) {
        if (r.u8() !== i) throw invalid();
        r.u32();
        const shards = r.varint();
        if (!shards || shards > 1024n) throw invalid();
        r.fixed(Number(shards) * 32);
      }
      if (pool) r.fixed(32);
      if (pool && format === 3) checkPoolRegistry(r);
      if (pool && format === 4) checkSafetySelector(r);
      r.finish();
      break;
    }
    case 34:
      if (r.u8() !== 0) throw invalid();
      r.fixed(120);
      r.finish();
      break;
    case 36: {
      r.fixed(64);
      const arithmetic = r.u16();
      if ((arithmetic !== 1 && arithmetic !== 2) || r.u16() !== arithmetic) throw invalid();
      r.finish();
      break;
    }
    case 40:
      if (r.u8() > 2) throw invalid();
      break;
    case 45:
      r.fixed(5 * 32 + 2 * 8);
      if (r.u8() !== 0) throw invalid();
      r.finish();
      break;
  }
}

function checkPoolRegistry(r) {
  if (r.u16() !== 2) throw invalid();
  for (const factor of [1, 2, 4, 8, 16, 32, 64, 126]) {
    if (r.u16() !== factor) throw invalid();
  }
  const count = r.varint();
  if (count < 32n || count * 12n !== BigInt(r.bytes.length - r.offset)) throw invalid();
  let previous = -1n;
  let enabled = false;
  for (let index = 0n; index < count; index++) {
    const id = r.u64();
    if (id <= previous || index < 32n && id !== index || r.u16() === 0 || r.u8() > 1) throw invalid();
    const share = r.bool();
    enabled ||= share;
    previous = id;
  }
  if (!enabled) throw invalid();
}

function checkManifestProfile(r, format) {
  const profile = r.u8();
  if (r.u8() !== 0 || !(format === 1 && profile === 1 || format === 2 && profile === 0)) throw invalid();
}

// Check public framing, the frozen staging selectors and table admission.
export function gossipId(net, kind, bytes, protocolVersion) {
  if (!net.network || !familyFor(kind) || !b4a.isBuffer(bytes) || !bytes.length) throw invalid();
  const founding = protocolVersion === undefined ? undefined : protocolVersion === FOUNDING_HELLO_VERSION;
  switch (kind) {
    case 32:
      decodeParameterTable(bytes);
      return h('parameters', bytes);
    case 33:
      return rewardTableId(bytes);
    case 41:
      decodeRuleSet(bytes);
      return h('rules', bytes);
    case 42:
      decodeFormats(bytes, founding);
      return h('formats', bytes);
  }
  if (kind === 35) return sha256(bytes);
  const r = new Reader(bytes);
  let format = VERSION;
  if ([43, 44, 46, 47].includes(kind)) {
    if (!b4a.equals(b4a.from(b4a.toString(bytes, 'utf8')), bytes)) throw invalid();
  } else if (kind === 30) {
    format = r.u16();
    if (format < 2 || format > 4 || (founding !== undefined && founding !== (format === 4)) ||
        !possibleLength(kind, BigInt(bytes.length))) throw invalid();
  } else if (kind === 17 || kind === 19 || kind === 38) {
    format = r.u16();
    if (format !== 1 && format !== 2) throw invalid();
  } else if (kind === 13 || kind === 70) {
    format = r.u16();
    const prepared = kind === 13 ? 1 : 2;
    const latest = kind === 13 ? 3 : 4;
    if (format < prepared || format > latest) throw invalid();
    if (kind === 70 && format === 4 && bytes.length > 2654) throw invalid();
  } else {
    const expected = [5, 6].includes(kind) ? wireBlockVersion(bytes) :
      [8, 9].includes(kind) ? wireTrainingVersion(bytes) :
      [27, 28, 29, 50].includes(kind) ? 2 : VERSION;
    if (r.u16() !== expected) throw invalid();
  }
  if (kind === 13 && r.u16() !== format || kind === 52 && r.u16() !== VERSION) throw invalid();
  if ([5, 8, 9, 13, 18, 50, 52].includes(kind)) {
    const network = r.u32();
    const fork = r.u32();
    if (network !== net.network || fork !== net.fork) throw invalid();
  }
  switch (kind) {
    case 5: case 70:
      r.fixed(32); // genesis or dispute target
      break;
    case 17:
      checkManifestProfile(r, format);
      break;
    case 18:
      if (bytes.length !== 82) throw invalid();
      break;
    case 19:
      // The source may be on another fork of the same network (02).
      if (r.u16() !== VERSION || r.u32() !== net.network) throw invalid();
      r.fixed(4 + 72);
      if (r.u16() !== VERSION || r.u32() !== net.network || r.u32() !== net.fork) throw invalid();
      r.fixed(72);
      if (r.u16() !== format) throw invalid();
      checkManifestProfile(r, format);
      break;
    case 38:
      if (bytes.length !== (format === 1 ? 26 : 34)) throw invalid();
      break;
    case 50:
      r.fixed(8 + 32);
      if (r.u16() !== 2 || bytes.length !== 285) throw invalid();
      break;
    case 52:
      r.fixed(72);
      if (r.u8() !== 0 || !['1', '2'].includes(r.string(128)) || r.varint() !== 0n) throw invalid();
      break;
    case 73:
      r.fixed(96);
      if (r.u8() !== 1 || r.u8() !== 1) throw invalid();
      r.finish();
      break;
    default: stagingSelectors(kind, format, r);
  }
  if (kind === 13 || kind === 70) return transportId(kind, bytes);
  if (kind === 16) {
    const raw = r.blob(262144);
    r.finish();
    if (raw.length % 4 || raw.every(b => b === 0)) throw invalid();
    return h('chunk', raw);
  }
  return h(tags[kind], bytes);
}

function transportId(kind, bytes) {
  return h('transport-object', b4a.concat([b4a.from([VERSION, 0, kind]), bytes]));
}

// The caller supplies the original policy and network from checked history.
// The object owner still validates the commitment and any proof path.
export function checkHistoricalCopy(inv, route, original, version, bytes, drawContext) {
  checkHistoricalLength(inv, version);
  if (!route.network || !sameNet(inv, route) || original.network !== route.network ||
      !b4a.isBuffer(bytes) || BigInt(bytes.length) !== inv.length) throw invalid();
  const { kind } = inv;
  const tag = kind === 14 ? 'tx' : kind === 31 ? 'exam-items' : tags[kind];
  const id = [13, 55, 56, 67, 70, 71, 72].includes(kind) ? transportId(kind, bytes) :
    [5, 6, 8, 9, 14, 31].includes(kind) ? h(tag, bytes) : null;
  if (id === null || !b4a.equals(id, inv.id)) throw invalid();
  checkHistoricalObject(kind, bytes, route.genesis, original, version, drawContext);
}

export function checkHistoricalLength(inv, version) {
  checkInv(inv);
  if (version !== 6 && version !== 7 && version !== 8) throw invalid();
  if (inv.kind === 31) {
    const drawVersion = inv.length === BigInt(BASE_DRAW_BYTES) ? 6 :
      inv.length === FOUNDING_DRAW_BYTES ? 8 : 7;
    if (version !== drawVersion) throw invalid();
  }
  if (version === 6 && (inv.kind === 70 && inv.length > 2648n ||
      inv.kind === 72 && inv.length < MIN_PREPARED_COMPARISON_BYTES)) throw invalid();
  if (version === 8 && (inv.kind === 70 && inv.length > 2654n ||
      inv.kind === 72 && inv.length > 147n + 31n * 2654n)) throw invalid();
}

export function readGossip(channel, bytes, admit, genesis, protocolVersion) {
  const branch = parseChannel(channel);
  if (branch?.limit == null) throw invalid();
  const r = new Reader(bytes);
  if (r.u16() !== VERSION) throw invalid();
  const inv = readInv(r);
  if (!sameNet(inv, branch) || !(familyFor(inv.kind) === branch.family ||
      branch.family === 'headers' && inv.kind === 5)) throw invalid();
  const inline = r.bool() ? r.blob(branch.limit) : null;
  r.finish();
  // Of the branch gossip objects, only BlockHeader repeats genesis after
  // v6 and Net. Check it when the selected Hello is available.
  if (inline && inv.kind === 5 && genesis && !b4a.equals(inline.subarray(10, 42), genesis)) throw invalid();
  if (admit && !admit(inv)) throw invalid();
  if (inline) checkInlineObject(inv.kind, inline);
  if (inline && (BigInt(inline.length) !== inv.length ||
      !b4a.equals(inv.id, gossipId(inv, inv.kind, inline, protocolVersion)))) throw invalid();
  return { inv, inline };
}

// If the signed Intercom envelope would overflow, keep the full Inv and
// replace the entire option by None. Never truncate the object.
export function networkGossip(channel, bytes, budget, genesis, protocolVersion) {
  const { inv } = readGossip(channel, bytes, null, genesis, protocolVersion);
  if (bytes.length <= budget) return bytes;
  const w = new Writer();
  w.u16(VERSION);
  writeInv(w, inv);
  w.bool(false);
  if (w.length > budget) throw invalid();
  return w.finish();
}

// Spec 11 §2. Packet versions are independent of the control and IPC
// envelopes. Get/Data have dedicated IPC paths and cannot use Control.
export const PROTOCOL = 'nacre-data/7';
// Spec 16: a founding network negotiates only nacre-data/8 with Hello 8
// first in the same packet envelope. Earlier networks keep data/7 and
// Hello 7. The core selects the version from checked history.
export const FOUNDING_PROTOCOL = 'nacre-data/8';
export const HELLO_VERSION = 7;
export const FOUNDING_HELLO_VERSION = 8;
const controlVersions = [HELLO_VERSION, 2, 2, null, null, null, VERSION, VERSION, VERSION];
const controls = ['Hello', 'Locate', 'Page', 'Inv', null, null, 'Feed', 'Find', 'Found'];
const sameNet = (a, b) => a.network === b.network && a.fork === b.fork;
export const sameRoute = (a, b) => sameNet(a, b) && b4a.equals(a.genesis, b.genesis);
// A Hello built without an explicit version is the origin Hello 7.
export const helloVersion = hello => hello.version ?? HELLO_VERSION;
export const sameDomain = (a, b) => helloVersion(a) === helloVersion(b) && sameRoute(a.route, b.route) &&
  (a.split === null ? b.split === null : b.split !== null && b4a.equals(a.split, b.split));

// The Protomux protocol name of a configured domain's data channel.
export function dataProtocol(hello) {
  const version = helloVersion(hello);
  if (version === FOUNDING_HELLO_VERSION) return FOUNDING_PROTOCOL;
  if (version === HELLO_VERSION) return PROTOCOL;
  throw invalid();
}

// Founding transport kinds: no instance transfer, answer registry, Plan or
// bridge, so kind 73 stays disabled with the reserved kinds.
export function protocolEnabled(version, kind) {
  return enabled(kind) && (version !== FOUNDING_HELLO_VERSION || kind !== 73);
}

// The transport kind a control packet names, or null for Hello, Locate
// and Page. A founding context refuses any disabled kind before use.
export function controlKind(packet) {
  if (packet.type === 'Inv' || packet.type === 'Feed') return packet.inv.kind;
  if (packet.type === 'Find' || packet.type === 'Found') return packet.kind;
  return null;
}

export function topic(route) {
  const w = new Writer();
  w.route(route);
  return h('swarm-topic', w.finish());
}

function readPoint(r) { return { index: r.u64(), id: r.fixed(32) }; }
function writePoint(w, p) { w.u64(p.index); w.fixed(p.id, 32); }
function readPoints(r) {
  const count = r.varint();
  if (count > 128n || count * 40n > BigInt(r.bytes.length - r.offset)) throw invalid();
  return Array.from({ length: Number(count) }, () => readPoint(r));
}
function writePoints(w, points) {
  if (!Array.isArray(points) || points.length > 128) throw invalid();
  w.varint(points.length);
  for (const p of points) writePoint(w, p);
}

function singleRow(key) {
  return key[0] === 1 && key.subarray(1).every(b => b === 0);
}

function checkFind(p) {
  if (!b4a.isBuffer(p.anchor) || p.anchor.length !== 32 || !b4a.isBuffer(p.key) || p.key.length !== 32 ||
      typeof p.index !== 'bigint' || p.index < 0n || p.index > MAX_U64) return false;
  const zero = p.key.every(b => b === 0);
  switch (p.kind) {
    case 7: case 50: return zero && p.index === 0n;
    case 13: case 15: case 53: case 54: case 55: case 57: case 58: case 64: case 65: case 67:
      return p.index === 0n;
    case 51: case 69: case 70: case 71: return zero;
    case 72: return zero || singleRow(p.key);
    case 56: return p.index >= 1n && p.index <= 128n;
    default: return false;
  }
}

export function checkHistoricalSelector(query, version) {
  if (!checkFind(query) || version !== 6 && version !== 7 && version !== 8 ||
      query.kind === 72 && singleRow(query.key) && version === 6) throw invalid();
}

export function checkProofSelector(query, version, bytes) {
  checkHistoricalSelector(query, version);
  checkProofLocation(query, version, bytes);
}

function checkControl(p, route) {
  const pointOk = point => point.index !== 0n || b4a.equals(point.id, route.genesis);
  switch (p.type) {
    case 'Hello': {
      const version = helloVersion(p);
      if (version !== HELLO_VERSION && version !== FOUNDING_HELLO_VERSION) throw invalid();
      if (!sameRoute(route, p.route) || (p.split === null ? route.fork !== 0 :
          route.fork === 0 || view(p.split).getUint32(0, true) !== route.fork) ||
          p.kinds.some((k, i) => !protocolEnabled(version, k) || i > 0 && p.kinds[i - 1] >= k)) throw invalid();
      break;
    }
    case 'Locate':
      if (!p.anchors.length || p.limit < 1 || p.limit > 128 ||
          p.anchors.some((a, i) => !pointOk(a) || i > 0 && p.anchors[i - 1].index <= a.index)) throw invalid();
      break;
    case 'Page':
      if (p.common === null ? p.entries.length > 0 : !pointOk(p.common)) throw invalid();
      if (p.more && (!p.entries.length || p.entries[p.entries.length - 1].index === MAX_U64)) throw invalid();
      if (p.entries.some((e, i) => e.index !== p.common.index + BigInt(i + 1))) throw invalid();
      break;
    case 'Feed':
      if (p.count !== (p.inv.length + 1048575n) / 1048576n || p.first + p.count - 1n > MAX_U64) throw invalid();
      // fall through
    case 'Inv':
      if (!sameNet(route, p.inv)) throw invalid();
      break;
    case 'Found':
      if (p.item !== null && (p.item.kind !== p.kind || !sameNet(route, p.item))) throw invalid();
      // fall through
    case 'Find':
      if (!checkFind(p)) throw invalid();
      break;
    default: throw invalid();
  }
}

export function matchesReply(query, reply) {
  if (!query || query.request !== reply.request) return false;
  if (query.type === 'Locate' && reply.type === 'Page') {
    return reply.entries.length <= query.limit && (reply.common === null ||
      query.anchors.some(a => a.index === reply.common.index && b4a.equals(a.id, reply.common.id)));
  }
  return query.type === 'Find' && reply.type === 'Found' &&
    query.kind === reply.kind && query.index === reply.index &&
    b4a.equals(query.anchor, reply.anchor) && b4a.equals(query.key, reply.key);
}

export function encodeControl(p, route) {
  const tag = controls.indexOf(p.type);
  if (tag < 0 || !p.type || !route.network) throw invalid();
  const w = new Writer();
  w.u16(VERSION);
  w.u8(tag);
  if (tag !== 3) w.u16(tag === 0 ? helloVersion(p) : controlVersions[tag]);
  switch (p.type) {
    case 'Hello':
      w.route(p.route);
      w.bool(p.split !== null);
      if (p.split !== null) w.fixed(p.split, 32);
      if (!Array.isArray(p.kinds) || p.kinds.length > 128) throw invalid();
      w.varint(p.kinds.length);
      for (const kind of p.kinds) w.u8(kind);
      break;
    case 'Locate':
      w.u64(p.request);
      writePoints(w, p.anchors);
      w.u16(p.limit);
      break;
    case 'Page':
      w.u64(p.request);
      w.bool(p.common !== null);
      if (p.common !== null) writePoint(w, p.common);
      writePoints(w, p.entries);
      w.bool(p.more);
      break;
    case 'Inv': case 'Feed':
      writeInv(w, p.inv);
      if (p.type === 'Feed') {
        w.fixed(p.key, 32);
        w.u64(p.first);
        w.u64(p.count);
      }
      break;
    case 'Find': case 'Found':
      w.u64(p.request);
      w.u8(p.kind);
      w.fixed(p.anchor, 32);
      w.fixed(p.key, 32);
      w.u64(p.index);
      if (p.type === 'Found') {
        w.bool(p.item !== null);
        if (p.item !== null) writeInv(w, p.item);
      }
      break;
  }
  checkControl(p, route);
  return w.finish();
}

export function decodeControl(bytes, route) {
  const r = new Reader(bytes);
  if (r.u16() !== VERSION) throw invalid();
  const tag = r.u8();
  const type = controls[tag];
  if (!type) throw invalid();
  const version = tag === 3 ? null : r.u16();
  if (tag === 0 ? version !== HELLO_VERSION && version !== FOUNDING_HELLO_VERSION :
      tag !== 3 && version !== controlVersions[tag]) throw invalid();
  const packet = { type };
  switch (type) {
    case 'Hello':
      packet.version = version;
      packet.route = r.route();
      packet.split = r.bool() ? r.fixed(32) : null;
      packet.kinds = Array.from(r.blob(128));
      break;
    case 'Locate':
      packet.request = r.u64();
      packet.anchors = readPoints(r);
      packet.limit = r.u16();
      break;
    case 'Page':
      packet.request = r.u64();
      packet.common = r.bool() ? readPoint(r) : null;
      packet.entries = readPoints(r);
      packet.more = r.bool();
      break;
    case 'Inv': case 'Feed':
      packet.inv = readInv(r);
      if (type === 'Feed') {
        packet.key = r.fixed(32);
        packet.first = r.u64();
        packet.count = r.u64();
      }
      break;
    case 'Find': case 'Found':
      packet.request = r.u64();
      packet.kind = r.u8();
      packet.anchor = r.fixed(32);
      packet.key = r.fixed(32);
      packet.index = r.u64();
      if (type === 'Found') packet.item = r.bool() ? readInv(r) : null;
      break;
  }
  r.finish();
  // Only a locally configured Hello can introduce a route.
  if (!route && type === 'Hello') route = packet.route;
  if (!route?.network) throw invalid();
  checkControl(packet, route);
  return packet;
}

// Get and Data are tagged only on Protomux. IPC embeds the versioned
// payload directly. Keep length and offset arithmetic in u64 throughout.
export const PART_BYTES = 1048576;
const PART = BigInt(PART_BYTES);
function unknownLength(get) {
  const { kind } = get;
  const locator = kind === 7 || kind === 13 || kind >= 53 && kind <= 59 ||
    kind === 64 || kind === 65 || kind === 67 || kind >= 69 && kind <= 72;
  return !locator && get.offset === 0n && get.length === PART_BYTES;
}

function checkGet(get) {
  if (!enabled(get.kind) || get.offset % PART !== 0n || get.length < 1 || get.length > PART_BYTES ||
      !unknownLength(get) && get.offset + BigInt(get.length) > objectLimit(get.kind)) throw invalid();
}

function checkData({ get, total, content }) {
  checkGet(get);
  if (total === 0n && content === null) return;
  if (total <= get.offset || !possibleLength(get.kind, total)) throw invalid();
  const length = total - get.offset < PART ? Number(total - get.offset) : PART_BYTES;
  if (!b4a.isBuffer(content) || content.length !== length || get.length !== length && !unknownLength(get)) throw invalid();
}

export function sameGet(a, b) {
  return a.request === b.request && a.kind === b.kind && b4a.equals(a.id, b.id) &&
    a.offset === b.offset && a.length === b.length;
}

export function encodeTransfer(packet) {
  const w = new Writer();
  w.u16(VERSION);
  if (packet.type === 'Get') {
    w.u8(4);
    w.get(packet.get);
  } else if (packet.type === 'Data') {
    w.u8(5);
    w.data(packet.data);
  } else throw invalid();
  return w.finish();
}

export function decodeTransfer(bytes) {
  const r = new Reader(bytes);
  if (r.u16() !== VERSION) throw invalid();
  const tag = r.u8();
  if (tag !== 4 && tag !== 5) throw invalid();
  const packet = tag === 4 ? { type: 'Get', get: r.get() } : { type: 'Data', data: r.data() };
  r.finish();
  return packet;
}

// Each variant is [name, fields]. Each field is [name, codec method, optional bound].
// Get and Data are not Control variants.
const control = [['route', 'route'], ['peer', 'fixed', 32], ['packet', 'control']];
const channel = ['channel', 'channel'];
const payload = ['payload', 'gossip'];
const core = [
  ['Join', [channel]],
  ['Leave', [channel]],
  ['Publish', [channel, payload]],
  ['Fetch', [['route', 'route'], ['get', 'get'], ['peers_hint', 'keys', 16]]],
  ['Serve', [['route', 'route'], ['peer', 'fixed', 32], ['data', 'data']]],
  ['SetRelay', [['mode', 'u8'], ['list', 'keys']]],
  ['AddPeer', [['key', 'fixed', 32]]],
  ['Stats', []],
  ['Shutdown', []],
  ['SendControl', control],
];
const sidecar = [
  ['Deliver', [channel, ['from_peer', 'fixed', 32], payload]],
  ['FetchResult', [['route', 'route'], ['peer', 'fixed', 32], ['data', 'data']]],
  ['ServeRequest', [['route', 'route'], ['peer', 'fixed', 32], ['get', 'get']]],
  ['PeerEvent', [['peer', 'fixed', 32], ['up', 'bool'], ['via_relay', 'bool']]],
  ['StatsReply', [
    ['peers', 'u16'], ['outbound', 'u16'], ['relayed', 'u16'], ['in_flight', 'u32'],
    ['sent', 'u64'], ['received', 'u64'],
  ]],
  ['Log', [['level', 'u8'], ['text', 'string', MAX_LOG]]],
  ['ReceiveControl', control],
  ['Ack', [['status', 'u8']]],
];

function checkRequest(direction, type, request) {
  const operation = direction === 0 || ['StatsReply', 'Ack', 'FetchResult', 'ServeRequest'].includes(type);
  if (typeof request !== 'bigint' || (request !== 0n) !== operation) throw invalid();
}
function validate(message) {
  if (message.type === 'Fetch' && message.request !== message.get.request ||
      message.type === 'FetchResult' && message.request !== message.data.get.request) throw invalid();
  if (message.type === 'SetRelay' && message.mode > 2 ||
      message.type === 'Ack' && message.status > 2 ||
      message.type === 'Log' && message.level > 2) throw invalid();
}
function decode(schema, direction, bytes) {
  const reader = new Reader(bytes);
  if (reader.u16() !== VERSION || reader.u8() !== direction) throw invalid();
  const variant = schema[reader.u8()];
  if (!variant) throw invalid();
  const [type, fields] = variant;
  const request = reader.u64();
  checkRequest(direction, type, request);
  const message = { type, request };
  for (const [name, method, bound] of fields) message[name] = reader[method](bound, message);
  validate(message);
  reader.finish();
  return message;
}

function encode(schema, direction, message) {
  const tag = schema.findIndex(variant => variant?.[0] === message.type);
  if (tag < 0) throw invalid();
  validate(message);
  checkRequest(direction, message.type, message.request);
  const writer = new Writer();
  writer.u16(VERSION);
  writer.u8(direction);
  writer.u8(tag);
  writer.u64(message.request);
  for (const [name, method, bound] of schema[tag][1]) writer[method](message[name], bound, message);
  return writer.finish();
}

export const encodeCore = message => encode(core, 0, message);
export const decodeCore = bytes => decode(core, 0, bytes);
export const encodeSidecar = message => encode(sidecar, 1, message);
export const decodeSidecar = bytes => decode(sidecar, 1, bytes);

export function encodeStart(secret) {
  const writer = new Writer();
  writer.u16(HANDSHAKE_VERSION);
  writer.fixed(secret, 32);
  return writer.finish();
}
export function decodeStart(bytes) {
  const reader = new Reader(bytes);
  if (reader.u16() !== HANDSHAKE_VERSION) throw invalid();
  const secret = reader.fixed(32);
  reader.finish();
  return secret;
}
export function encodeReady(accepted) {
  const writer = new Writer();
  writer.u16(HANDSHAKE_VERSION);
  writer.bool(accepted);
  return writer.finish();
}
export function decodeReady(bytes) {
  const reader = new Reader(bytes);
  if (reader.u16() !== HANDSHAKE_VERSION) throw invalid();
  const accepted = reader.bool();
  reader.finish();
  return accepted;
}

export function frame(body) {
  if (!b4a.isBuffer(body) || body.length === 0 || body.length > MAX_BODY) throw new Error('Invalid frame length');
  const result = b4a.alloc(4 + body.length);
  view(result).setUint32(0, body.length, true);
  result.set(body, 4);
  return result;
}

// Handle arbitrary stream fragmentation/coalescing. Only allocate a frame
// once its complete length prefix has passed the limit check.
export class FrameDecoder {
  constructor(expectedBody = null) {
    this.expectedBody = expectedBody;
    this.prefix = b4a.alloc(4);
    this.prefixUsed = 0;
    this.body = null;
    this.bodyUsed = 0;
  }
  push(chunk, deliver) {
    let offset = 0;
    while (offset < chunk.length) {
      if (this.body === null) {
        const count = Math.min(4 - this.prefixUsed, chunk.length - offset);
        this.prefix.set(chunk.subarray(offset, offset + count), this.prefixUsed);
        offset += count;
        this.prefixUsed += count;
        if (this.prefixUsed !== 4) continue;
        const length = view(this.prefix).getUint32(0, true);
        if (length === 0 || length > MAX_BODY ||
            (this.expectedBody !== null && length !== this.expectedBody)) throw new Error('Invalid frame length');
        this.body = b4a.alloc(length);
      }
      const count = Math.min(this.body.length - this.bodyUsed, chunk.length - offset);
      this.body.set(chunk.subarray(offset, offset + count), this.bodyUsed);
      this.bodyUsed += count;
      offset += count;
      if (this.bodyUsed === this.body.length) {
        const body = this.body;
        this.body = null;
        this.bodyUsed = 0;
        this.prefixUsed = 0;
        deliver(body);
      }
    }
  }
  finish() {
    if (this.prefixUsed !== 0 || this.body !== null) throw new Error('Truncated frame');
  }
}
