// Founding frames written by the Rust founding producer and staged by the
// node that produced them (`NACRE_FOUNDING_FRAMES=<file> cargo test -p
// nacre-order --lib founding_frames founding_roster`, with NACRE_TEST_BARE
// the Rust tests run this file on each corpus): BlockHeader 8 and BlockBody
// 8 of empty, transaction, registration, landing, standalone repair and
// coverage page blocks, the trial's Draw 3 and Ancestry pages. Each frame
// decodes, keeps its ID and re-encodes to the same bytes; the inline,
// gossip and historical checks take it; changed founding fields are refused.
import b4a from 'b4a';
import { h } from '../src/hash.js';
import { checkHistoricalCopy, checkHistoricalLength, decodeTransfer, encodeTransfer, gossipId, readGossip } from '../src/nbe.js';
import {
  FOUNDING_VERSION, checkHistoricalObject, checkInlineObject, decodeBlockBody, decodeBlockHeader,
  encodeBlockBody, encodeBlockHeader, wireBlockVersion,
} from '../src/nbe-objects.js';
import { Reader, Writer } from '../src/nbe-wire.js';

const bare = typeof Bare !== 'undefined';
const fs = (bare ? await import('bare-fs') : await import('node:fs')).default;
const [path] = (bare ? Bare.argv : process.argv).slice(2);
if (!path) throw new Error('Pass a frame file written by the Rust founding frames tests');
const corpus = JSON.parse(fs.readFileSync(path, 'utf8'));

function check(condition, name) {
  if (!condition) throw new Error(name);
}
function rejects(fn, name) {
  try { fn(); } catch { return; }
  throw new Error('Accepted ' + name);
}
function changed(bytes, offset, value) {
  const result = b4a.from(bytes);
  result[offset] = value;
  return result;
}
function withU64(bytes, offset, value) {
  const result = b4a.from(bytes);
  new DataView(result.buffer, result.byteOffset, result.byteLength).setBigUint64(offset, value, true);
  return result;
}
const hex = text => b4a.from(text, 'hex');
const transportId = (kind, bytes) => h('transport-object', b4a.concat([b4a.from([1, 0, kind]), bytes]));

// Common header offsets: tx root, item count, item root, package bytes.
const TX_ROOT = 326;
const ITEM_COUNT = 422;
const ITEM_ROOT = 430;
const PACKAGE_BYTES = 518;
const ROWS = 1552;
const EMPTY_BODY = b4a.from([8, 0, 0, 0, 0, 0, 0, 0, 0]);
const MAX_U64 = 0xffffffffffffffffn;
const genesis = hex(corpus.genesis);
const seen = new Set();

// One Gossip on the branch's blocks channel carrying the object inline.
function gossip(net, kind, id, bytes) {
  const w = new Writer();
  w.u16(1);
  w.u16(1);
  w.u32(net.network);
  w.u32(net.fork);
  w.u8(kind);
  w.fixed(id, 32);
  w.u64(BigInt(bytes.length));
  w.bool(true);
  w.blob(bytes, bytes.length);
  return w.finish();
}

// The supplement's owner copies: the target Manifest, then the Chunk
// records, each record format 1, its byte count and the raw field.
function supplementCopies(page, supplement) {
  const manifestBytes = Number(page.manifestBytes);
  const manifest = supplement.subarray(0, manifestBytes);
  const chunks = [];
  let at = manifestBytes;
  while (at < supplement.length) {
    const r = new Reader(supplement.subarray(at));
    check(r.u16() === 1, 'Chunk record format');
    const length = Number(r.varint());
    const end = at + r.offset + length;
    chunks.push({ record: supplement.subarray(at, end), raw: supplement.subarray(at + r.offset, end) });
    at = end;
  }
  check(at === supplement.length, 'complete supplement');
  return { manifest, chunks };
}

// A supplement's owner copies pass transport kinds 17 and 16 under the
// owner IDs a follower requests: the Manifest under the page model and each
// Chunk record, in increasing digest order, under the digest of its field.
function checkSupplement(net, page, supplement) {
  const { manifest, chunks } = supplementCopies(page, supplement);
  check(b4a.equals(h('manifest', manifest), page.model), 'target Manifest');
  check(BigInt(chunks.length) === page.chunkCount, 'supplement chunk count');
  check(b4a.equals(gossipId(net, 17, manifest), page.model), 'Manifest owner ID');
  let previous = null;
  for (const { record, raw } of chunks) {
    const digest = h('chunk', raw);
    check(b4a.equals(gossipId(net, 16, record), digest), 'Chunk owner ID');
    check(previous === null || b4a.compare(previous, digest) < 0, 'chunks in digest order');
    previous = digest;
    const get = { request: 1n, kind: 16, id: digest, offset: 0n, length: record.length };
    const data = { get, total: BigInt(record.length), content: record };
    check(decodeTransfer(encodeTransfer({ type: 'Data', data })).data.total === BigInt(record.length), 'Chunk Data');
    // The field alone enters the digest: a changed field is another owner.
    rejects(() => check(b4a.equals(gossipId(net, 16, changed(record, record.length - 1, record[record.length - 1] ^ 1)), digest),
      'changed field'), 'a changed Chunk field under its ID');
    rejects(() => gossipId(net, 16, changed(record, 0, 2)), 'a Chunk record of format 2');
  }
  const length = Math.min(manifest.length, 1048576);
  const get = { request: 1n, kind: 17, id: page.model, offset: 0n, length: 1048576 };
  const data = { get: { ...get, length }, total: BigInt(manifest.length), content: manifest.subarray(0, length) };
  decodeTransfer(encodeTransfer({ type: 'Get', get }));
  decodeTransfer(encodeTransfer({ type: 'Data', data: length === manifest.length ? data : { ...data, get } }));
  return chunks.length;
}

function checkBlock(block, parent) {
  const headerBytes = hex(block.header);
  const bodyBytes = hex(block.body);
  const id = hex(block.id);
  const transactions = block.transactions.map(hex);
  const payloads = new Map(block.payloads.map(({ id, raw }) => [id, hex(raw)]));
  const net = { network: block.network, fork: block.fork };
  const original = net;

  check(wireBlockVersion(headerBytes) === FOUNDING_VERSION && wireBlockVersion(bodyBytes) === FOUNDING_VERSION, 'version 8 frames');
  const header = decodeBlockHeader(headerBytes, FOUNDING_VERSION);
  check(b4a.equals(h('block-header', headerBytes), id), 'BlockHeader 8 ID');
  check(header.height === BigInt(block.height), 'height');
  if (parent && parent.height + 1 === block.height) check(b4a.equals(header.parent, parent.id), 'parent link');
  check(b4a.equals(header.genesis, genesis) && header.network === block.network, 'header domain');
  check(b4a.equals(encodeBlockHeader(header, FOUNDING_VERSION), headerBytes), 'header round trip');
  rejects(() => decodeBlockHeader(headerBytes, 7), 'BlockHeader 8 as 7');
  rejects(() => decodeBlockHeader(headerBytes), 'BlockHeader 8 as 6');
  rejects(() => decodeBlockHeader(withU64(headerBytes, ITEM_COUNT, header.itemCount + 1544n), FOUNDING_VERSION),
    'a 1544-row comparison');
  rejects(() => decodeBlockHeader(withU64(headerBytes, PACKAGE_BYTES, 0n), FOUNDING_VERSION), 'empty package');
  rejects(() => decodeBlockHeader(b4a.concat([headerBytes, b4a.from([0])]), FOUNDING_VERSION), 'trailing header byte');
  if (header.itemCount === 0n) {
    rejects(() => decodeBlockHeader(changed(headerBytes, ITEM_ROOT, headerBytes[ITEM_ROOT] ^ 1), FOUNDING_VERSION),
      'nonempty item root without items');
  }
  if (header.txCount === 0) {
    rejects(() => decodeBlockHeader(changed(headerBytes, TX_ROOT, headerBytes[TX_ROOT] ^ 1), FOUNDING_VERSION),
      'nonempty transaction root without transactions');
  }

  check(b4a.equals(h('block-body', bodyBytes), header.bodyId), 'BlockBody 8 ID');
  let next = 0;
  const readSignedTx = r => r.fixed(transactions[next++].length);
  const body = decodeBlockBody(bodyBytes, { version: FOUNDING_VERSION, readSignedTx });
  check(body.transactions.length === header.txCount && body.transactions.length === transactions.length, 'transaction count');
  for (const [i, tx] of transactions.entries()) {
    check(b4a.equals(body.transactions[i], tx) && tx[0] === 3 && tx[2] === 3, 'SignedTx 3 in BlockBody 8');
  }
  const edits = (body.improvement ?? body.repair)?.edits ?? [];
  check(BigInt(body.items.length) === header.itemCount && body.items.length === ROWS * edits.length, '1552 rows per comparison');
  for (const [index, item] of body.items.entries()) {
    const position = index % ROWS;
    check(item.position === BigInt(position) && item.comparison === BigInt(Math.floor(index / ROWS) + 1) &&
      (position < 1544 ? item.kind <= 24 : item.kind === 26 && item.ordinal === position - 1544), 'comparison layout');
  }
  // package_bytes: the body, each opening's payload, then any supplement.
  let packageBytes = BigInt(bodyBytes.length);
  for (const { opening } of edits) {
    const payload = payloads.get(b4a.toString(opening.payload, 'hex'));
    check(payload && BigInt(payload.length) === opening.length && b4a.equals(h('edit-payload', payload), opening.payload),
      'Reveal 8 payload');
    packageBytes += opening.length;
  }
  if (body.coverage !== null) packageBytes += body.coverage.manifestBytes + body.coverage.chunkBytes;
  check(header.packageBytes === packageBytes, 'package length');
  check(b4a.equals(encodeBlockBody(body, { version: FOUNDING_VERSION }), bodyBytes), 'body round trip');
  next = 0;
  rejects(() => decodeBlockBody(bodyBytes, { version: 7, readSignedTx }), 'BlockBody 8 as 7');
  next = 0;
  rejects(() => decodeBlockBody(b4a.concat([bodyBytes, b4a.from([0])]), { version: FOUNDING_VERSION, readSignedTx }),
    'trailing body byte');
  next = 0;
  rejects(() => decodeBlockBody(bodyBytes.subarray(0, bodyBytes.length - 1), { version: FOUNDING_VERSION, readSignedTx }),
    'cut body');

  // Inline, gossip and historical copies under the origin version.
  checkInlineObject(5, headerBytes);
  checkInlineObject(6, bodyBytes);
  const channel = `nacre/${net.network}/${net.fork}/blocks`;
  readGossip(channel, gossip(net, 5, id, headerBytes), null, genesis);
  readGossip(channel, gossip(net, 6, header.bodyId, bodyBytes), null, genesis);
  rejects(() => readGossip(channel, gossip(net, 6, header.bodyId, b4a.concat([bodyBytes, b4a.from([0])]))),
    'inline body with a trailing byte');
  const route = { ...net, genesis };
  for (const [kind, bytes, objectId] of [[5, headerBytes, id], [6, bodyBytes, header.bodyId]]) {
    checkHistoricalObject(kind, bytes, genesis, original, FOUNDING_VERSION);
    checkHistoricalCopy({ ...net, kind, id: objectId, length: BigInt(bytes.length) }, route, original, FOUNDING_VERSION, bytes);
    rejects(() => checkHistoricalCopy({ ...net, kind, id: objectId, length: BigInt(bytes.length) }, route, original, 7, bytes),
      'founding copy under version 7');
  }
  rejects(() => checkHistoricalObject(5, headerBytes, b4a.alloc(32), original, FOUNDING_VERSION), 'other genesis');

  switch (block.kind) {
    case 'empty':
      check(b4a.equals(bodyBytes, EMPTY_BODY), 'the exact empty BlockBody 8');
      break;
    case 'transaction':
      check(transactions.length > 0 && body.registrations.length === 0 && edits.length === 0, 'transaction block');
      break;
    case 'registration': {
      check(body.registrations.length === 1 && edits.length === 0 && body.coverage === null, 'registration block');
      const [registration] = body.registrations;
      check(typeof registration.deposit === 'bigint' && registration.deposit > 0n &&
        registration.repairOnly === false && b4a.isBuffer(registration.riskAuth), 'Commitment 8 pledge');
      break;
    }
    case 'landing':
      check(body.improvement !== null && body.repair === null && body.coverage === null && edits.length === 1, 'landing');
      check(header.gain > 0n, 'landing gain');
      // A repair beside the improvement, or a short comparison, is refused.
      rejects(() => encodeBlockBody({ ...body, repair: body.improvement }, { version: FOUNDING_VERSION }), 'improvement and repair');
      rejects(() => encodeBlockBody({ ...body, items: body.items.slice(0, ROWS - 1) }, { version: FOUNDING_VERSION }),
        'a short comparison');
      break;
    case 'repair':
      check(body.improvement === null && body.repair !== null && body.coverage === null && edits.length === 1, 'standalone repair');
      check(header.gain === 0n, 'repair gain');
      rejects(() => encodeBlockBody({ ...body, improvement: body.repair }, { version: FOUNDING_VERSION }), 'improvement and repair');
      rejects(() => encodeBlockBody({ ...body, repair: { ...body.repair, edits: [...edits, ...edits] }, items: [...body.items, ...body.items] },
        { version: FOUNDING_VERSION }), 'a repair with two openings');
      rejects(() => encodeBlockBody({ ...body, transition: b4a.alloc(32) }, { version: FOUNDING_VERSION }), 'repair at a transition');
      // The same opening under the improvement option is another body.
      check(!b4a.equals(encodeBlockBody({ ...body, improvement: body.repair, repair: null }, { version: FOUNDING_VERSION }),
        bodyBytes), 'the repair alternative is its own option');
      break;
    case 'page': {
      const page = body.coverage;
      check(page !== null && edits.length === 0, 'coverage page block');
      const supplement = payloads.get(b4a.toString(page.model, 'hex'));
      check(supplement && BigInt(supplement.length) === page.manifestBytes + page.chunkBytes, 'supplement under the page model');
      checkSupplement(net, page, supplement);
      // A page ends the body: a cut page, an overflowing supplement and a
      // page at a transition are refused.
      next = 0;
      rejects(() => decodeBlockBody(changed(bodyBytes, bodyBytes.length - 65, 2), { version: FOUNDING_VERSION, readSignedTx }),
        'coverage option tag 2');
      // The Manifest takes at least one byte, so a maximal chunk_bytes
      // overflows the supplement's share of package_bytes.
      check(page.manifestBytes > 0n, 'Manifest bytes');
      rejects(() => encodeBlockBody({ ...body, coverage: { ...page, chunkBytes: MAX_U64 } }, { version: FOUNDING_VERSION }),
        'an overflowing supplement');
      next = 0;
      rejects(() => decodeBlockBody(withU64(bodyBytes, bodyBytes.length - 8, MAX_U64), { version: FOUNDING_VERSION, readSignedTx }),
        'an overflowing chunk length');
      rejects(() => checkInlineObject(6, withU64(bodyBytes, bodyBytes.length - 8, MAX_U64)), 'an overflowing inline page');
      rejects(() => encodeBlockBody({ ...body, transition: b4a.alloc(32), registrations: [] }, { version: FOUNDING_VERSION }),
        'a page at a transition');
      check(b4a.equals(encodeBlockBody({ ...body, coverage: null }, { version: FOUNDING_VERSION }),
        b4a.concat([bodyBytes.subarray(0, bodyBytes.length - 65), b4a.from([0])])), 'the page is the final field');
      break;
    }
    default: throw new Error('Unknown block kind ' + block.kind);
  }
  seen.add(block.kind);
  return { height: block.height, id };
}

let parent = { height: 0, id: genesis };
for (const block of corpus.blocks ?? []) parent = checkBlock(block, parent);

// Draw 3: seed, pool, generator 1 and quota 8, then the 1544 original rows,
// at its exact length, only on the founding profile.
for (const draw of corpus.draws ?? []) {
  const bytes = hex(draw.bytes);
  const id = hex(draw.id);
  const net = { network: corpus.blocks[0].network, fork: corpus.blocks[0].fork };
  const route = { ...net, genesis };
  const inv = { ...net, kind: 31, id, length: BigInt(bytes.length) };
  check(bytes.length === 112783 && bytes[0] === 3 && bytes[1] === 0 && b4a.equals(h('exam-items', bytes), id), 'Draw 3');
  checkHistoricalLength(inv, 8);
  checkHistoricalCopy(inv, route, net, 8, bytes);
  checkHistoricalObject(31, bytes, genesis, net, 8);
  for (const version of [6, 7]) rejects(() => checkHistoricalCopy(inv, route, net, version, bytes), 'Draw 3 under version ' + version);
  rejects(() => checkHistoricalCopy(inv, route, net, 8, bytes, { registry: [], frozenPlan: b4a.alloc(0) }), 'Draw 3 with a Plan');
  for (const [offset, name] of [[0, 'format'], [66, 'generator'], [68, 'quota'], [69, 'row count'], [72, 'first row index']]) {
    const wrong = changed(bytes, offset, bytes[offset] ^ 1);
    rejects(() => checkHistoricalCopy({ ...inv, id: h('exam-items', wrong) }, route, net, 8, wrong), 'Draw 3 with another ' + name);
  }
  rejects(() => checkHistoricalCopy({ ...inv, id: b4a.alloc(32) }, route, net, 8, bytes), 'Draw 3 under another ID');
  seen.add('draw');
}

// Ancestry 8: the ancestor and 1..128 headers, each checked under its own
// version, the final one on the original fork and founding version.
for (const page of corpus.ancestry ?? []) {
  const bytes = hex(page.bytes);
  const net = { network: corpus.blocks[0].network, fork: corpus.blocks[0].fork };
  const route = { ...net, genesis };
  const inv = { ...net, kind: 56, id: transportId(56, bytes), length: BigInt(bytes.length) };
  check(bytes[0] === 8 && bytes[1] === 0 && b4a.equals(bytes.subarray(2, 34), hex(page.ancestor)), 'Ancestry 8 prefix');
  checkHistoricalCopy(inv, route, net, 8, bytes);
  rejects(() => checkHistoricalCopy(inv, route, net, 7, bytes), 'Ancestry 8 under version 7');
  rejects(() => checkHistoricalCopy(inv, route, { ...net, fork: net.fork + 1 }, 8, bytes), 'other original fork');
  rejects(() => checkHistoricalCopy(inv, { ...route, genesis: b4a.alloc(32) }, net, 8, bytes), 'other genesis');
  const r = new Reader(bytes);
  r.fixed(34);
  const count = Number(r.varint());
  const first = r.offset;
  // Each header: 574 bytes through bond, the mining proof option, nonce.
  let last = first;
  for (let i = 0; i < count; i++) {
    last = r.offset;
    r.fixed(574);
    r.fixed(r.u8() ? 3406 + 16 : 16);
  }
  check(r.offset === bytes.length && count >= 1, 'Ancestry header list');
  if (count > 1) {
    // Each header is read under its own version: an earlier ancestor
    // header before the founding one is taken.
    const earlier = changed(bytes, first, 7);
    checkHistoricalCopy({ ...inv, id: transportId(56, earlier) }, route, net, 8, earlier);
  }
  for (const [wrong, name] of [
    [changed(bytes, last, 7), 'final header under version 7'],
    [changed(bytes, first + 2, bytes[first + 2] ^ 1), 'first header on another network'],
    [b4a.concat([bytes, b4a.from([0])]), 'trailing byte'],
    [bytes.subarray(0, bytes.length - 1), 'cut final header'],
  ]) {
    rejects(() => checkHistoricalCopy({ ...inv, id: transportId(56, wrong), length: BigInt(wrong.length) }, route, net, 8, wrong),
      'Ancestry with a ' + name);
  }
  seen.add('ancestry');
}

// Supplements from the Rust store encoders: the Manifest of a candidate and
// the Chunk records it adds to its parent.
for (const entry of corpus.supplements ?? []) {
  const page = {
    model: hex(entry.model), from: 0n, manifestBytes: BigInt(entry.manifest_bytes),
    chunkCount: BigInt(entry.chunk_count), chunkBytes: BigInt(entry.chunk_bytes),
  };
  const supplement = hex(entry.bytes);
  check(BigInt(supplement.length) === page.manifestBytes + page.chunkBytes, 'supplement length');
  check(checkSupplement({ network: entry.network, fork: entry.fork }, page, supplement) > 0, 'Chunk records');
  seen.add('supplement');
}

if (corpus.blocks?.some(block => block.kind === 'empty')) {
  // The empty body: version, registrations, transactions, transition,
  // improvement, repair, items, coverage.
  const empty = decodeBlockBody(EMPTY_BODY, { version: FOUNDING_VERSION });
  check(empty.repair === null && empty.coverage === null, 'no repair and no page');
  check(b4a.equals(encodeBlockBody(empty, { version: FOUNDING_VERSION }), EMPTY_BODY), 'empty round trip');
  rejects(() => decodeBlockBody(changed(EMPTY_BODY, 6, 1), { version: FOUNDING_VERSION }), 'a repair without its Improvement');
  rejects(() => decodeBlockBody(changed(EMPTY_BODY, 8, 1), { version: FOUNDING_VERSION }), 'a coverage page without its fields');
  rejects(() => decodeBlockBody(EMPTY_BODY.subarray(0, 8), { version: FOUNDING_VERSION }), 'missing coverage option');
  rejects(() => decodeBlockBody(b4a.concat([EMPTY_BODY, b4a.from([0])]), { version: FOUNDING_VERSION }), 'trailing body byte');
  rejects(() => decodeBlockBody(EMPTY_BODY), 'BlockBody 8 as 6');
  const prepared = b4a.from([6, 0, 0, 0, 0, 0, 0]);
  check(decodeBlockBody(prepared).items.length === 0, 'BlockBody 6 unchanged');
  rejects(() => decodeBlockBody(prepared, { version: FOUNDING_VERSION }), 'BlockBody 6 as 8');
  rejects(() => encodeBlockBody({ ...decodeBlockBody(prepared), repair: null, coverage: { model: b4a.alloc(32), from: 0n,
    manifestBytes: 0n, chunkCount: 0n, chunkBytes: 0n } }), 'a coverage page in BlockBody 6');
}
console.log('Founding frames from the Rust producer passed: ' + [...seen].sort().join(', '));
