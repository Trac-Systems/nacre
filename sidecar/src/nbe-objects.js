// Frozen object encodings from spec 06, 07 and 10.
import b4a from 'b4a';
import { h } from './hash.js';
import { Reader, Writer, invalid, view } from './nbe-wire.js';
import { foundingAdditions, moneyRanges, parameterSchema } from './parameter-schema.js';

const FORMAT_VERSIONS = [8, 3, 5, 6, 7, 8, 8, 8, 8, 8, 9, 8, 8, 8, 5, 8];
const FOUNDING_FORMAT_VERSION = 10;
const FOUNDING_FORMAT_VERSIONS = FORMAT_VERSIONS.map(() => FOUNDING_FORMAT_VERSION);
const MAX_LABEL_BYTES = 64;
const PARAMETER_TABLE_BYTES = 12084;
const FOUNDING_TABLE_BYTES = 13287;
const REWARD_TABLE_BYTES = 54118;
const RATE_COUNT = 3358;
const CHECK_COUNT = 7;
const REWARD_TABLE_ID = b4a.from('69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a', 'hex');
const MINING_PROOF_BYTES = 32 + 3374;
const ROWS_PER_COMPARISON = 1544n;
const SAFETY_ROWS = 1552n;
const SAFETY_VERSION = 8;
const SAFETY_DISPUTE_BYTES = 2654;
// Draw 3 of the founding profile: the original rows behind generator 1 and
// the quota of eight derived jobs (spec 16 Exam, Selection and timing).
const SAFETY_DRAW_VERSION = 3;
const SAFETY_GENERATOR = 1;
const SAFETY_QUOTA = 8;
// The optional BlockBody 8 coverage page: model, then from, manifest_bytes,
// chunk_count and chunk_bytes.
const PAGE_BYTES = 64;
export const BLOCK_VERSION = 6;
const ACTIVE_VERSION = 7;
// BlockHeader 8 and BlockBody 8 of the founding safety profile (spec 16).
export const FOUNDING_VERSION = 8;
const SAFETY_PAIR_BYTES = 84672n;
const EMPTY_ROOT = h('merkle-empty', b4a.alloc(0));

function blockVersion(version) {
  if (version !== BLOCK_VERSION && version !== ACTIVE_VERSION) throw invalid();
  return version;
}

// Header and body records also take the founding version. Training records,
// openings and proofs keep their own selectors.
function frameVersion(version) {
  return version === FOUNDING_VERSION ? version : blockVersion(version);
}

export function wireBlockVersion(bytes) {
  if (!b4a.isBuffer(bytes) || bytes.length < 2) throw invalid();
  return frameVersion(view(bytes).getUint16(0, true));
}

function trainingVersion(version) {
  return version === SAFETY_VERSION ? version : blockVersion(version);
}

export function wireTrainingVersion(bytes) {
  if (!b4a.isBuffer(bytes) || bytes.length < 2) throw invalid();
  return trainingVersion(view(bytes).getUint16(0, true));
}

function readFields(r, fields) {
  const value = {};
  for (const [name, type] of fields) value[name] = r[type]();
  return value;
}

function writeFields(w, fields, value) {
  for (const [name, type] of fields) w[type](value[name]);
}

function decode(bytes, version, read, limit) {
  const r = new Reader(bytes, limit);
  if (r.u16() !== version) throw invalid();
  const value = read(r);
  r.finish();
  return value;
}

function encode(value, version, write, limit) {
  const w = new Writer(limit);
  w.u16(version);
  write(w, value);
  return w.finish();
}

const genesisFields = [
  ['network', 'u32'], ['fork', 'u32'], ['timeMs', 'u64'], ['zeroModel', 'hash'],
  ['initialState', 'hash'], ['rules', 'hash'], ['parameters', 'hash'], ['rewardTable', 'hash'],
  ['pool', 'hash'], ['guards', 'hash'], ['tokenizer', 'hash'],
];

export function decodeGenesis(bytes) {
  return decode(bytes, 1, r => {
    const genesis = readFields(r, genesisFields);
    if (!genesis.network || genesis.fork !== 0) throw invalid();
    return genesis;
  });
}

export function encodeGenesis(genesis) {
  if (!genesis.network || genesis.fork !== 0) throw invalid();
  return encode(genesis, 1, (w, value) => writeFields(w, genesisFields, value));
}

const stateFields = [
  ['ledger', 'hash'], ['minimum', 'u128'], ['supply', 'u128'], ['epochSupply', 'u128'],
  ['tail', 'bool'], ['baseRate', 'u128'], ['upgrade', 'hash'],
];

export function decodeState(bytes) {
  return decode(bytes, 2, r => readFields(r, stateFields));
}

export function encodeState(state) {
  return encode(state, 2, (w, value) => writeFields(w, stateFields, value));
}

const ruleSetFields = [
  ['predecessor', 'hash'], ['specHash', 'hash'], ['formats', 'hash'], ['parameters', 'hash'],
  ['tokenizer', 'hash'], ['scorer', 'hash'], ['pool', 'hash'], ['guards', 'hash'], ['rewardTable', 'hash'],
];

export function decodeRuleSet(bytes) {
  return decode(bytes, 1, r => {
    const rules = readFields(r, ruleSetFields);
    return { ...rules, bridge: r.bool() ? r.hash() : null };
  });
}

export function encodeRuleSet(rules) {
  return encode(rules, 1, (w, value) => {
    writeFields(w, ruleSetFields, value);
    w.bool(value.bridge !== null);
    if (value.bridge !== null) w.hash(value.bridge);
  });
}

function formatVersions(founding) {
  return founding ? FOUNDING_FORMAT_VERSIONS : FORMAT_VERSIONS;
}

export function decodeFormats(bytes, founding) {
  return decode(bytes, 1, r => {
    if (r.varint() !== BigInt(FORMAT_VERSIONS.length)) throw invalid();
    const catalog = [];
    for (let file = 0; file < FORMAT_VERSIONS.length; file++) {
      if (r.u8() !== file) throw invalid();
      const version = r.u16();
      founding ??= version === FOUNDING_FORMAT_VERSION;
      if (version !== formatVersions(founding)[file]) throw invalid();
      catalog.push({ file, version, definition: r.hash() });
    }
    if (r.bool() || r.bool()) throw invalid();
    return { catalog, vm: null, retirement: null };
  });
}

export function encodeFormats(formats) {
  if (!Array.isArray(formats.catalog) || formats.catalog.length !== FORMAT_VERSIONS.length ||
      formats.vm !== null || formats.retirement !== null) throw invalid();
  return encode(formats, 1, (w, { catalog }) => {
    w.varint(catalog.length);
    const versions = formatVersions(catalog[0]?.version === FOUNDING_FORMAT_VERSION);
    for (const [file, version] of versions.entries()) {
      const entry = catalog[file];
      if (entry?.file !== file || entry.version !== version) throw invalid();
      w.u8(file);
      w.u16(version);
      w.hash(entry.definition);
    }
    w.bool(false);
    w.bool(false);
  });
}

const headerFields = [
  ['network', 'u32'], ['fork', 'u32'], ['genesis', 'hash'], ['height', 'u64'],
  ['parent', 'hash'], ['timeMs', 'u64'], ['work', 'u64'], ['producer', 'hash'],
  ['rules', 'hash'], ['parameters', 'hash'], ['pool', 'hash'], ['guards', 'hash'],
  ['model', 'hash'], ['state', 'hash'], ['txCount', 'u32'], ['txRoot', 'hash'],
  ['witnessRoot', 'hash'], ['receiptRoot', 'hash'], ['itemCount', 'u64'], ['itemRoot', 'hash'],
  ['gain', 'u64'], ['lastTarget', 'u64'], ['improvements', 'u64'], ['bodyId', 'hash'],
  ['packageBytes', 'u64'], ['partRoot', 'hash'], ['bond', 'u128'],
];

function checkHeader(header, version) {
  const { txCount, itemCount, packageBytes, bond, scoreAuth } = header;
  const active = version === ACTIVE_VERSION;
  const founding = version === FOUNDING_VERSION;
  if (txCount > 65536 || typeof itemCount !== 'bigint' ||
      !active && itemCount % (founding ? SAFETY_ROWS : ROWS_PER_COMPARISON) || packageBytes === 0n) throw invalid();
  // BlockHeader 8: no comparison has the empty item root, no transaction
  // the three empty transaction roots.
  if (founding && (itemCount === 0n && !b4a.equals(header.itemRoot, EMPTY_ROOT) ||
      txCount === 0 && [header.txRoot, header.witnessRoot, header.receiptRoot].some(root => !b4a.equals(root, EMPTY_ROOT)))) {
    throw invalid();
  }
  if (bond === 0n && scoreAuth === null && (active || founding || itemCount <= ROWS_PER_COMPARISON)) return;
  if (itemCount === 0n || bond === 0n || !b4a.isBuffer(scoreAuth) ||
      scoreAuth.length !== MINING_PROOF_BYTES || scoreAuth[32] !== 0) throw invalid();
}

// Work and nonce are wire fields. The owner verifies work and active rule limits.
export function decodeBlockHeader(bytes, version = BLOCK_VERSION) {
  return decode(bytes, frameVersion(version), r => {
    const header = readFields(r, headerFields);
    header.scoreAuth = r.bool() ? r.fixed(MINING_PROOF_BYTES) : null;
    header.nonce = r.u128();
    checkHeader(header, version);
    return header;
  });
}

export function encodeBlockHeader(header, version = BLOCK_VERSION) {
  checkHeader(header, frameVersion(version));
  return encode(header, version, (w, value) => {
    writeFields(w, headerFields, value);
    w.bool(value.scoreAuth !== null);
    if (value.scoreAuth !== null) w.fixed(value.scoreAuth, MINING_PROOF_BYTES);
    w.u128(value.nonce);
  });
}

const trainingFields = [
  ['network', 'u32'], ['fork', 'u32'], ['anchor', 'hash'], ['start', 'u64'], ['trial', 'u64'],
];
const commitmentFields = [
  ['rules', 'hash'], ['pool', 'hash'], ['author', 'hash'], ['payer', 'hash'], ['hidden', 'hash'],
];
const revealFields = [
  ['commit', 'hash'], ['author', 'hash'], ['draw', 'hash'], ['salt', 'hash'], ['payload', 'hash'],
  ['length', 'u64'], ['signals', 'u32'],
];
const openingFields = [['author', 'hash'], ['salt', 'hash'], ['payload', 'hash']];
const MAX_AUTHORITY = 131072;
const MAX_OPERATIONS = 65536n;
const DECLARATION_BYTES = 8388608n;
const COMMITMENT_BYTES = 9437184n;

function trainingLimits({ registrationUnits = 1n, authorityBytes = MAX_AUTHORITY } = {}) {
  const units = Number.isSafeInteger(registrationUnits) ? BigInt(registrationUnits) : registrationUnits;
  if (typeof units !== 'bigint' || units < 1n || !Number.isInteger(authorityBytes) ||
      authorityBytes < 5 || authorityBytes > MAX_AUTHORITY) throw invalid();
  return {
    operations: MAX_OPERATIONS * units,
    uses: 2n * MAX_OPERATIONS * units,
    declarationBytes: DECLARATION_BYTES * units,
    authorityBytes,
    maxBytes: COMMITMENT_BYTES * units,
  };
}

function trainingReadLimit(bytes, max) {
  if (!b4a.isBuffer(bytes) || BigInt(bytes.length) > max) throw invalid();
  return bytes.length;
}

function trainingWriteLimit(max) {
  return Number(max > BigInt(Number.MAX_SAFE_INTEGER) ? BigInt(Number.MAX_SAFE_INTEGER) : max);
}

// A body can be read before the start is known. Its byte allowance bounds
// the lists until the owner can apply the frozen registration profile.
function registrationFramingLimits(bytes, resolve, start) {
  if (resolve != null) {
    const options = resolve(start);
    if (options == null) throw invalid();
    return trainingLimits(options);
  }
  return {
    operations: BigInt(bytes),
    uses: BigInt(bytes) / 27n,
    declarationBytes: BigInt(bytes),
    authorityBytes: MAX_AUTHORITY,
    maxBytes: BigInt(bytes),
  };
}

function readOption(r, field) { return r.bool() ? field(r) : null; }
function writeOption(w, value, field) {
  w.bool(value !== null);
  if (value !== null) field(w, value);
}
const readHash = r => r.hash();
const writeHash = (w, id) => w.hash(id);

function readCount(r, max, minimum) {
  const count = r.varint();
  if (count > BigInt(max) || count * BigInt(minimum) > BigInt(r.bytes.length - r.offset)) throw invalid();
  return Number(count);
}

function readLayer(r) {
  switch (r.u8()) {
    case 0: return r.u32();
    case 1: return 'mtp';
    default: throw invalid();
  }
}

function readChange(r, standalone) {
  const tag = r.u8();
  switch (tag) {
    case 0: case 1: case 2: case 4:
      readLayer(r);
      r.u32();
      break;
    case 3: break;
    case 5: r.u32(); break;
    case 6: {
      const axis = r.u8();
      const layer = readOption(r, readLayer);
      const valid = axis === 0 ? layer === null :
        axis === 1 ? layer !== null :
        axis <= 3 ? typeof layer === 'number' && layer % 4 !== 3 :
        axis <= 10 && (layer === 'mtp' || typeof layer === 'number' && layer % 4 === 3);
      if (standalone && !valid) throw invalid();
      r.u32();
      break;
    }
    default: throw invalid();
  }
  return tag;
}

// A Declaration is embedded directly, so walk its v2 syntax to locate the
// following fields. Preserve the canonical bytes for hashing and forwarding.
function readDeclaration(r, limits, standalone, allowEmpty = false) {
  const start = r.offset;
  if (r.u16() !== 2) throw invalid();
  const rebase = r.bool();
  r.u64(); // layout version
  const count = readCount(r, limits.operations, 1);
  let release = false;
  let activating = false;
  let neutral = false;
  for (let i = 0; i < count; i++) {
    const tag = readChange(r, standalone);
    if (!standalone) continue;
    if (i === 0) release = tag === 0;
    const writes = tag === 1 || tag === 2 || tag === 3 || tag === 6;
    if (release !== (tag === 0) || activating && writes || rebase && !writes) throw invalid();
    activating ||= tag === 4 || tag === 5;
    neutral ||= writes;
  }
  const uses = readCount(r, limits.uses, 27);
  let destinations = 0;
  let previous;
  for (let i = 0; i < uses; i++) {
    const offset = r.offset;
    const mode = r.u8();
    if (standalone) {
      if (mode > 1 || rebase && mode === 0) throw invalid();
      destinations += mode;
    }
    r.u64(); // tensor ID
    if (r.bool()) r.u32(); // slot
    const axes = readCount(r, 3, 8);
    if (!axes) throw invalid();
    for (let axis = 0; axis < axes; axis++) {
      const lo = r.u32();
      const hi = r.u32();
      if (standalone && hi <= lo) throw invalid();
    }
    r.u64(); // expected region version
    const entry = r.bytes.subarray(offset, r.offset);
    if (previous && b4a.compare(previous, entry) >= 0) throw invalid();
    previous = entry;
  }
  if (r.offset - start > limits.declarationBytes || standalone && (
    count + destinations > limits.operations || !destinations && (uses || !count && !allowEmpty || neutral || rebase)
  )) throw invalid();
  return r.bytes.subarray(start, r.offset);
}

function decodeDeclarationWithLimits(bytes, limits, standalone = true, allowEmpty = false) {
  const r = new Reader(bytes, trainingReadLimit(bytes, limits.declarationBytes));
  const declaration = readDeclaration(r, limits, standalone, allowEmpty);
  r.finish();
  return declaration;
}

export function decodeDeclaration(bytes, options) {
  return decodeDeclarationWithLimits(bytes, trainingLimits(options));
}

function readTraining(r, fields) {
  const value = readFields(r, trainingFields);
  if (!value.network) throw invalid();
  return { ...value, ...readFields(r, fields) };
}

function writeTraining(w, value, fields) {
  if (!value.network) throw invalid();
  writeFields(w, trainingFields, value);
  writeFields(w, fields, value);
}

function readCommitmentCore(r, limits, standalone = true, pledged = false) {
  return {
    ...readTraining(r, commitmentFields),
    bounty: readOption(r, readHash),
    expected: readOption(r, readHash),
    declaration: readDeclaration(r, limits, standalone, pledged),
    fee: r.u128(),
    ...(pledged ? { deposit: r.u128(), repairOnly: r.bool() } : {}),
    stamp: r.u64(),
  };
}

function writeCommitmentCore(w, value, limits, standalone = true, pledged = false) {
  writeTraining(w, value, commitmentFields);
  writeOption(w, value.bounty, writeHash);
  writeOption(w, value.expected, writeHash);
  const declaration = decodeDeclarationWithLimits(value.declaration, limits, standalone, pledged);
  w.fixed(declaration, declaration.length);
  w.u128(value.fee);
  if (pledged) {
    w.u128(value.deposit);
    w.bool(value.repairOnly);
  }
  w.u64(value.stamp);
}

// 08 owns the counted Authority content and validates it under the selected
// key and signature caps. Retain the exact content bytes in the training codec.
function checkAuthority(content) {
  if (!b4a.isBuffer(content) || content.length < 5 || content[0] !== 1 || content[1] !== 0) throw invalid();
}

function readAuthority(r, max = MAX_AUTHORITY) {
  const content = r.blob(max);
  checkAuthority(content);
  return content;
}

function writeAuthority(w, content, max = MAX_AUTHORITY) {
  checkAuthority(content);
  w.blob(content, max);
}

export function decodeCommitmentCore(bytes, options) {
  const limits = trainingLimits(options);
  const version = trainingVersion(options?.version ?? BLOCK_VERSION);
  return decode(bytes, version, r => readCommitmentCore(r, limits, true, version === SAFETY_VERSION), trainingReadLimit(bytes, limits.maxBytes));
}
export function encodeCommitmentCore(value, options) {
  const limits = trainingLimits(options);
  const version = trainingVersion(options?.version ?? BLOCK_VERSION);
  return encode(value, version, (w, v) => writeCommitmentCore(w, v, limits, true, version === SAFETY_VERSION), trainingWriteLimit(limits.maxBytes));
}
function readCommitment(r, limits, standalone = true, pledged = false) {
  const start = r.offset;
  const core = readCommitmentCore(r, limits, standalone, pledged);
  const authorAuth = readAuthority(r, limits.authorityBytes);
  const sponsor = readOption(r, input => readAuthority(input, limits.authorityBytes));
  const riskAuth = pledged ? readAuthority(r, limits.authorityBytes) : undefined;
  if (pledged && (sponsor === null) !== b4a.equals(core.author, core.payer)) throw invalid();
  if (r.offset - start + 2 > limits.maxBytes) throw invalid();
  return { ...core, authorAuth, sponsor, ...(pledged ? { riskAuth } : {}) };
}
function writeCommitment(w, commitment, limits, standalone = true, pledged = false) {
  const start = w.length;
  writeCommitmentCore(w, commitment, limits, standalone, pledged);
  writeAuthority(w, commitment.authorAuth, limits.authorityBytes);
  writeOption(w, commitment.sponsor, (out, content) => writeAuthority(out, content, limits.authorityBytes));
  if (pledged) {
    if ((commitment.sponsor === null) !== b4a.equals(commitment.author, commitment.payer)) throw invalid();
    writeAuthority(w, commitment.riskAuth, limits.authorityBytes);
  }
  if (w.length - start + 2 > limits.maxBytes) throw invalid();
}
export function decodeCommitment(bytes, options) {
  const limits = trainingLimits(options);
  const version = trainingVersion(options?.version ?? BLOCK_VERSION);
  return decode(bytes, version, r => readCommitment(r, limits, true, version === SAFETY_VERSION), trainingReadLimit(bytes, limits.maxBytes));
}
export function encodeCommitment(value, options) {
  const limits = trainingLimits(options);
  const version = trainingVersion(options?.version ?? BLOCK_VERSION);
  return encode(value, version, (w, v) => writeCommitment(w, v, limits, true, version === SAFETY_VERSION), trainingWriteLimit(limits.maxBytes));
}

export const decodeRevealCore = (bytes, version = BLOCK_VERSION) => decode(bytes, trainingVersion(version), r => readTraining(r, revealFields));
export const encodeRevealCore = (value, version = BLOCK_VERSION) => encode(value, trainingVersion(version), (w, v) => writeTraining(w, v, revealFields));
function readReveal(r) {
  return { ...readTraining(r, revealFields), authorAuth: readAuthority(r) };
}
function writeReveal(w, reveal) {
  writeTraining(w, reveal, revealFields);
  writeAuthority(w, reveal.authorAuth);
}
export const decodeReveal = (bytes, version = BLOCK_VERSION) => decode(bytes, trainingVersion(version), readReveal);
export const encodeReveal = (value, version = BLOCK_VERSION) => encode(value, trainingVersion(version), writeReveal);

export const decodeEditOpening = (bytes, version = BLOCK_VERSION) => decode(bytes, blockVersion(version), r => readTraining(r, openingFields));
export const encodeEditOpening = (value, version = BLOCK_VERSION) => encode(value, blockVersion(version), (w, v) => writeTraining(w, v, openingFields));

function expectVersion(r, version) {
  if (r.u16() !== version) throw invalid();
}

function readList(r, max, minimum, read) {
  return Array.from({ length: readCount(r, max, minimum) }, () => read(r));
}

function writeList(w, list, max, write) {
  if (!Array.isArray(list) || list.length > max) throw invalid();
  w.varint(list.length);
  for (const entry of list) write(w, entry);
}

const improvementFields = [
  ['anchor', 'hash'], ['start', 'u64'], ['trial', 'u64'], ['drawHeight', 'u64'],
  ['drawBlock', 'hash'], ['seed', 'hash'], ['view', 'hash'], ['draw', 'hash'],
];
const itemFields = [['comparison', 'u64'], ['position', 'u16'], ['kind', 'u8'], ['ordinal', 'u32']];
const wideItemFields = [['comparison', 'u64'], ['position', 'u64'], ['kind', 'u8'], ['ordinal', 'u32']];

function readAccepted(r, version) {
  expectVersion(r, version);
  return {
    opening: readReveal(r), quality: BigInt.asIntN(64, r.u64()),
    credit: r.u64(), gain: r.u64(), after: r.hash(),
  };
}

function writeAccepted(w, { opening, quality, credit, gain, after }, version) {
  w.u16(version);
  writeReveal(w, opening);
  if (typeof quality !== 'bigint' || BigInt.asIntN(64, quality) !== quality) throw invalid();
  w.u64(BigInt.asUintN(64, quality));
  w.u64(credit);
  w.u64(gain);
  w.hash(after);
}

function readImprovement(r, version) {
  const fields = readFields(r, improvementFields);
  expectVersion(r, 1);
  const delay = readList(r, 1024, 32, readHash);
  const registrationRoot = r.hash();
  const edits = readList(r, Number.MAX_SAFE_INTEGER, 287, input => readAccepted(input, version));
  if (!delay.length || !edits.length) throw invalid();
  return { ...fields, delay, registrationRoot, edits };
}

function writeImprovement(w, value, version) {
  if (!value.delay.length || !value.edits.length) throw invalid();
  writeFields(w, improvementFields, value);
  w.u16(1);
  writeList(w, value.delay, 1024, writeHash);
  w.hash(value.registrationRoot);
  writeList(w, value.edits, Number.MAX_SAFE_INTEGER, (out, edit) => writeAccepted(out, edit, version));
}

const readU64 = r => r.u64();
const writeU64 = (w, n) => w.u64(n);
const readU32 = r => r.u32();
const writeU32 = (w, n) => w.u32(n);
function readScore(r) { return { value: r.u64(), checks: readList(r, 4, 8, readU64) }; }
function writeScore(w, score) {
  w.u64(score.value);
  writeList(w, score.checks, 4, writeU64);
}

const F = 1n << 32n;
function checkItem(item, comparison, position, active, safety = false) {
  const { kind } = item;
  if (item.comparison !== comparison || item.position !== position || !Number.isInteger(kind) || kind < 0) throw invalid();
  if (safety) {
    let remaining = Number(position);
    const stored = DRAW_QUOTAS.findIndex(quota => (remaining -= quota) < 0);
    if (stored === -1 ? position >= SAFETY_ROWS || kind !== 26 ||
        item.ordinal !== Number(position - ROWS_PER_COMPARISON) : kind !== stored) throw invalid();
  } else if (active && position >= ROWS_PER_COMPARISON ? kind !== 25 : kind > 24) throw invalid();
  for (const { value, checks } of [item.baseline, item.child]) {
    const count = kind === 16 ? 2 : kind === 9 || kind === 15 ? 1 : 0;
    const max = kind < 7 ? 128n * 525n * F : F;
    if (value < 0n || value > max || kind >= 17 && value !== 0n && value !== F ||
        checks.length !== count || checks.some(v => v < 0n || v > F || kind !== 9 && v !== 0n && v !== F)) {
      throw invalid();
    }
  }
  if (item.histories?.some(ids => ids.some(id => !Number.isInteger(id) || id < 0 || id >= 154880))) throw invalid();
}

function checkBodyRow(item, index, group, migrating, active, founding = false) {
  const position = index % group;
  checkItem(item, migrating ? 0n : BigInt(Math.floor(index / group) + 1), active || founding ? BigInt(position) : position,
    active || founding, founding);
}

function bodyWidth({ transition, registrations, improvement, repair }, count, executedMigration, active, width, founding = false) {
  const stored = Number(founding ? SAFETY_ROWS : ROWS_PER_COMPARISON);
  // A standalone repair is one comparison of the founding layout.
  const edits = (improvement ?? repair)?.edits.length ?? 0;
  if (transition === null) {
    if (executedMigration === true || (!edits && count)) throw invalid();
  } else if (registrations.length || edits ||
      !(count === 0 && executedMigration !== true || count === stored && executedMigration !== false)) {
    throw invalid();
  }
  if (!edits) return stored;
  if (founding) {
    if (count !== stored * edits) throw invalid();
    return stored;
  }
  const group = active ? width ?? BigInt(Math.floor(count / edits)) : ROWS_PER_COMPARISON;
  if (typeof group !== 'bigint' || group < ROWS_PER_COMPARISON || group * BigInt(edits) !== BigInt(count)) throw invalid();
  return Number(group);
}

function historyLimit(kind) { return kind === 25 ? 128 * 126 : 64; }

function readItem(r, traceWithoutHistories, active, safety = false) {
  const item = readFields(r, active ? wideItemFields : itemFields);
  if (item.kind > (safety ? 26 : active ? 25 : 24) || safety && item.kind === 25) throw invalid();
  item.baseline = readScore(r);
  item.child = readScore(r);
  item.histories = item.kind < 17 || traceWithoutHistories ? null :
    [readList(r, historyLimit(item.kind), 4, readU32), readList(r, historyLimit(item.kind), 4, readU32)];
  if (item.histories?.some(ids => !ids.length)) throw invalid();
  return item;
}

function writeItem(w, item, traceWithoutHistories, active, safety = false) {
  const generated = item.kind >= 17 && !traceWithoutHistories;
  if (item.kind > (safety ? 26 : active ? 25 : 24) || safety && item.kind === 25 || (generated ?
    item.histories?.length !== 2 || item.histories.some(ids => !Array.isArray(ids) || !ids.length) :
    item.histories !== null)) throw invalid();
  writeFields(w, active ? wideItemFields : itemFields, item);
  writeScore(w, item.baseline);
  writeScore(w, item.child);
  if (item.histories !== null) for (const ids of item.histories) writeList(w, ids, historyLimit(item.kind), writeU32);
}

// The 08 owner supplies a prefix decoder for SignedTx, which is not
// length-prefixed. The callback advances the reader by exactly one SignedTx.
// As on the Rust side, active rules and the checked header govern replay.
// The supplied Python traces omit both history lists on generated rows.
// The explicit archive option reads that variant outside the live codec.
// BlockBody 8 (spec 16) keeps this grammar with Commitment 8 registrations,
// SignedTx 3, Reveal 8 openings and 1552 safety rows per comparison. The
// standalone repair alternative follows the improvement option: one
// Improvement with exactly one opening, never beside an improvement or a
// transition. An optional coverage page ends the body; a scheduled height
// carries none.
function readPage(r) {
  const page = {
    model: r.hash(), from: r.u64(), manifestBytes: r.u64(), chunkCount: r.u64(), chunkBytes: r.u64(),
  };
  checkPage(page);
  return page;
}

// The supplement's share of package_bytes must fit u64.
function checkPage(page) {
  if (!b4a.isBuffer(page.model) || page.model.length !== 32 ||
      [page.from, page.manifestBytes, page.chunkCount, page.chunkBytes].some(n => typeof n !== 'bigint') ||
      page.manifestBytes + page.chunkBytes > 0xffffffffffffffffn) throw invalid();
}

function writePage(w, page) {
  checkPage(page);
  w.hash(page.model);
  w.u64(page.from);
  w.u64(page.manifestBytes);
  w.u64(page.chunkCount);
  w.u64(page.chunkBytes);
}

// Exactly one of transition, improvement and repair at most; a repair lists
// one opening. Registrations never accompany a transition.
function checkModes({ registrations, transition, improvement, repair }) {
  if (repair != null && (improvement !== null || repair.edits.length !== 1) ||
      transition !== null && (improvement !== null || repair != null || registrations.length)) throw invalid();
}

function readBlockBody(r, {
  readSignedTx, traceWithoutHistories = false, executedMigration, registrationLimits,
  version = BLOCK_VERSION, rowsPerComparison,
}, transportOnly = false) {
  const active = version === ACTIVE_VERSION;
  const founding = version === FOUNDING_VERSION;
  if ((active || founding) && traceWithoutHistories) throw invalid();
  // Fixed core, empty declaration, minimum counted authority and sponsor tag.
  const countRegistrations = readCount(r, Number.MAX_SAFE_INTEGER, 244 + 13 + 6 + 1);
  const registrations = [];
  for (let i = 0; i < countRegistrations; i++) {
    const start = r.offset;
    expectVersion(r, version);
    const startHeight = registrationLimits == null ? undefined : view(r.bytes).getBigUint64(start + 42, true);
    const limits = registrationFramingLimits(r.bytes.length - start, registrationLimits, startHeight);
    // The owner decides eligibility for each framed registration.
    const registration = readCommitment(r, limits, false, founding);
    if (!transportOnly) registrations.push(registration);
  }
  const countTransactions = readCount(r, 65536, 12);
  if (transportOnly && countTransactions) {
    expectVersion(r, version - 5);
    checkTxPrefix(r, version - 5);
    return null;
  }
  const transactions = Array.from({ length: countTransactions }, () => {
    const start = r.offset;
    if (!readSignedTx) throw invalid();
    readSignedTx(r);
    const wire = r.bytes.subarray(start, r.offset);
    checkSignedTx(wire, version - 5);
    return wire;
  });
  const transition = readOption(r, readHash);
  const improvement = readOption(r, input => readImprovement(input, version));
  const repair = founding ? readOption(r, input => readImprovement(input, version)) : undefined;
  const body = { registrations, transactions, transition, improvement, ...(founding ? { repair } : {}) };
  checkModes({ ...body, registrations: { length: countRegistrations } });
  const count = readCount(r, Number.MAX_SAFE_INTEGER, active || founding ? 39 : 33);
  if (active && !transportOnly && improvement !== null && rowsPerComparison === undefined) throw invalid();
  const group = bodyWidth(body, count, executedMigration, active, rowsPerComparison, founding);
  // A founding body may end with the 65-byte coverage option after its rows.
  if (founding ? BigInt(r.bytes.length - r.offset) > BigInt(count / group) * SAFETY_PAIR_BYTES + 1n + BigInt(PAGE_BYTES) :
    !active && r.bytes.length - r.offset > count / group * 70984) throw invalid();
  const items = [];
  for (let index = 0; index < count; index++) {
    const row = readItem(r, traceWithoutHistories, active || founding, founding);
    checkBodyRow(row, index, group, transition !== null, active, founding);
    if (!transportOnly) items.push(row);
  }
  if (!founding) return { ...body, items };
  const coverage = readOption(r, readPage);
  if (coverage !== null && transition !== null) throw invalid();
  return { ...body, items, coverage };
}

export function decodeBlockBody(bytes, options = {}) {
  return decode(bytes, frameVersion(options.version ?? BLOCK_VERSION), r => readBlockBody(r, options), options.maxBytes);
}

function checkTxPrefix(r, format) {
  expectVersion(r, format);
  if (r.bytes.length - r.offset < 106) throw invalid();
  r.fixed(50);
  const signer = r.u8();
  if (signer === 1) r.fixed(4);
  else if (signer !== 0 && signer !== 2) throw invalid();
  if (r.bool()) return;
  r.fixed(48);
  if (r.bool()) return;
  const actions = readCount(r, 64, 1);
  if (!actions) throw invalid();
  const tag = r.u8();
  if (format === 3 && (tag === 58 || tag === 59) && actions === 1 && signer === 0) return;
  if (tag > 57 || tag === 40 || tag === 41) throw invalid();
  if (format >= 2 && tag === 55) {
    if (actions !== 1) throw invalid();
    expectVersion(r, 1);
    r.fixed(64);
    checkListProof(r);
  }
}

function checkListProof(r) {
  expectVersion(r, 1);
  const path = { index: r.u64(), count: r.u64() };
  let { index, count } = path;
  if (index >= count) throw invalid();
  let siblings = 0;
  while (count > 1n) {
    if ((index ^ 1n) < count) siblings++;
    index /= 2n;
    count = (count + 1n) / 2n;
  }
  if (r.varint() !== BigInt(siblings)) throw invalid();
  r.fixed(siblings * 32);
  return path;
}

function readDispute(r, version) {
  expectVersion(r, version);
  const active = version !== 2;
  const safety = version === 4;
  const block = r.hash();
  const item = readItem(r, false, active, safety);
  if (!active && item.position >= Number(ROWS_PER_COMPARISON)) throw invalid();
  checkItem(item, item.comparison, item.position, active, safety);
  return { block, item, path: checkListProof(r) };
}

function checkComparisonPage(r, safety = false, query) {
  const block = r.hash();
  r.fixed(96);
  const offset = r.u64();
  const first = r.u64();
  const count = readCount(r, 31, 34 + 39 + 19);
  if (!count) throw invalid();
  let firstPath, previous;
  for (let i = 0; i < count; i++) {
    const { block: target, item, path } = readDispute(r, safety ? 4 : 3);
    if (!b4a.equals(target, block) || item.position !== first + BigInt(i) ||
        (item.comparison === 0n ? offset !== 0n || path.count !== (safety ? SAFETY_ROWS : ROWS_PER_COMPARISON) :
          item.comparison !== offset + 1n) ||
        previous && (previous.comparison !== item.comparison || previous.path.count !== path.count ||
          previous.path.index + 1n !== path.index)) throw invalid();
    firstPath ??= path;
    previous = { comparison: item.comparison, path };
  }
  if (safety) {
    const tail = SAFETY_ROWS - first;
    const full = tail < 31n ? Number(tail) : 31;
    const single = query ? query.key[0] === 1 : count === 1;
    if (firstPath.count % SAFETY_ROWS !== 0n || first >= SAFETY_ROWS ||
        firstPath.index !== offset * SAFETY_ROWS + first || count !== (single ? 1 : full)) throw invalid();
  }
  return { block, path: firstPath };
}

export function checkProofLocation(query, version, bytes) {
  const r = new Reader(bytes);
  let block, path;
  switch (query.kind) {
    case 70:
      if (version === SAFETY_VERSION && bytes.length > SAFETY_DISPUTE_BYTES) throw invalid();
      ({ block, path } = readDispute(r, version === SAFETY_VERSION ? 4 : blockVersion(version) - 4));
      r.finish();
      break;
    case 71:
      expectVersion(r, 1);
      block = r.hash();
      if (!r.blob(1048576).length) throw invalid();
      path = checkListProof(r);
      r.finish();
      break;
    case 72: {
      if (version === SAFETY_VERSION) {
        expectVersion(r, 3);
        ({ block, path } = checkComparisonPage(r, true, query));
        r.finish();
        break;
      }
      if (version !== ACTIVE_VERSION) throw invalid();
      expectVersion(r, 2);
      block = r.hash();
      r.fixed(112);
      const rows = readCount(r, 31, 34 + 39 + 19);
      if (!rows || query.key[0] === 1 && rows !== 1) throw invalid();
      ({ path } = readDispute(r, 3));
      break;
    }
    default: throw invalid();
  }
  if (!b4a.equals(block, query.anchor) || path.index !== query.index) throw invalid();
}

export function checkInlineObject(kind, bytes) {
  switch (kind) {
    case 5: decodeBlockHeader(bytes, wireBlockVersion(bytes)); return;
    case 8: decodeCommitment(bytes, { version: wireTrainingVersion(bytes) }); return;
    case 9: decodeReveal(bytes, wireTrainingVersion(bytes)); return;
  }
  const r = new Reader(bytes);
  switch (kind) {
    case 6: {
      const version = wireBlockVersion(bytes);
      expectVersion(r, version);
      if (readBlockBody(r, { version }, true) === null) return;
      break;
    }
    case 13: {
      const format = r.u16();
      if (format < 1 || format > 3) throw invalid();
      checkTxPrefix(r, format);
      return;
    }
    case 40: {
      expectVersion(r, 1);
      if (r.u8() > 2) throw invalid();
      r.string(120);
      r.fixed(96);
      readOption(r, readHash);
      const n = readCount(r, 64, 32);
      let previous;
      for (let i = 0; i < n; i++) {
        const id = r.hash();
        if (previous && b4a.compare(previous, id) >= 0) throw invalid();
        previous = id;
      }
      r.fixed(21);
      break;
    }
    case 70: {
      const format = view(bytes).getUint16(0, true);
      if (bytes.length > 2648 || format !== 2 && format !== 3 && format !== 4) throw invalid();
      readDispute(r, format);
      break;
    }
    default: return;
  }
  r.finish();
}

const DRAW_QUOTAS = [300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4, 4];

export function checkSafetySelector(r) {
  if (r.u16() !== SAFETY_GENERATOR || r.u8() !== SAFETY_QUOTA) throw invalid();
}

// Draw 1 (prepared), Draw 2 with its Plan (active) or Draw 3 (founding):
// seed and pool, the format's own selectors, then the 1544 original rows.
function checkDraw(r, format, context) {
  expectVersion(r, format);
  r.fixed(64);
  if (format === SAFETY_DRAW_VERSION) {
    // No Plan: the generator and quota of the eight derived jobs.
    if (context) throw invalid();
    checkSafetySelector(r);
  } else if (format === 2) {
    const start = r.offset;
    expectVersion(r, 2);
    const scale = r.u32();
    const count = readCount(r, Number.MAX_SAFE_INTEGER, 1);
    if (count < 32 || scale > 8192 || (scale & (scale - 1)) !== 0) throw invalid();
    const levels = r.fixed(count);
    if (levels.some(level => level > 7)) throw invalid();
    if (context) {
      const { registry, frozenPlan } = context;
      if (registry.length !== count || !registry.some(family => family.enabled) ||
          scale === 1 && registry.some((family, i) => family.enabled && levels[i] > 0) ||
          !b4a.equals(r.bytes.subarray(start, r.offset), frozenPlan)) throw invalid();
    }
  }
  if (r.varint() !== ROWS_PER_COMPARISON) throw invalid();
  const families = new Set();
  const problems = new Set();
  for (const [kind, quota] of DRAW_QUOTAS.entries()) {
    for (let i = 0; i < quota; i++) {
      if (r.u8() !== kind || r.u32() !== i) throw invalid();
      const family = b4a.toString(r.hash(), 'hex');
      const problem = b4a.toString(r.hash(), 'hex');
      const maxStart = kind < 7 ? 2097152 - (kind === 6 ? 2048 : 160) : 0;
      if (families.has(family) || problems.has(problem) || r.u32() > maxStart) throw invalid();
      families.add(family);
      problems.add(problem);
    }
  }
}

export function checkHistoricalObject(kind, bytes, genesis, original, version, drawContext) {
  const r = new Reader(bytes, bytes.length);
  const safety = version === SAFETY_VERSION;
  const tx = safety ? 3 : blockVersion(version) - 5;
  const proof = tx + 1;
  const checkNet = () => {
    if (r.u32() !== original.network || r.u32() !== original.fork) throw invalid();
  };
  switch (kind) {
    case 5: case 6: case 8: case 9:
      expectVersion(r, version);
      if (kind !== 6) checkNet();
      if (kind === 5 && !b4a.equals(r.hash(), genesis)) throw invalid();
      checkInlineObject(kind, bytes);
      return;
    case 13: case 14: case 55: case 67: {
      if (kind === 55) expectVersion(r, proof);
      if (kind === 55 || kind === 67) {
        expectVersion(r, proof);
        r.fixed(32);
      }
      if (kind !== 14) expectVersion(r, tx);
      const prefix = r.offset;
      expectVersion(r, tx);
      checkNet();
      checkTxPrefix(new Reader(bytes.subarray(prefix)), tx);
      return;
    }
    case 31:
      checkDraw(r, safety ? SAFETY_DRAW_VERSION : tx, drawContext);
      break;
    case 56: {
      expectVersion(r, version);
      r.fixed(32);
      const count = readCount(r, 128, 591);
      if (!count) throw invalid();
      for (let i = 0; i < count; i++) {
        const start = r.offset;
        const header = r.fixed(575);
        const format = wireBlockVersion(header);
        const fields = view(header);
        const fork = fields.getUint32(6, true);
        if (fields.getUint32(2, true) !== original.network || !b4a.equals(genesis, header.subarray(10, 42)) ||
            i === count - 1 && (fork !== original.fork || format !== version) || header[574] > 1) throw invalid();
        r.fixed(header[574] ? 3422 : 16);
        decodeBlockHeader(bytes.subarray(start, r.offset), format);
      }
      break;
    }
    case 70:
      if (bytes.length > (safety ? SAFETY_DISPUTE_BYTES : version === ACTIVE_VERSION ? 131168 : 2648)) throw invalid();
      readDispute(r, proof);
      break;
    case 71:
      expectVersion(r, 1);
      r.fixed(32);
      if (!r.blob(1048576).length) throw invalid();
      checkListProof(r);
      break;
    case 72:
      expectVersion(r, tx);
      if (version === BLOCK_VERSION) return; // the historical comparison owner checks each row
      checkComparisonPage(r, safety);
      break;
    default: throw invalid();
  }
  r.finish();
}

function checkSignedTx(wire, format) {
  if (!b4a.isBuffer(wire) || wire.length < 12 || wire.length > 196608 ||
      wire[0] !== format || wire[1] !== 0 || wire[2] !== format || wire[3] !== 0) throw invalid();
}

export function encodeBlockBody(body, {
  maxBytes, traceWithoutHistories = false, executedMigration, registrationLimits,
  version = BLOCK_VERSION, rowsPerComparison,
} = {}) {
  const active = version === ACTIVE_VERSION;
  const founding = frameVersion(version) === FOUNDING_VERSION;
  if (founding && traceWithoutHistories) throw invalid();
  if (active && (traceWithoutHistories || body.improvement !== null && rowsPerComparison === undefined)) throw invalid();
  if (!founding && (body.repair != null || body.coverage != null)) throw invalid();
  return encode(body, version, (w, value) => {
    const { registrations, transactions, transition, improvement, items } = value;
    const repair = value.repair ?? null;
    const coverage = value.coverage ?? null;
    checkModes({ ...value, repair });
    if (coverage !== null && transition !== null) throw invalid();
    const group = bodyWidth({ ...value, repair }, items.length, executedMigration, active, rowsPerComparison, founding);
    writeList(w, registrations, Number.MAX_SAFE_INTEGER, (out, registration) => {
      const limits = registrationFramingLimits(out.limit - out.length, registrationLimits, registration.start);
      out.u16(version);
      writeCommitment(out, registration, limits, false, founding);
    });
    writeList(w, transactions, 65536, (out, transaction) => {
      checkSignedTx(transaction, version - 5);
      out.fixed(transaction, transaction.length);
    });
    writeOption(w, transition, writeHash);
    writeOption(w, improvement, (out, record) => writeImprovement(out, record, version));
    if (founding) writeOption(w, repair, (out, record) => writeImprovement(out, record, version));
    w.varint(items.length);
    const itemStart = w.length;
    for (const [index, item] of items.entries()) {
      checkBodyRow(item, index, group, transition !== null, active, founding);
      writeItem(w, item, traceWithoutHistories, active || founding, founding);
    }
    if (founding ? BigInt(w.length - itemStart) > BigInt(items.length / group) * SAFETY_PAIR_BYTES :
      !active && w.length - itemStart > items.length / group * 70984) throw invalid();
    if (founding) writeOption(w, coverage, writePage);
  }, maxBytes);
}

const paramKey = (file, name) => file + '/' + name;
const inRange = (value, low, high) => value >= low && value <= high;

function checkParameterRows(rows) {
  if (!Array.isArray(rows) || rows.length !== parameterSchema.length) throw invalid();
  const values = new Map();
  // Distinct immutable keys appear in their canonical byte order, independently of value.
  for (const [i, [file, name, low, high, unit]] of parameterSchema.entries()) {
    const row = rows[i];
    const activeVersion = file === 6 && name === 'Version' &&
      row.value === 7n && row.low === 7n && row.high === 7n;
    if (row.file !== file || row.name !== name || row.unit !== unit ||
        typeof row.value !== 'bigint' ||
        (!activeVersion && (row.low !== low || row.high !== high || !inRange(row.value, low, high)))) throw invalid();
    values.set(paramKey(file, name), row.value);
  }
  checkParameterConstraints(values);
}

function checkParameterConstraints(values) {
  const c = name => values.get(paramKey(6, name));
  const r = name => values.get(paramKey(7, name));
  const tx = name => values.get(paramKey(8, name));
  const median = c('Median');
  const register = c('RegisterBlocks');
  const delay = values.get(paramKey(5, 'ExamDelay'));
  const outcome = values.get(paramKey(5, 'OutcomeEnabled')) === 1n;
  if (outcome !== (c('Version') === 7n) || (outcome &&
      (c('SampleNumerator') !== 1n || c('SampleDenominator') !== 32n || c('SampleMin') !== 1n))) throw invalid();
  const trial = c('TrialBlocks');
  const finality = c('Finality');
  const maturity = r('Maturity');
  const winners = c('Winners');
  const retain = c('Retain');
  const earliest = register + delay + c('K') + 2n;
  // The frozen bounds keep all intermediate arithmetic within u128.
  if (!inRange(c('InitialWork'), c('WorkMin'), c('WorkMax')) ||
      median % 2n === 0n || c('WorkWindow') < median ||
      c('BlockDrift') < (median / 2n + 1n) * c('BlockMillis') ||
      earliest > trial || register * c('Registrations') < winners || winners === 0n ||
      c('DeliveryDown') === 0n || c('DeliveryDown') >= c('DeliveryUp') ||
      c('DeliveryUp') > c('DeliveryWindow') || c('UnbondedBudget') > c('ScoreUnit') ||
      !inRange(c('InitialTarget'), c('Floor'), c('TargetMax')) ||
      c('SampleNumerator') > c('SampleDenominator') || maturity <= finality ||
      retain < maturity || retain < finality + 1n || retain < trial + finality ||
      tx('ExamPosts') > 8n || tx('ExamPostBytes') > tx('SignedTxBytes') ||
      c('MessageLimit') < 1048646n) throw invalid();

  const numerator = r('ReporterNumerator');
  const denominator = r('ReporterDenominator');
  if (!inRange(r('BaseInitial'), r('BaseMin'), r('BaseMax')) ||
      r('FeeLimit') !== 2n * r('FeeTarget') || numerator === 0n || numerator >= denominator ||
      denominator > r('ScoreBond') || r('BondFactor') * (denominator - numerator) <= denominator) throw invalid();

  checkMinimumImprovement(c, name => values.get(paramKey(4, name)));
}

// V2 declaration framing and one rank-one Use.
export const MIN_IMPROVEMENT_DECLARATION_BYTES = 13n + 27n;

function checkMinimumImprovement(c, edit) {
  // 06 requires capacity for a first-use Single(Hybrid) improvement.
  const key = 1n + 1952n + 32n;
  const witness = 1n + 3309n + 64n;
  const authority = 2n + 1n + 1n + (1n + key) + 1n + witness;
  const countedAuthority = 2n + authority;
  const header = 591n + 32n + witness;
  const declaration = MIN_IMPROVEMENT_DECLARATION_BYTES;
  const commit = 244n + declaration + countedAuthority + 1n;
  const reveal = 230n + countedAuthority;
  const payload = 76n;
  const segments = c('Segments');
  const countBytes = segments < 128n ? 1n : 2n;
  const body = 2n + 4n + 184n + 2n + countBytes + 32n + 1n + reveal + 56n + 2n + 70984n + segments * 32n;
  const bodyFloor = c('BodyBase') + 1048576n;
  if (key > c('KeyBytes') || witness > c('SigBytes') || authority > c('AuthorityBytes') ||
      header > c('HeaderBytes') || declaration > edit('DeclarationBytes') || commit > c('CommitBytes') ||
      commit + 1n > c('RegistrationBytes') || reveal > c('RevealBytes') || body > bodyFloor ||
      body + header + payload > c('HeaderBytes') + bodyFloor + c('PayloadUnit') ||
      payload > c('PayloadUnit') || edit('TextBytes') < 4n) throw invalid();
}

// NBE row order of distinct keys: file, then the counted name bytes.
function compareKeys(a, b) {
  return a.file - b.file || a.name.length - b.name.length || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
}

// The 193-row founding table in canonical order: the inventory with 06
// Version (8,8,8), the fixed founding rows and the bound money rows.
const foundingSchema = [
  ...parameterSchema.map(([file, name, low, high, unit]) => file === 6 && name === 'Version'
    ? { file, name, low: 8n, high: 8n, unit, money: false }
    : { file, name, low, high, unit, money: false }),
  ...foundingAdditions.map(([file, name, low, high, unit]) => ({ file, name, low, high, unit, money: false })),
  ...moneyRanges.map(([file, name, low, high, unit]) => ({ file, name, low, high, unit, money: true })),
].sort(compareKeys);

function bp(amount, basisPoints) {
  return (amount / 10000n) * basisPoints + (amount % 10000n) * basisPoints / 10000n;
}

// The tiny founding profile, for test networks only, binds these two 10
// rows to 0 and 1 (value = low = high) instead of the production values.
const tinyUpgradeTerms = new Map([[paramKey(10, 'UpgradeBootstrap'), 0n], [paramKey(10, 'UpgradeStreak'), 1n]]);

function checkFoundingRows(rows) {
  if (!Array.isArray(rows) || rows.length !== foundingSchema.length) throw invalid();
  const values = new Map();
  let tinyUpgrade = 0;
  for (const [i, { file, name, low, high, unit, money }] of foundingSchema.entries()) {
    const row = rows[i];
    const tiny = tinyUpgradeTerms.get(paramKey(file, name));
    const bound = money || tiny !== undefined;
    if (row.file !== file || row.name !== name || row.unit !== unit || typeof row.value !== 'bigint' ||
        !(inRange(row.value, low, high) || (tiny !== undefined && row.value === tiny)) ||
        (bound ? row.low !== row.value || row.high !== row.value : row.low !== low || row.high !== high)) {
      throw invalid();
    }
    if (tiny !== undefined && row.value === tiny) tinyUpgrade += 1;
    values.set(paramKey(file, name), row.value);
  }
  // Both upgrade rows come from one profile.
  if (tinyUpgrade !== 0 && tinyUpgrade !== tinyUpgradeTerms.size) throw invalid();
  checkParameterConstraints(values);
  // OutcomeEnabled 0 with the fixed 1/32 sample, W > Finality and the
  // self-report bound on the bound money.
  const c = name => values.get(paramKey(6, name));
  const r = name => values.get(paramKey(7, name));
  const pledge = r('AuthorPledge');
  const finder = [r('FinderMinimum'), bp(pledge, r('SafetyFinderBps'))].reduce((a, b) => a > b ? a : b);
  if (values.get(paramKey(5, 'OutcomeEnabled')) !== 0n || c('SampleNumerator') !== 1n ||
      c('SampleDenominator') !== 32n || c('SampleMin') !== 1n || r('ReviewBlocks') <= c('Finality') ||
      finder + r('RepairPayment') >= pledge) throw invalid();
}

// The 176-row table, or the exact 193-row founding table.
export function decodeParameterTable(bytes) {
  const founding = bytes.length === FOUNDING_TABLE_BYTES;
  if (!founding && bytes.length !== PARAMETER_TABLE_BYTES) throw invalid();
  const schema = founding ? foundingSchema : parameterSchema;
  return decode(bytes, 1, r => {
    if (r.varint() !== BigInt(schema.length)) throw invalid();
    const rows = schema.map(() => ({
      file: r.u8(), name: r.string(MAX_LABEL_BYTES), value: r.u128(),
      low: r.u128(), high: r.u128(), unit: r.string(MAX_LABEL_BYTES),
    }));
    if (founding) checkFoundingRows(rows);
    else checkParameterRows(rows);
    return rows;
  });
}

export function encodeParameterTable(rows) {
  if (Array.isArray(rows) && rows.length === foundingSchema.length) checkFoundingRows(rows);
  else checkParameterRows(rows);
  return encode(rows, 1, (w, value) => {
    w.varint(value.length);
    for (const row of value) {
      w.u8(row.file);
      w.string(row.name, MAX_LABEL_BYTES);
      w.u128(row.value);
      w.u128(row.low);
      w.u128(row.high);
      w.string(row.unit, MAX_LABEL_BYTES);
    }
  });
}

const rewardFields = [
  ['formula', 'u8'], ['coin', 'u128'], ['peak', 'u128'], ['ramp', 'u64'], ['halfLife', 'u64'],
  ['epoch', 'u64'], ['year', 'u64'], ['tailNumerator', 'u64'], ['tailDenominator', 'u64'],
  ['blockPay', 'u128'], ['producerDivisor', 'u64'],
];
const rewardCheckFields = [['height', 'u64'], ['reward', 'u128'], ['closingSupply', 'u128']];

export function rewardTableId(bytes) {
  if (!b4a.isBuffer(bytes) || bytes.length !== REWARD_TABLE_BYTES ||
      bytes[0] !== 2 || bytes[1] !== 0 || bytes[2] !== 2) throw invalid();
  const id = h('reward-table', bytes);
  if (!b4a.equals(id, REWARD_TABLE_ID)) throw invalid();
  return id;
}

export function decodeRewardTable(bytes) {
  rewardTableId(bytes);
  return decode(bytes, 2, r => {
    const table = readFields(r, rewardFields);
    if (r.varint() !== BigInt(RATE_COUNT)) throw invalid();
    table.rates = Array.from({ length: RATE_COUNT }, () => r.u128());
    if (r.varint() !== BigInt(CHECK_COUNT)) throw invalid();
    table.checks = Array.from({ length: CHECK_COUNT }, () => readFields(r, rewardCheckFields));
    return table;
  });
}

export function encodeRewardTable(table) {
  if (!Array.isArray(table.rates) || table.rates.length !== RATE_COUNT ||
      !Array.isArray(table.checks) || table.checks.length !== CHECK_COUNT) throw invalid();
  const bytes = encode(table, 2, (w, value) => {
    writeFields(w, rewardFields, value);
    w.varint(value.rates.length);
    for (const rate of value.rates) w.u128(rate);
    w.varint(value.checks.length);
    for (const check of value.checks) writeFields(w, rewardCheckFields, check);
  });
  rewardTableId(bytes);
  return bytes;
}
