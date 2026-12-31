// A fake node for looking at the dashboard. It serves the real page files with
// the real policy, checks tickets, cookies and CSRF like the node does, and
// answers every operation from made-up data. Loopback only, Node built-ins only.
//
//   node tools/dashboard/fake.mjs [--served today|all] [--scene busy|empty|trouble] [--wait REASON]
//
// `today` marks only the operations this build runs. `all` shows every panel,
// with those of safety.mjs that no node runs yet. `--wait` holds the miner for
// one of the reasons in WAITS.

import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';

import { address, baseFee } from '../../crates/nacre/src/local/dashboard/format.js';
import { digest, objectId, testHash } from '../../crates/nacre/src/local/dashboard/hash.js';
import { KEY_ASKED, KEY_ROWS, TRAINS, keys } from './keys.mjs';
import { FIXTURE, safety } from './safety.mjs';
import { TRAINING, training } from './training.mjs';

const root = fileURLToPath(new URL('../../crates/nacre/src/local/', import.meta.url));
const PAGE = `${root}dashboard/`;
const TODAY = readFileSync(new URL('../../crates/nacre/tests/ops_matrix/production_routes.tsv', import.meta.url), 'utf8').trim().split('\n').map(line => line.split('\t')[0]);
const TERMINAL = ['node/finality-recover', 'chain/dispute', 'exam/open', 'exam/post', 'upgrade/propose', 'upgrade/reject', 'wallet/mining-close', 'wallet/mining-grant', 'wallet/escrow-refund', 'wallet/escrow-release', 'wallet/schedule-cancel', 'wallet/sponsor-sign', 'wallet/stream-cancel', 'wallet/submit',
  'wallet/set-auth', 'wallet/session-key-add', 'wallet/session-key-revoke', 'wallet/recovery-start', 'wallet/recovery-cancel', 'wallet/recovery-finish', 'wallet/close-account', 'wallet/stake', 'wallet/unstake', 'wallet/withdraw', 'wallet/name-register', 'wallet/name-renew', 'wallet/name-transfer', 'wallet/name-set-target',
  'wallet/asset-create', 'wallet/asset-mint', 'wallet/asset-burn', 'wallet/asset-set-authority', 'wallet/tab-redeem', 'serve/provider-register', 'serve/provider-update', 'serve/dispute'];
const TYPES = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', svg: 'image/svg+xml', woff2: 'font/woff2', txt: 'text/plain; charset=utf-8', md: 'text/plain; charset=utf-8' };
const ASSETS = new Map([...readFileSync(`${root}dashboard.rs`, 'utf8').matchAll(/"(\/[^"]*)" (?:HTML|CSS|JS|"[^"]+") => "([^"]+)"/g)].map(m => [m[1], m[2]]));

/** Changes the page confirms like a payment, though they cost nothing. */
export const ASKED = ['approval/approve', 'approval/deny', 'wallet/new-account', 'work/mining-start', 'work/mining-stop', ...TRAINING, ...KEY_ASKED];

/** Why a running miner holds its work, with what the rest of the node says then. The log line is the node's own. */
export const WAITS = {
  'no-transport': { alone: true, follow: 'waiting-for-peer', log: ['warn', 'Mining waits: the transport is not running.'] },
  'no-peer': { alone: true, follow: 'waiting-for-peer', log: ['warn', 'Mining waits: no usable peer.'] },
  'not-following': { follow: 'cancelled', log: ['warn', 'Mining waits: the sync job is not running.'] },
  'catching-up': { lag: 3, log: ['info', 'Mining waits: the peers have not yet confirmed the checked head.'] },
  'resource-limit': { memory: 7_900_000_000, log: ['warn', 'Mining waits: the service is at its resource cap.'] },
};

const token = () => randomBytes(32).toString('base64url');
const hash = text => createHash('sha256').update(String(text)).digest('hex');
const Z = '0'.repeat(64);
const NET = { network: 4, fork: 0 };
const COIN = 100000000n;

/** Records in the node's own encoding. */
const le = (value, width) => { const out = Buffer.alloc(width); let rest = BigInt(value); for (let i = 0; i < width; i += 1) { out[i] = Number(rest & 255n); rest >>= 8n; } return out; };
const [u8, u16, u32, u64, u128] = [1, 2, 4, 8, 16].map(width => value => le(value, width));
const hex = value => Buffer.from(value, 'hex');
const size = value => { const out = []; let rest = value; do { out.push((rest & 127) | (rest > 127 ? 128 : 0)); rest >>= 7; } while (rest); return Buffer.from(out); };
const list = rows => Buffer.concat([size(rows.length), ...rows]);
const text = value => Buffer.concat([size(Buffer.byteLength(value)), Buffer.from(value)]);
const some = value => Buffer.concat([u8(1), value]);
const NONE = u8(0);
const hybrid = seed => Buffer.concat([u8(0), Buffer.alloc(1952, seed), Buffer.alloc(32, seed)]);
const wire = (...parts) => Buffer.concat(parts);

/** Session key 0 pays 200 NACRE a day, 12.5 of it spent. The record keeps the price it was made at, 1000 a byte. */
const ACTS = [0n, 9n, 10n, 11n, 12n, 13n, 16n, 17n, 19n, 20n, 22n, 23n, 24n, 36n, 37n, 39n].reduce((all, tag) => all | (1n << tag), 0n);
const sessionRecord = (head, asset, { lane = 2, acts = ACTS, to = null, day = 200n, spent = 1250000000n } = {}) => wire(u16(1), Buffer.alloc(32), u128(1000), u128(1), u64(1), hybrid(7), NONE, u64(head + 900), list([wire(hex(asset), u128(day * COIN))]), to ? some(list(to.map(hex))) : NONE,
  u64(acts), u16(lane), list([]), list([wire(...Array.from({ length: 144 }, (_, i) => wire(u64(i === 5 ? head - 9 : 0), u128(i === 5 ? spent : 0))))]));
/** `keys` null proves that the chain has no such account. */
const balanceProof = (block, keys, next = 14) => {
  const leaf = wire(u16(1), some(wire(u8(0), hybrid(3))), u128(1n), u128(1n), ...Array.from({ length: 16 }, (_, i) => u64(i === 2 ? next : i)), u32(keys ?? 0), u64(1));
  return wire(u16(2), hex(block), u16(2), Buffer.alloc(32), u128(0), u128(0), u128(0), u8(0), u128(3), Buffer.alloc(32), u16(1), Buffer.alloc(32), keys === null ? NONE : some(wire(size(leaf.length), leaf)));
};

/** A signed transaction with one action. The network puts a version around the signed part. */
const signedTx = (sender, action, master = false) => wire(u16(1), u16(1), u32(NET.network), u32(NET.fork), hex(sender), u16(master ? 0 : 2), u64(13), master ? u8(0) : wire(u8(1), u32(0)), NONE,
  u128(6), u128(0), u64(600000), u64(99999), NONE, list([action]), list([]), list([wire(u8(0), Buffer.alloc(3373, 4))]), NONE);

function manifest(served) {
  const rows = readFileSync(`${root}manifest/rows.rs`, 'utf8');
  const operations = {};
  for (const [, role, name, fields, output] of rows.matchAll(/op!\((\w) "([^"]+)" \[([\s\S]*?)\] => ([\s\S]*?)(?:;[^)]*)?\),\n/g)) {
    const [, form, result] = /(\w+)\(([^)]*)\)/.exec(output);
    const list = [...fields.matchAll(/(\w+): (\()?"([^"]+)"/g)].map(m => ({ name: m[1], schema: m[3], required: !m[2] }));
    const job = form === 'Job' || form === 'StoredCollection';
    if (form === 'Page') list.push({ name: 'limit', schema: 'U', required: false }, { name: 'cursor', schema: 'Text', required: false });
    operations[name] = { role, money: 'STPH'.includes(role), result: result.replaceAll('"', ''), job, served: role !== 'H' && (served === 'all' || TODAY.includes(name)), terminal: TERMINAL.includes(name), fields: list };
  }
  for (const [, name, role = 'S'] of rows.matchAll(/(?:tagged|bounty)\("([^"]+)", (?:(\w), )?\d+\)/g)) {
    operations[name] = { role, money: true, result: 'Id', job: false, served: role !== 'H' && (served === 'all' || TODAY.includes(name)), terminal: TERMINAL.includes(name), fields: [{ name: 'submit', schema: 'Submit', required: true }, { name: 'action', schema: 'Wire<Action>', required: true }] };
  }
  operations['wallet/actions'] = { ...operations['wallet/send'], fields: [{ name: 'submit', schema: 'Submit', required: true }, { name: 'actions', schema: '[Wire<Action>,64]', required: true }] };
  if (served !== 'all') return { version: '0.0.1', operations };
  const landed = Object.keys({ ...FIXTURE, ...KEY_ROWS }).filter(name => operations[name]);
  if (landed.length && !manifest.told) console.log(`In the manifest now, so its fixture in safety.mjs or keys.mjs can go: ${landed.join(', ')}`);
  manifest.told = true;
  // The page shows the version in its corner, so every picture says that this is sample data.
  return { version: '0.0.1, sample data', operations: { ...FIXTURE, ...KEY_ROWS, ...operations } };
}

/** `better` lists the only blocks that made the model better, as blocks before the start. Without it about every fifth one did. */
function world(scene, served, message = { role: 'assistant', content: 'Hello.' }, better = null, unpaid = false) {
  let head = scene === 'empty' ? 0 : 51234;
  const base = head;
  const born = Date.now();
  // After a switch the blocks above `split` are other blocks, made by someone else.
  let split = null;
  const replaced = height => split !== null && height > split;
  const at = height => ({ ...NET, height: String(height), block_id: hash(`block ${height}${replaced(height) ? ' b' : ''}`) });
  const improved = height => (better ? better.includes(base - height) : height > 0 && Number.parseInt(hash(`gain ${height}`).slice(0, 4), 16) % 5 === 0);
  const improvements = height => (better ? better.filter(ago => base - ago <= height).length : Math.floor(height / 5.2));
  const jobs = new Map();
  const DOES = { agent: 'work/agent-start', verify: 'verify/block', pull: 'model/pull', export: 'model/export', build: 'work/build', 'older build': 'work/build' };
  const results = new Map();
  const lists = new Map();
  const store = (type, bytes) => {
    const id = hash(bytes);
    results.set(id, Buffer.from(bytes));
    return { id, bytes: String(Buffer.byteLength(bytes)), type };
  };
  const finish = (kind, value) => {
    const inner = store(kind, JSON.stringify(value));
    return store('Artifact', JSON.stringify({ kind, at: at(head), parts: '1', bytes: inner.bytes, digest: inner.id }));
  };
  const job = (seed, state, done, total, result = null, error = null) => jobs.set(hash(seed), { job_id: hash(seed), state, done: String(done), total: String(total), at: at(head), result, error, operation: DOES[seed] ?? null });
  if (scene !== 'empty') {
    job('agent', 'running', 6, 10);
    job('verify', 'complete', 1544, 1544, finish('Verdict', { at: at(base - 1), valid: true, detail: 'All sampled items match.' }));
    job('pull', 'complete', 4100, 4100, finish('Release', { height: base }));
    job('export', 'failed', 12, 40, null, 'limit-exceeded');
    for (const [seed, height] of [['build', base], ['older build', base - 6]]) {
      const made = store('EditPayload', Buffer.from(`${seed} ${'.'.repeat(24000)}`));
      job(seed, 'complete', 1, 1, store('Artifact', JSON.stringify({ kind: 'EditPayload', at: at(height), parts: '1', bytes: made.bytes, digest: made.id })));
      jobs.get(hash(seed)).at = at(height);
    }
  }
  const me = hash('operator account');
  const other = hash('other account');
  // Addresses watched here never received anything.
  const watched = [];
  const fresh = account => account !== me && [...data.made, ...watched].some(item => item.account === account);
  const header = height => {
    const bytes = Buffer.alloc(574);
    bytes.writeUInt16LE(6, 0);
    bytes.writeBigUInt64LE(BigInt(height), 42);
    // The newest block of the start is four minutes old, and one that arrives later is new.
    let time = born - 240000 - (base - height) * 600000;
    if (height < base) time += (Number.parseInt(hash(`time ${height}`).slice(0, 6), 16) % 500000) - 250000;
    else if (height > base) time = born;
    bytes.writeBigUInt64LE(BigInt(time), 82);
    bytes.writeBigUInt64LE(904213n, 90);
    Buffer.from(producer(height), 'hex').copy(bytes, 98);
    Buffer.from(hash(`model ${improvements(height)}`), 'hex').copy(bytes, 258);
    bytes.writeUInt32LE(height % 7, 322);
    bytes.writeBigUInt64LE(BigInt(improved(height) ? 400 + (Number.parseInt(hash(height).slice(0, 4), 16) % 2600) : 0), 462);
    bytes.writeBigUInt64LE(BigInt(improvements(height)), 478);
    bytes.writeBigUInt64LE(BigInt(9 + (height % 7) * 3700 + (improved(height) ? 1_400_000 + (Number.parseInt(hash(`size ${height}`).slice(0, 5), 16) % 900_000) : 0)), 518);
    return bytes;
  };
  const release = height => wire(u16(1), u32(NET.network), u32(NET.fork), hex(at(height).block_id), u64(height), hex(hash(`model ${improvements(height)}`)));
  const offer = i => wire(u16(1), u32(NET.network), u32(NET.fork), hex(hash(`provider ${i}`)), u64(i), hex(hash(`peer ${i}`)), list([release(base - 3 * i)]), u128(COIN / BigInt(4 + i)), u128(COIN + BigInt(i) * (COIN / 5n)), u32(131072), u32(4096 * i), u32(4), u64(base + 90 * i), Buffer.alloc(3375));
  const receiptOf = (height, i) => wire(u16(1), hex(hash(`tx ${height} ${i}`)), u8(i === 2 ? 1 : 0), i === 2 ? some(u16(0)) : NONE, u64(120000 + i), u128(346128 + i), u128(i ? 1000 : 0), list([]));
  const change = (title, bit, start) => wire(u16(1), u8(0), text(title), hex(hash('spec')), hex(hash('rules')), hex(hash('next rules')), NONE, list([]), u8(bit), u64(start), u64(start + 12096), u32(1));
  const changes = [['Longer context for graded tests', 2, base - 5000], ['Cheaper storage for names', 5, base - 900], ['Second scoring sample', 7, base - 9000]].map(([title, bit, start]) => ({ bit, start, bytes: change(title, bit, start) }));
  const proposals = () => changes.filter(({ bit }) => !(data.ended && bit === 5)).map(({ bytes }) => keep('Proposal', bytes));
  // One bounty in each stage. The sample test is one text of 129 zeros.
  const tests = testHash(Buffer.concat([u16(1), list([wire(list(Array.from({ length: 129 }, () => u32(0))), u32(1))])]));
  const tag = i => wire(u64(base - 12), u64(i), hex(hash(`landed ${base - (i ? 100 : 31)}`)), hex(i ? me : other), Buffer.alloc(96, i));
  const BOUNTIES = [['open', 12, 20, 0, []], ['waiting', -2, 6, 1, []], ['shown', -9, -1, 2, [2400n, 1200n]], ['silent', -20, -12, 0, []]];
  const bounties = BOUNTIES.map(([name, until, show, tags, gains]) => ({ id: hash(`bounty ${name}`), show: base + show, revealed: gains.length > 0, amount: name === 'open' ? 500n * COIN : 10n * COIN + 1n,
    bytes: wire(u16(2), hex(other), u128(1000), u128(589000), hex(other), u128(name === 'open' ? 500n * COIN : 10n * COIN + 1n), hex(tests), u128(900000), u64(1200), u64(base + until), u64(base + show), list(Array.from({ length: tags }, (_, i) => tag(i))), u8(gains.length ? 1 : 0), list(gains.map(u64))) }));
  const keep = (type, bytes) => store(type, bytes);
  const pageJob = (kind, rows) => { const id = hash(`${kind} ${jobs.size}`); lists.set(id, rows); jobs.set(id, { job_id: id, state: 'complete', done: '1', total: '1', at: at(head), result: finish(kind, rows), error: null, operation: kind === 'Page<Entry>' ? 'model/diff' : 'model/slices-preview' }); return { job_id: id }; };
  const trials = (top = head) => Array.from({ length: scene === 'empty' ? 0 : 17 }, (_, i) => {
    const a = top - 16 + i;
    return { anchor: at(a - 1).block_id, start: String(a), trial: '0', seal: String(a + 1), draw_height: String(a + 4), first: String(a + 7), last: String(a + 17) };
  });
  const entry = (height, kind, units, account = me, unlock = null) => ({ at: at(height), id: hash(`${kind} ${height}`), kind, account, asset: Z, amount: String(units), unlock: unlock === null ? null : String(unlock) });
  const rewards = [];
  for (let height = scene === 'empty' ? base : base - 1400; height < base; height += 1) {
    if (height % 29 === 0) rewards.push(entry(height, 'block-pay', 25000000n, me, height + 100));
    if (height % 87 === 0) rewards.push(entry(height, 'producer-cut', 42000000n, me, height + 100), entry(height, 'tips', 1200000n, me, height + 100));
    if (height % 233 === 0) rewards.push(entry(height, 'author', 180000000n, me, height + 100));
  }
  rewards.reverse();
  /** Who mined a block: this wallet every third one, or someone else after a switch. */
  const producer = height => (replaced(height) ? hash('branch producer') : height % 3 ? other : me);
  /** What the miner of each of the newest blocks got. The older ones are in `rewards`. */
  const mined = account => Array.from({ length: Math.min(head, 60) }, (_, i) => head - i).filter(height => producer(height) === account && height % 29).flatMap(height => [
    entry(height, 'block-pay', 25000000n, account, height + 100), ...(improved(height) ? [entry(height, 'producer-cut', 42000000n, account, height + 100)] : [])]);
  /** The node counts the blocks in the chain that paid an account, also while its miner is off. */
  const won = account => [...mined(account), ...(account === me ? rewards : [])].filter(row => row.kind === 'block-pay').length;
  const metric = (name, value, unit) => ({ at: at(head), name, value: String(value), unit });
  const scaled = (name, coefficient, exponent, unit) => [metric(`${name}.coefficient`, coefficient, unit), metric(`${name}.exponent`, exponent, 'power-of-two')];
  const budget = [
    metric('block.slots', 32, 'slots'),
    ...scaled('capacity.landing.score', 2_000_000_000_000, 3, 'raw-work'), metric('delivery.score', 9_812_004_113_920, 'raw-work'),
    ...scaled('capacity.landing.data', 1_048_576, 4, 'bytes'), metric('delivery.data', 15_728_640, 'bytes'),
    ...scaled('capacity.landing.positions', 4_194_304, 2, 'positions'), metric('delivery.positions', 5_033_164, 'positions'),
    ...scaled('capacity.landing.registration', 256, 0, 'registrations'), metric('delivery.registration', 11, 'registrations'),
    ...scaled('capacity.next.score', 2_000_000_000_000, 3, 'raw-work'), metric('work.forward-reserve', 36_000_000_000_000_000, 'raw-work'), metric('work.next-score-budget', 40_000_000_000_000_000n, 'raw-work'),
    metric('capacity.next-update', head + 782, 'work-height'),
    metric('checks.pairs', 4, 'comparisons'), metric('checks.rows', 196, 'rows'),
    ...[['short-loss', 30, 512], ['long-loss', 2, 8], ['graded', 16, 1000], ['generation', 1, 24]].flatMap(([name, used, quota]) => [metric(`checks.sampled.${name}`, used, 'rows-per-comparison'), metric(`checks.quotas.${name}`, quota, 'rows-per-comparison')]),
    metric('scorer.cpu.available', 1, 'boolean'), metric('scorer.cpu.throughput', 412, 'scored-tokens-per-second'), metric('scorer.metal.available', 1, 'boolean'), metric('scorer.metal.throughput', 1935, 'scored-tokens-per-second'),
    metric('block.package.parts.checked', 12, 'parts'), metric('block.package.parts.available', 12, 'parts'), metric('audit.lag', 2, 'work-blocks'), metric('scorer.hardware-throughput', 1935, 'scored-tokens-per-second'),
    metric('process.startup.peak-rss', 3_412_000_000, 'bytes'), metric('process.startup.held-work-memory', 268_435_456, 'bytes'),
    metric('model.H', 1024, 'channels'), metric('model.layers', 16, 'layers'),
    ...Array.from({ length: 16 }, (_, i) => [
      metric(`model.layer.${i}.h`, 1024, 'channels'), metric(`model.layer.${i}.feed-forward.width`, i < 3 ? 4096 : 768 + 64 * (i % 5), 'channels'),
      metric(`model.layer.${i}.experts.allocated`, i < 3 ? 0 : 32, 'slots'), metric(`model.layer.${i}.experts.enabled`, i < 3 ? 0 : 8 + ((i * 7) % 12), 'slots'),
      metric(`model.layer.${i}.bypass`, i === 15 ? 1 : 0, 'boolean'), metric(`model.layer.${i}.attention.${i % 4 ? 'linear' : 'sparse'}`, 1, 'boolean'),
    ]).flat(),
  ];
  const trouble = scene === 'trouble';
  const service = { enabled: false, account: me, epoch: '3', price_in: String(COIN / 5n), price_out: String(COIN), tabs: '3' };
  /** What the operator agreed to in the service file. */
  const agreed = { price_in: service.price_in, price_out: service.price_out };
  // What accounts here locked. The IDs follow from the known transactions.
  const lockRow = (name, kind, space, creator, to, coins, height, more = {}) => ({ at: at(head), id: objectId(hash(name), 0, space), kind, creator, to, asset: Z, amount: String(coins * COIN), height: String(height), domain_hash: null, digest: null, arbiter: null, settled: data.settled.has(name), ...more });
  const lockRows = () => [
    lockRow('time lock tx', 'time-lock', 4, me, other, 3n, base - 100), lockRow('late lock tx', 'hash-lock', 4, me, other, 8n, base - 50, { domain_hash: true, digest: hash('unknown') }),
    lockRow('escrow tx', 'escrow', 5, me, other, 40n, base + 2000, { arbiter: hash('arbiter') }), lockRow('old lock tx', 'time-lock', 4, me, other, 1n, base - 900, { settled: true })];
  const paying = (name, kind, space, creator, to, coins, total, collected, terms) => ({ at: at(head), id: objectId(hash(name), 0, space), kind, creator, to, asset: Z, amount: String(coins * COIN), collected: String(collected), payment_deposit: String(total * COIN), storage_deposit: '250000', terms });
  const payingRows = () => [
    paying('stream tx', 'stream', 6, me, other, 1000n, 1000n, 125n * COIN, { start: String(base - 2000), end: String(base + 6000), cliff: String(base - 1000) }),
    paying('salary tx', 'schedule', 18, other, me, 50n, 600n, 100n * COIN, { first: String(base - 400), every: '144', count: '12' }),
    { ...paying('unit stream tx', 'stream', 6, other, me, 0n, 0n, 250, { start: String(base - 400), end: String(base + 600), cliff: String(base - 400) }), asset: hash('asset'), amount: '1000', payment_deposit: '1000' }].filter(row => !data.over.has(row.id));
  const held = (kind, id, deposit, record) => ({ at: at(head), kind, id, state: { depositor: me, deposit: String(deposit), record } });
  const holdings = () => [
    held('stake', hash('stake'), 164000, { owner: me, provider: false, amount: String(25n * COIN), delay: '1008', release: null, withdrawal_height: '99999999' }),
    held('stake', hash('asked stake'), 164000, { owner: me, provider: true, amount: String(5n * COIN), delay: '100', release: String(base + 40), withdrawal_height: String(base + 40) }),
    held('stake', hash('free stake'), 164000, { owner: me, provider: false, amount: String(2n * COIN), delay: '100', release: String(base - 60), withdrawal_height: String(base - 60) }),
    held('name', hash('name'), 181000, { name: 'coffee-bar', owner: me, target: other, expiry: String(base + 900), grace_end: String(base + 5220) }),
    held('name', hash('old name'), 179000, { name: 'old-shop', owner: me, target: me, expiry: String(base - 20), grace_end: String(base + 4300) }),
    held('asset', hash('asset'), 206000, { kind: 'fungible', decimals: 2, cap: '1000000', authority: me, metadata: hash('about'), outstanding: '25000', issued: '0' }),
    held('asset-balance', hash('balance'), 162000, { account: me, asset: hash('asset'), amount: '25000' }),
    held('unique-item', hash('item'), 0, { asset: hash('stamps'), item: '7', owner: me, metadata: hash('stamp 7') })];
  /** The posts of this page. The trial from base - 1 takes openings in the next blocks. One opening failed, one deposit comes back, one post waits for a block. */
  const post = id => ({ at: at(head), id, state: 'assigned', seal: at(base - 2), seal_attempts: '1', assigned: String(base - 1), first_open: String(base + 1), last_open: String(base + 2), opening: null, forfeit: String(base + 16), return: String(base + 116), deposit: '1300000',
    ...(id === hash('failed opening') && { state: 'opening-reverted', opening: at(base) }), ...(id === hash('returned') && { state: 'return-scheduled', opening: at(base) }), ...(id === hash('fresh post') && { state: 'seal-queued', seal: null, seal_attempts: null, assigned: null, first_open: null, last_open: null, forfeit: null, return: null, deposit: null }) });
  /** Some lists need an approval of the account for this page. */
  const own = (account, rows) => { if (account !== me) throw { code: 'permission-denied', message: 'The approved scope does not allow this operation.', hint: '' }; return rows; };
  const start = (name, total = 40) => {
    const id = hash(`${name} ${jobs.size}`);
    jobs.set(id, { job_id: id, state: 'running', done: '0', total: String(total), at: at(head), result: null, error: null, operation: name });
    return { job_id: id };
  };
  const ended = (name, result) => { const id = hash(`${name} ${jobs.size}`); jobs.set(id, { job_id: id, state: 'complete', done: '1', total: '1', at: at(head), result, error: null, operation: { import: 'jobs/import', dispute: 'verify/dispute', relay: 'chain/relay-dispute', check: 'work/check-local', Release: 'model/release', Patch: 'model/patch', serve: 'serve/start', request: 'serve/request', chat: 'chat/complete' }[name] }); return { job_id: id }; };
  const published = (input, kind, bytes) => {
    if (input.publish && trouble) throw { code: 'permission-denied', message: 'The approved scope does not allow this operation.', hint: '' };
    const made = store(kind, Buffer.alloc(bytes, 5));
    return ended(kind, store('Artifact', JSON.stringify({ kind, at: at(head), parts: '1', bytes: made.bytes, digest: made.id })));
  };
  const pick = source => (source.head ? head : Number(source.height ?? source.at.height));
  // Three transactions with a known content. Any other ID is a plain payment.
  const opened = base - 12;
  const lasting = (tag, from, to, units, ...heights) => signedTx(from, wire(u8(tag), hex(Z), u128(units), hex(to), ...heights.map(u64)));
  const known = new Map([
    [hash('stream tx'), lasting(16, me, other, 1000n * COIN, base - 2000, base + 6000, base - 1000)],
    [hash('salary tx'), lasting(19, other, me, 50n * COIN, base - 400, 144, 12)],
    [hash('time lock tx'), lasting(9, me, other, 3n * COIN, base - 100)],
    [hash('secret lock tx'), signedTx(other, wire(u8(10), hex(Z), u128(8n * COIN), hex(me), u8(0), createHash('sha256').update('open sesame').digest(), u64(base + 300)))],
    [hash('spaced lock tx'), signedTx(other, wire(u8(10), hex(Z), u128(COIN), hex(me), u8(0), createHash('sha256').update('open sesame ').digest(), u64(base + 300)))],
    [hash('late lock tx'), signedTx(me, wire(u8(10), hex(Z), u128(8n * COIN), hex(other), u8(1), hex(hash('unknown')), u64(base - 50)))],
    [hash('escrow tx'), signedTx(me, wire(u8(13), hex(Z), u128(40n * COIN), hex(other), hex(hash('arbiter')), u64(base + 2000)))],
    [hash('failed tx'), lasting(16, me, other, COIN, base, base + 10, base)],
    [hash('shared escrow tx'), signedTx(other, wire(u8(13), hex(Z), u128(6n * COIN), hex(hash('client 1')), hex(me), u64(base + 2000)))],
  ]);
  let looked = null;
  let polls = 0;
  // The sentences of the node, word by word. records.json holds the node's own samples.
  const RULES = {
    coming: ({ id, at: height }) => `Upgrade ${id.slice(0, 8)} is locked in. Activation at ${height}.`,
    lacking: ({ id, at: height }) => `Upgrade ${id.slice(0, 8)} is locked in for activation at ${height}, but this software lacks support for 7:BaseMax, 6:TrialBlocks. Upgrade before ${height} or decide on rejection.`,
    stopped: ({ id, at: height }) => `Stopped before activation ${height}: missing rules for upgrade ${id.slice(0, 8)} (7:BaseMax, 6:TrialBlocks). Serving the last checked state read-only until this software supports them, or record a rejection with nacre upgrade reject ${id}.`,
    refused: ({ id, at: height }) => `Upgrade ${id.slice(0, 8)} is rejected locally at ${height}. This node follows the split domain from that height. Selected split ${hash('split')}.`,
  };
  const sources = () => ['archive-one', 'archive-two', 'archive-three'].map((identity, i) => ({ identity, minimum: 'sample', response: i === 2 ? null : { challenge: hash('challenge'), genesis: at(0).block_id, split: null, at: at(head), boundary: at(i ? 40000 : 0), mode: i ? 'sample' : 'all', checked: true, custody: !i, available: true }, error: i === 2 ? 'unavailable' : null }));
  const worked = (tx, failed) => wire(u16(1), hex(tx), u8(failed ? 1 : 0), failed ? some(u16(0)) : NONE, u64(181000), u128(543000), u128(0), list([]));
  const STATES = ['unmined', 'superseded', 'selected', 'superseded', 'superseded', 'selected', 'reversed', 'superseded', 'abandoned', 'selected'];
  const work = Array.from({ length: scene === 'empty' ? 0 : 32 }, (_, i) => {
    const [state, height] = [i ? STATES[i % 10 || 1] : 'unmined', head - 1 - Math.floor(i / 2) * 3];
    const [backed, cut] = [i % 3 === 1, i % 3 ? 42000000n : 0n];
    const award = 25000000n + cut + 1200000n;
    return { job: String(212 - i), parent: at(height), payout: me, grant: backed ? hash('grant') : null, template: hash(`work ${i}`), mode: cut ? (backed ? 'backed' : 'full') : 'rowless', block_pay: '25000000', gross: String(cut * 5n), cut: String(cut), authors: String(cut * 4n), tips: '1200000',
      producer_award: String(award), award_unlock: String(height + 101), exposure: backed ? String(COIN) : '0', required: backed ? String(COIN) : '0', bond: backed ? String(COIN) : '0', parent_free: backed ? String(15n * COIN) : null, post_tx_free: backed ? String(15n * COIN) : null, bond_return: backed ? String(height + 101) : null, warning: '',
      mined: ['selected', 'reversed'].includes(state) ? at(height + 1).block_id : null, state, forfeited_producer_award: state === 'reversed' ? String(award) : '0', forfeited_author_pool: state === 'reversed' ? String(cut * 4n) : '0' };
  }).reverse();
  /** The block of the one edit that a branch switch can take away. */
  const undone = base - 55;
  const edits = () => [[2, 'live'], [31, 'landed'], [55, 'forfeited'], [90, 'cancelled'], ...Array.from({ length: 34 }, (_, i) => [100 + 13 * i, i % 7 === 3 ? 'forfeited' : i % 11 === 5 ? 'cancelled' : 'landed'])]
    .map(([ago, kind]) => ({ height: base - ago, row: entry(base - ago, kind, kind === 'cancelled' ? 0n : 1100n) })).filter(({ height, row }) => !(data.undone && height === undone) && row.id !== data.erased);
  /** Edits from before the list of this page, and one of someone else. */
  const older = [['older edit', 7617], ['repairing edit', 2817], ['oldest edit', 29017], ['faulty edit', 3117]].map(([name, ago]) => ({ height: base - ago, row: { ...entry(base - ago, 'landed', 1100n), id: hash(name) } }));
  const every = () => [...edits(), ...older];
  const votes = new Map([[2, ['started', 7210000n, 9900000n]], [5, ['started', 9300000n, 9900000n]], [7, ['locked-in', 9100000n, 9900000n]]]);
  const peers = Array.from({ length: scene === 'empty' ? 0 : 23 }, (_, i) => ({ key: hash(`peer ${i}`), up: i % 9 !== 8, via_relay: i % 5 === 4 }));
  const tab = (provider, deposit, expiry) => wire(hex(provider), u128(deposit), u64(expiry), size(1985), hybrid(9)).toString('base64url');
  const prepaid = [[hash('provider 2'), 8n, 700], [hash('provider 3'), 3n, -20], [hash('provider 4'), 2n, -400]];

  const lag = () => (trouble ? 5 : WAITS[data.waits]?.lag ?? 0);
  const idle = () => WAITS[data.waits]?.follow ?? data.idle;
  const data = {
    /** The price of a byte on the chain now. A session key keeps the one it was made at. */
    price: 1000,
    settled: new Set(),
    over: new Set(),
    /** Files the node took over. */
    imported: new Set(),
    /** Operations set to fail, with the fixture error code each one answers. */
    failing: new Map(),
    /** Tab keys the node made that no tab uses yet. */
    keys: [],
    /** The next number of lane 2. A payment takes it when its block arrives. */
    next: 14,
    queued: false,
    /** Counted under the approval of this page, like the node does. */
    used: { requests: 3, fees: 5400000n, spend: 1250000000n },
    mask: 4,
    /** The miner of this node as the page set it. `alone` is one that is one program with the node. */
    mining: { payout: scene === 'empty' ? null : me, threads: scene === 'empty' ? null : 5, start: scene !== 'empty', running: scene !== 'empty', problem: null, cores: 10, default_threads: 5, available: true },
    made: [],
    /** No account has its key here: the miner pays one from elsewhere (`paid`), or a person only watches one (`watched`). */
    keyless: null,
    /** No key of this page pays from the account yet. */
    unpaid,
    /** What the key of this page may do. One a person sets up on the page only sends. */
    acts: unpaid ? 1n : ACTS,
    ended: false,
    /** The newest block is replaced, and the other branch is one block longer. */
    switchBranch() {
      split = head - 1;
      head += 1;
      return head - 1;
    },
    height: () => head,
    account: me,
    agreed,
    jobs: () => jobs.values(),
    /** Enough other jobs to push the build of the newest block behind the first page. The node lists them by ID. */
    fillJobs() {
      const [build] = [...jobs.values()].filter(item => item.operation === 'work/build' && item.at.height === String(head));
      jobs.delete(build.job_id);
      for (let i = 0; i < 120; i += 1) job(`filler ${i}`, 'complete', 1, 1);
      jobs.set(build.job_id, build);
    },
    /** Blocks that arrive between two looks of the page. */
    leap(blocks) { head += blocks; },
    tick() {
      if (scene === 'empty') return;
      head += 1;
      if (data.queued) Object.assign(data, { next: data.next + 1, queued: false });
      data.machines.block();
      for (const item of jobs.values()) if (item.state === 'running') {
        item.done = String(Math.min(Number(item.total), Number(item.done) + 1 + Math.floor(Number(item.total) / 12)));
        if (item.done === item.total) Object.assign(item, { state: 'complete', result: finish('Verdict', { at: at(head), valid: true, detail: 'Finished.' }) });
      }
    },
    pages: {
      'chain/trials': input => trials(pick(input.source)), 'jobs/list': () => [...jobs.values()], 'node/peers': () => (WAITS[data.waits]?.alone ? peers.map(peer => ({ ...peer, up: false })) : peers), 'node/relay-status': () => [],
      'compute/budget': input => (input.start === undefined ? budget : [metric('workload.parent-height', pick(input.source), 'work-height'), ...['short', 'retrieval'].flatMap((kind, i) => [['construction', 0, 'raw-work'], ['production', 41_800_000_000, 'raw-work'], ['checker', 3_900_000_000, 'check-work'], ['sampled-causal', 210_000_000, 'check-work']]
        .map(([step, units, unit]) => metric(`workload.class.${kind}.${step}`, data.off ? 0 : units * (i + 1), unit)))]), 'compute/scorer-backends': () => ['cpu', 'metal'],
      'model/versions': () => Array.from({ length: 60 }, (_, i) => release(i).toString('base64url')),
      'jobs/page': input => lists.get(input.job_id) ?? [],
      'node/logs': () => Array.from({ length: 63 }, (_, i) => ({ time_ms: String(1766610000000 + i * 61000), ...[['info', 'Home router mode: off'], ['info', 'Direct peer connected.'], ['warn', 'Direct peer disconnected.'], ['info', 'Direct peer reconnected.'], ['warn', 'Transport restarted. Peers must reconnect.'], ['info', 'Service caps: 4 compute threads, memory ceiling 8192 MiB, graphics headroom 4096 MiB.'], WAITS[data.waits]?.log ?? ['info', 'Mining resumed on a current checked parent.']].map(([level, text]) => ({ level, text }))[i === 0 ? 0 : i === 1 ? 5 : i === 62 ? 6 : 1 + (i % 4)] })),
      'wallet/accounts': () => (scene === 'empty' ? [] : [{ account: me, label: 'Operator', watch_only: false, address: address(me, NET.network) }, { account: other, label: 'Cold storage', watch_only: !data.both, address: address(other, NET.network) }].filter(item => !data.keyless || (data.keyless === 'watched' && item.account === other))).concat(data.made, watched),
      'wallet/locks': input => own(input.account, lockRows().filter(row => row.creator === input.account)),
      'wallet/recurring-payments': input => own(input.account, scene === 'empty' ? [] : payingRows().filter(row => [row.creator, row.to].includes(input.account))),
      'wallet/holdings': input => own(input.account, scene === 'empty' ? [] : holdings()),
      'serve/tab-keys': () => data.keys.map(seed => ({ key: hybrid(seed).toString('base64url'), digest: digest(hybrid(seed)) })),
      'exam/posts': () => (scene === 'empty' ? [] : ['ab'.repeat(32), hash('failed opening'), hash('returned'), hash('fresh post')].map(post)),
      'work/agent-profiles': () => [{ label: 'inert', elapsed_ms: '5000', drain_ms: '1000', jobs: 1, processes: '1', cpu_slots: '1', rss: '67108864', output: '65536', scratch: '65536', signals: 0 }, { label: 'fixture', elapsed_ms: '600000', drain_ms: '5000', jobs: 2, processes: '4', cpu_slots: '2', rss: '2147483648', output: '1048576', scratch: '268435456', signals: 0 }],
      'wallet/earnings': input => data.earnings ? data.earnings(entry, head) : [...mined(input.account), ...(input.account === me ? rewards : [])], 'wallet/history': ({ account }) => (fresh(account) ? [] : [entry(base - 3, 'transfer-in', 250000000n), entry(base - 12, 'transfer-out', 1250000000n), { ...entry(base - 12, 'fee', 543000n), id: hash('stream tx') }, { ...entry(base - 12, 'stream-open', 1000n * COIN), id: hash('stream tx'), payment_deposit: String(1000n * COIN) }, { ...entry(base - 12, 'deposit', 250000n), id: hash('stream tx') }, entry(base - 30, 'deposit', 2110000n), { ...entry(base - 31, 'tab-open', 800000000n), tab_deposit: '800000000' }, ...rewards.slice(0, 40)]),
      'wallet/session-keys': input => {
        if (fresh(input.account)) throw { code: 'not-found', message: 'The requested item was not found.', hint: '' };
        // The twin has the lane, the actions and the end of key 0. With a gap in the numbers only the rest tells them apart.
        const twin = data.twin ? [keep('SessionRecord', sessionRecord(base, Z, { to: [other], day: 70n, spent: 0n }))] : [];
        return input.account === me ? [...twin, keep('SessionRecord', sessionRecord(base, Z, { acts: data.acts })), ...(scene === 'busy' ? [keep('SessionRecord', sessionRecord(base, Z, { lane: 5, acts: 1n, to: [other], day: 40n })), keep('SessionRecord', sessionRecord(base, Z, { lane: 7, acts: TRAINS, to: [], day: 1n, spent: 4000000n }))] : [])].slice(data.unpaid ? 1 : 0) : [];
      },
      'work/mining-exposure': () => [{ at: at(head), grant: hash('grant'), limit: String(20n * COIN), lost: '0', closed: null, pinned: false, returned: '0', rollback_risk: String(20n * COIN) }, { at: at(head), grant: hash('old grant'), limit: String(COIN / 50n), lost: String(COIN / 100n), closed: String(base - 900), pinned: true, returned: String(COIN / 100n), rollback_risk: '0' }],
      // A real node lists them in the order they came in, which `oldestFirst` does here too.
      'work/my-edits': () => { const rows = edits().map(({ row }) => row); return data.oldestFirst ? rows.reverse() : rows; },
      'wallet/swap-plan': input => {
        if (input.chain === 'TNK') throw { code: 'unsupported', message: 'This operation is not supported.', hint: '' };
        const unit = { ETH: 'unix-seconds' }[input.chain] ?? 'bitcoin-blocks';
        return [metric('amount', input.amount, 'nacre-base-units'), metric('refund_height', input.refund_height, 'nacre-work-blocks'), metric('work_blocks_until_refund', Number(input.refund_height) - head, 'nacre-work-blocks'), metric('counter_deadline', input.counter_deadline, unit),
          ...['work_delay_risk', 'reorg_risk', 'counterparty_timing_risk'].map(name => metric(name, 1, 'flag'))];
      },
      'work/results': input => {
        const found = every().find(({ row }) => row.id === input.commit);
        // This node never registered an erased edit itself, so it keeps nothing about it.
        if (input.commit === data.erased) throw { code: 'not-found', message: 'The requested item was not found.', hint: '' };
        if (!found) return [metric('private-attempt-evidence-available', 1, 'boolean'), metric('reversal-evidence-available', 1, 'boolean'), metric('measured.available', 0, 'boolean'), { ...metric('reversed', 1, 'boolean'), at: at(undone) }];
        const { row: { kind }, height } = found;
        const last = kind === 'cancelled' ? height + 3 : height + 17;
        const then = (name, value, unit) => ({ ...metric(name, value, unit), at: at(Math.min(last, head)) });
        return [metric('registered', height, 'height'), metric('deadline', height + 17, 'height'), metric('registration-burn', kind === 'cancelled' ? 0 : 1100, 'base-units'), then(kind, 1, 'boolean'), kind === 'forfeited' && then('omitted', 1, 'boolean'),
          ...(kind === 'landed' ? [then('public.gain', 1240, 'score'), then('public.payment-unlock', last + 100, 'height'), then('public.payment', 217000000, 'base-units')] : []), metric('measured.available', kind === 'landed' ? 1 : 0, 'boolean'),
          ...(kind === 'landed' ? [['gain', 1240], ['wins', 412], ['losses', 288], ['ties', 844], ['accepted', 1]].map(([name, value]) => then(`measured.${name}`, value, 'score')) : [])].filter(Boolean);
      },
      'work/loss-map': () => Array.from({ length: 14 }, (_, i) => metric(`loss.${i}`, 90000 - i * 4200 + (i % 3) * 3000, 'ticks')),
      'work/behavior-map': () => Array.from({ length: 9 }, (_, i) => metric(`behavior.${i}`, 40 + ((i * 37) % 60), 'raw')),
      'bounty/list': () => (scene === 'empty' ? [] : bounties.map(item => ({ ...entry(base - 20, item.revealed ? 'bounty-revealed' : 'bounty', item.amount, other), id: item.id, unlock: String(item.show) }))),
      'exam/plan-view': input => {
        const start = Number(input.start);
        const rows = [metric('plan/anchor', start - 1, 'height'), metric('plan/start', start, 'height'), metric('plan/scale', data.off ? 0 : 2, 'scale'), metric('plan/rows', 1688, 'rows'), metric('plan/families', 3, 'families'), metric('plan/enabled', 2, 'families'), metric('plan/next_update', start + 130, 'height')];
        // Family 2 is off. Its size is shown all the same.
        for (const [name, on, kind, level, questions] of [[0, 1, 0, 3, 96], [1, 1, 1, 1, 48], [2, 0, 0, 0, 0]]) {
          const factor = 2 ** level;
          const give = (field, value, unit) => rows.push(metric(`family/${name}/${field}`, value, unit));
          [['enabled', on, 'flag'], ['generator', 1, 'version'], ['class', kind, 'class'], ['weight_numerator', on, 'weight'], ['weight_denominator', 4, 'weight'], ['level', level, 'level'], ['factor', factor, 'factor'], ['rows', questions, 'rows'],
            ['quota', questions / 4, 'jobs'], ['input_ids', (kind ? 8192 : 512) * factor, 'ids'], ['generation_ids', 128 * factor, 'ids']].forEach(row => give(...row));
          if (on) [1, 2].forEach(band => [['factor', 2 ** band, 'factor'], ['quota', questions / 8, 'jobs'], ['first', (band - 1) * questions / 8, 'position'], ['input_ids', (kind ? 8192 : 512) * 2 ** band, 'ids'], ['generation_ids', 128 * 2 ** band, 'ids']].forEach(([field, ...rest]) => give(`e${band}/${field}`, ...rest)));
        }
        return rows;
      },
      // `crowd` puts that many other transactions before the one looked for. `lost` leaves its receipt out.
      'chain/receipts': input => [...Array.from({ length: data.crowd ?? 3 }, (_, i) => receiptOf(pick(input.source), i)), ...(pick(input.source) === opened && looked && !data.lost ? [worked(looked, looked === hash('failed tx'))] : [])].map(bytes => keep('Receipt', bytes)),
      // The other account pays for a tab without a session key for this page. The operator approved that tab.
      'serve/tabs': input => (scene === 'empty' ? [] : input.account === other ? [{ at: at(head), tab_id: hash('approved tab'), client: other, terms: tab(hash('provider 2'), 4n * COIN, head + 500) }] : input.account !== me ? [] : [...[1, 2, 3].map(i => ({ at: at(head), tab_id: hash(`tab ${i}`), client: hash(`client ${i}`), terms: tab(me, BigInt(i) * 5n * COIN, head + 200 * i) })), ...prepaid.map(([provider, coins, left], i) => ({ at: at(head), tab_id: hash(`prepaid ${i}`), client: me, terms: tab(provider, coins * COIN, head + left) }))]),
      'serve/earnings': () => [...[1, 2, 3].map(i => ({ ...entry(base, 'tab-signed', BigInt(i * i) * COIN), id: hash(`tab ${i}`) })), entry(base - 9, 'tab-redeemed', 210000000n), entry(base - 200, 'tab-redeemed', 95000000n)],
      'serve/providers': () => (scene === 'empty' ? [] : [1, 2, 3, 4].map(i => keep('Announcement', offer(i)))),
      'upgrade/proposals': () => (scene === 'empty' ? [] : proposals()),
      'chain/search': input => { looked = input.id; const block = Array.from({ length: 40 }, (_, i) => head - i).find(height => at(height).block_id === input.id); return input.id === Z ? [] : [block === undefined ? { ...entry(opened, 'tx', 0n, [hash('salary tx'), hash('secret lock tx'), hash('spaced lock tx'), hash('shared escrow tx')].includes(input.id) ? other : me), id: input.id } : { ...entry(block, 'block', 0n), id: input.id }]; },
      // What this node sends waits here until its block arrives.
      'chain/pending': () => (scene === 'empty' ? [] : [...(data.queued ? [['tx', 0, 1250000000n, other, 3612]] : []), ...(data.waiting ?? [['waiting payment', 0, 4275000000n, other, 3612], ['waiting lock', 9, null, null, 3655]])]
        .map(([name, tag, units, to, bytes]) => ({ at: at(head), id: hash(name), account: me, tags: [tag], bytes: String(bytes), units: '1600000', max_base_fee: '6', tip: '0', valid_until: String(head + 36), to, asset: units === null ? null : Z, amount: units === null ? null : String(units) }))),
      'chain/blocks': input => { const top = pick(input.source); return { length: top + 1, slice: (from, to) => Array.from({ length: Math.max(0, Math.min(to, top + 1) - from) }, (_, i) => at(top - from - i)) }; },
    },
    single: {
      'node/status': () => ({
        kind: data.kind, check: 'sample', sync: 'genesis', head: at(head + lag()), verified: at(head), finalized: at(Math.max(0, head - 24)), checkpoint: null,
        claimed_work: String(904213n * BigInt(head)), verified_work: String(904213n * BigInt(head)), improvements: String(improvements(head)), lag: String(lag()),
        skipped: ['all-item-score-audit'], pending: trials()[0] ?? null,
        following: scene === 'busy' && !idle(), follow_reason: scene !== 'busy' ? 'waiting-for-peer' : idle() ?? null,
        installed_model: scene === 'empty' ? null : hash(`model ${improvements(base - 40)}`), installed_at: scene === 'empty' ? null : at(base - 40), training_profiles: scene === 'busy' ? ['example-training-profile'] : [],
        resources: { resident_bytes: String((WAITS[data.waits]?.memory ?? 1_900_000_000) + (Number.parseInt(hash(`memory ${polls++}`).slice(0, 4), 16) * 9000)), disk_used_bytes: '611000000000', graphics_bytes: scene === 'empty' ? null : '402000000' },
        warning: trouble ? 'Protected work remains pending. Review it before resuming. Head work and improvements include claims beyond the verified boundary.' : '',
        work: { mode: 'cache', definition: hash('definition'), key_height: String(Math.max(0, head - (head % 2048))), key: hash('key'), difficulty: '904213', threshold: String((1n << 64n) / 904213n), prepared: true, trust: 'local replay' }, sources: data.kind === 'sampler' ? sources() : [],
        openai: data.openai ? { enabled: true, address: 'http://127.0.0.1:8712/v1' } : { enabled: false, address: null },
        scoring: { backend: 'cpu', workers: scene === 'empty' ? '0' : '10', fallback: null },
        finality_conflict: null,
        ...(data.rules && { warning: RULES[data.rules]({ id: hash(changes[2].bytes), at: head + (data.rules === 'stopped' ? 1 : 1132) }) }),
        // The node joins everything it has to say.
        ...(data.said && { warning: data.said }),
        // A record as another node writes it, with its heights.
        ...(data.record && { ...data.record, head: at(data.record.head), verified: at(data.record.verified), finalized: at(data.record.verified), lag: String(data.record.lag) }),
        // The recorded pin can lie above the last block that is still good.
        ...(data.conflict && {
          ...(data.conflict === 'proven-error' && { verified: at(head - 27), lag: '27' }),
          warning: `Finality conflict. Advancement is stopped pending explicit recovery. ${data.said ?? ''}`.trim(),
          finality_conflict: data.conflict === 'proven-error' ? { kind: data.conflict, selected: at(head), alternative: at(head - 27), common_ancestor: at(head - 27), fault: at(head - 26) }
            : { kind: data.conflict, selected: at(head), alternative: { ...at(head + 3), block_id: hash('the other history') }, common_ancestor: at(head - 31), fault: null },
        }),
      }),
      'chain/head': () => at(head),
      'chain/block': input => {
        const height = pick(input.source);
        const id = at(height).block_id;
        if (input.source.at && input.source.at.block_id !== id) throw { code: 'unverified', message: 'This block is not on the checked branch.', hint: '' };
        const bytes = header(height);
        results.set(id, bytes);
        return { id, bytes: String(bytes.length), type: height ? 'BlockHeader' : 'Genesis' };
      },
      'jobs/read': input => (results.get(input.id) ?? Buffer.alloc(0)).subarray(Number(input.offset), Number(input.offset) + input.length).toString('base64url'),
      'jobs/status': input => jobs.get(input.job_id),
      'jobs/cancel': input => { jobs.get(input.job_id).state = 'cancelled'; return { accepted: true }; },
      'node/stop': () => { if (trouble) throw { code: 'busy', message: 'The operation is busy.', hint: '', deadline: trials()[0] }; return { accepted: true }; },
      'wallet/balance': input => (fresh(input.account)
        ? { at: at(head), account: input.account, asset: Z, spendable: '0', immature: '0', locked: '0', proof: keep('BalanceProof', balanceProof(at(head).block_id, null)) }
        : { at: at(head), account: input.account, asset: Z, spendable: String(1284n * COIN + 55120000n), immature: String(63n * COIN), locked: String(21n * COIN + 2110000n), proof: keep('BalanceProof', balanceProof(at(head).block_id, input.account === me ? (scene === 'busy' ? 3 : 1) + (data.twin ? 3 : 0) - (data.unpaid ? 1 : 0) : 0, data.next)) }),
      'wallet/resolve': input => {
        if (input.name === 'old-shop') throw { code: 'expired', message: 'The item has expired.', hint: '' };
        if (input.name !== 'coffee-bar') throw { code: 'not-found', message: 'The requested item was not found.', hint: '' }; return { account: data.moved ? me : other, label: input.name, watch_only: true, address: '' }; },
      // A pending recovery is the new rule, then the block it can finish at.
      'wallet/recovery': () => (data.recovery ? wire(u8(0), hybrid(5), u64(head + 1)).toString('base64url') : null), 'wallet/watch-add': input => { const added = { ...input, watch_only: true, address: '' }; watched.push(added); return added; }, 'wallet/payment-request': input => input.payment,
      'wallet/send': () => ({ id: hash('tx') }),
      'work/mining-status': input => ({ at: at(head), payout: input.payout, active: true, configured: hash('grant'), grant: hash('grant'), limit: String(20n * COIN), free: String(15n * COIN), locked: String(5n * COIN), lost: '0', remaining_risk: String(20n * COIN), usable_bond: String(COIN), last_closed: null, template: hash('template'), mode: 'backed', required: String(COIN), bond: String(COIN), return_height: String(head + 101), warning: '',
        hash_rate: data.speed === undefined ? String(1180 + (Number.parseInt(hash(`rate ${polls++}`).slice(0, 2), 16))) : data.speed, blocks_won: String(won(input.payout)), stale_work: '3',
        authority: { key_fingerprint: hash('mining key'), storage_deposit: '3910000', setup_fee: '981000', bond_lock_blocks: '101', award_maturity: '100' },
        // Without its key the miner goes on without the stake. An empty node does not mine.
        ...(data.between && { template: null, mode: 'idle', required: '0', bond: '0', return_height: null, warning: 'stale-template' }),
        // A waiting miner holds all work and reads as not active.
        ...(data.waits && { active: false, hash_rate: null, template: null, mode: 'idle', required: '0', bond: '0', usable_bond: '0', return_height: null, warning: data.waits }),
        ...(trouble && { mode: 'full', required: '0', bond: '0', usable_bond: '0', return_height: null, warning: 'unavailable' }),
        ...((scene === 'empty' || (!data.mining.running && data.mining.state !== 'mining-run') || input.payout !== data.mining.payout) && { active: false, hash_rate: null, stale_work: '0', configured: null, grant: null, authority: null, limit: '0', free: '0', locked: '0', remaining_risk: '0', usable_bond: '0', template: null, mode: 'idle', required: '0', bond: '0', return_height: null, warning: 'unavailable' }) }),
      'work/mining-setup': () => ({ ...data.mining }),
      'work/mining-start': ({ payout, threads }) => {
        if (threads > data.mining.cores) throw { code: 'limit-exceeded', message: 'An operation limit was exceeded.', hint: '' };
        Object.assign(data.mining, { payout, threads, start: true, running: true });
        return { accepted: true };
      },
      'work/mining-stop': () => { Object.assign(data.mining, { start: false, running: false }); return { accepted: true }; },
      'wallet/new-account': ({ label = '', password }) => {
        if (password === 'wrong') throw { code: 'unverified', message: 'The state is not verified.', hint: '' };
        const account = hash(`made ${data.made.length}`);
        const first = scene === 'empty' && !data.made.length;
        data.made.push({ account, label, watch_only: false, address: address(account, NET.network) });
        return { account: data.made.at(-1), phrase: first ? Array.from({ length: 24 }, (_, i) => `word${i + 1}`).join(' ') : null };
      },
      'work/mining-templates': input => ({ at: at(head), payout: input.payout, truncated: !data.attempts, items: data.attempts?.(work) ?? work }),
      'exam/view': input => {
        if (Number(input.draw_height) > head) throw { code: 'not-found', message: 'The requested item was not found.', hint: '' };
        return keep('View', wire(u16(1), hex(hash('pool')), list(Number(input.draw_height) % 2 ? [] : ['stream tx', 'salary tx'].map(name => hex(hash(name))))));
      },
      'upgrade/signal-window': input => {
        const found = changes.find(({ bytes }) => hash(bytes) === input.id);
        const [status, yes, total] = votes.get(found.bit);
        const closed = { start: String(base - 2900), end: String(base - 884), yes: '4100000', total: '9800000', outcome: 'continued', principal: null };
        if (data.ended && found.bit === 5) return { at: input.source.at, id: input.id, bit: 5, live: null, last_closed: { ...closed, yes: '700000', outcome: 'timed-out', principal: 'burn' }, receipt: { height: String(head), outcome: 'timed-out', refunded: false } };
        const locked = status === 'locked-in';
        return { at: input.source.at, id: input.id, bit: found.bit, live: { status, window_start: String(base - 884), yes: String(yes), total: String(total), refunded: true, lock: locked ? String(base - 884) : null, activation: locked ? String(base + 1132) : null }, last_closed: found.bit === 2 ? closed : null, receipt: null };
      },
      'upgrade/set-signals': input => { if (data.ended) throw { code: 'stale-reference', message: 'The reference is stale.', hint: '' }; data.mask = input.signals; return { accepted: true }; },
      'wallet/storage-price': () => ({ at: at(head), per_byte: String(data.price) }),
      'node/transport': () => (scene === 'empty' ? { running: false, key: null, protocol: null, domain: null } : { running: true, key: hash('own peer'), protocol: 'nacre/7', domain: { network: NET.network, fork: NET.fork, genesis: at(0).block_id, split: null } }),
      'node/principal': () => ({ principal: 'operator', work_account: hash('work account'), work_approval: data.unapproved ? null : { height: String(head), expiry: String(base + 4000), requests_remaining: 7, device_millis_remaining: '5400000' } }),
      // One token for every four letters, and always the same ones for the same text.
      'bounty/tokenize': input => {
        if (Buffer.byteLength(input.text) > 16384) throw { code: 'too-large', message: 'The input is too large.', hint: '' };
        return { ids: Array.from({ length: Math.ceil(input.text.length / 4) }, (_, i) => (input.text.charCodeAt(4 * i) * 7) % 1000), job_id: null, artifact: null };
      },
      // The operator agrees to one pair of prices. Only those start, and only a running service changes.
      'serve/start': () => { Object.assign(service, agreed, { enabled: true }); return ended('serve', finish('Service', service)); },
      'serve/set-price': input => { const accepted = service.price_out !== input.price.price_out || service.price_in !== input.price.price_in; Object.assign(service, input.price); return { accepted }; },
      'serve/stop': () => { const accepted = service.enabled; Object.assign(service, agreed, { enabled: false }); return { accepted }; },
      'serve/request': () => ended('request', finish('Response', { text: 'Answer' })),
      'work/predicted-risk': input => {
        const found = input.attempts.map(({ commit, depends_on: on }) => {
          let status = null;
          try { status = data.single['work/parent-status']({ commit }); } catch { /* Not on this branch. */ }
          return { commit, depends_on: on, link_known: status !== null && (status.due === null ? on === null : on !== null), status };
        });
        const sum = test => String(found.filter(({ status }) => status && test(status)).reduce((all, { status }) => all + BigInt(status.burn), 0n));
        return { at: at(head), attempts: found, coverage_complete: input.complete && found.every(item => item.link_known), known_live: String(found.filter(({ status }) => status?.attempt === 'live').length), registered_burn: sum(() => true),
          possible_burn: sum(status => status.occupied && status.link !== 'parent-result'), mismatched_burn: sum(status => status.link === 'parent-result'), later_starts_per_path_bound: '17',
          proposed: input.proposed ? { start: input.proposed.start, burn_if_registered: String(1000 + 25 * Number(input.proposed.uses) + (input.proposed.structural ? 5000 : 0)) } : null };
      },
      'wallet/session-status': input => {
        const grant = { operations: data.operations, expires_ms: String(Date.now() + 28800000) };
        const approved = scene === 'empty' || data.unpaid ? [] : [{ account: me, key_id: 0 }];
        if (!input.session) return { grant, approved_sessions: approved, session: null };
        const { used } = data;
        const caps = { fees: 200000000n, spend: 900n * COIN, requests: 500 };
        const left = 200n * COIN - used.spend;
        return { grant, approved_sessions: approved, session: { at: at(head), account: me, key_id: 0, session_key_next_id: 2, lane: 2, lanes: Array.from({ length: 16 }, (_, i) => String(i === 2 ? data.next : i)), queued_lanes: Array.from({ length: 16 }, (_, i) => String(i === 2 ? data.next + (data.queued ? 1 : 0) : i)), actions: String(data.acts), recipients: null, chain_expiry: String(base + 900), budget_expiry: String(base + 700), active: true, period_blocks: 144,
          assets: [{ asset: Z, period_limit: String(200n * COIN), period_remaining: String(left > 0n ? left : 0n), grant_limit: null, grant_remaining: null }],
          fee_cap: String(caps.fees), fee_remaining: String(caps.fees - used.fees), spend_cap: String(caps.spend), spend_remaining: String(caps.spend - used.spend), requests: caps.requests, requests_remaining: caps.requests - used.requests } };
      },
      'serve/tab-key-create': () => { const seed = 11 + data.keys.length; data.keys.push(seed); return { key: hybrid(seed).toString('base64url'), digest: digest(hybrid(seed)) }; },
      'work/agent-stop': input => { jobs.get(input.job_id).state = 'cancelled'; return { accepted: true }; },
      'work/release-status': input => ({
        registration: data.single['work/parent-status'](input), phase: { live: 'release-window' }[data.single['work/parent-status'](input).attempt] ?? data.single['work/parent-status'](input).attempt, signal_mask: 0, accepted_position: null, fee: '0', disclosures: '1', latest: null,
        // The producer's own numbers. For an edit that ended, the results carry them.
        measured: data.single['work/parent-status'](input).attempt !== 'live' ? null : { at: at(head), draw: hash('draw'), parent_model: hash('a'), child_model: hash('b'), accepted: false, refusal: 'guard', gain: '1240', standard_error: '310', floor: '100', z_score: '3', required_gain: '1030', gain_pass: true, guards_pass: false, credit: '0', credited_gain: '1240', demand: '0', accepted_gain: null, wins: '412', losses: '288', ties: '844',
          guards: [{ guard: 'answerable-accuracy', kind: 16, column: 0, margin: 'q', rows: '320', baseline: '0', child: '0', change: '12', allowance: '40', pass: true }, { guard: 'calibration-correctness', kind: 15, column: 0, margin: 'q', rows: '128', baseline: '0', child: '0', change: '-61', allowance: '40', pass: false }, ...(served === 'all' ? data.safety.checks() : [])] },
      }),
      'chat/complete': input => {
        const { source } = input.chat;
        if (served !== 'all') return start('chat/complete');
        // The new form names stable or latest. The old one is refused as unclear.
        const selection = data.safety.selected(source);
        if (!selection) throw { code: 'unavailable', message: 'No stable release can be used.', hint: '' };
        return ended('chat', finish('Completion', { at: at(head), message, finish_reason: message.tool_calls ? 'tool_calls' : 'stop', generation: { id: Z, bytes: '1', type: 'Generation' }, selection }));
      },
      'verify/state': input => ({ at: input.at, valid: true, detail: 'Verified state inclusion.' }),
      'verify/transaction': input => ({ at: input.at, valid: true, detail: 'Verified transaction and witness inclusion.' }),
      'verify/receipt': input => ({ at: input.at, valid: false, detail: 'Settlement paths do not match the checked block.' }),
      'verify/ancestry': input => ({ at: input.at, valid: true, detail: 'Verified ancestry on the checked branch.' }),
      'jobs/import': input => { data.imported.add(input.digest); return ended('import', store('Artifact', JSON.stringify({ kind: input.type, at: at(head), parts: '1', bytes: input.bytes, digest: input.digest }))); },
      // The item at position 0 was scored right and every other one was not.
      'chain/item-proof': input => ({ ...keep('ItemDispute', Buffer.alloc(2648, Number(input.position))), type: 'ItemDispute' }),
      'verify/dispute': input => ended('dispute', finish('Verdict', { at: at(head), valid: results.get(input.proof.id)?.[0] !== 0, detail: 'item' })),
      'chain/relay-dispute': input => ended('relay', finish('Id', { id: hash(`relay ${input.proof.id}`) })),
      'model/release': input => published(input, 'Release', 82), 'model/patch': input => published(input, 'Patch', 51240),
      'bounty/show': input => keep('BountyRecord', bounties.find(item => item.id === input.id).bytes),
      'exam/post-status': input => post(input.id),
      'chain/tx': input => keep('SignedTx', known.get(input.id) ?? signedTx(me, wire(u8(0), hex(other), hex(Z), u128(1250000000n)))),
      'model/diff': input => { const [low, high] = [pick(input.from), pick(input.to)]; return pageJob('Page<Entry>', [...Array.from({ length: high - low }, (_, i) => ({ ...entry(low + 1 + i, 'block', header(low + 1 + i).readBigUInt64LE(462)), unlock: null })), { ...entry(high, 'fields', 214n), unlock: null }]); },
      'model/slices-preview': () => pageJob('Page<Metric>', [metric('export.files', 5, 'files'), metric('export.file-bytes', 11_810_000_000, 'bytes'), metric('export.weight-memory', 11_640_000_000, 'bytes'), metric('export.local-derivative', 1, 'boolean')]),
      'work/check-local': input => {
        const [raw, tips] = [results.get(input.payload.id)?.toString() ?? '', BigInt(input.proposed_tips ?? 0)];
        const grown = { at: at(head), model: hash('grown model'), arithmetic_only: true, load_before: '1180000000000', load_after: '1244000000000', panel_before: '402000000000', panel_after: '431000000000', service_after: '96000000000', post_decay_pair_work: '863000000000', post_decay_work: '959000000000', post_decay_budget: '1100000000000',
          next_ordinal: String(improvements(head) + 1), next_subsidy: '210000000', proposed_tips: String(tips), grant_zero_tips: '84000000', grant_proposed_tips: String(84000000n + tips * 2n / 5n), small_panel_keyless: true, post_decay_small_panel_keyless: false, candidate_work: '611000000000', unbonded_work_limit: '800000000000',
          dense_cells: '71303168', dense_payload_bytes: '285219840', dense_positions: '139264', dense_position_bytes: '570425344', dense_operations: '412', dense_declaration_bytes: '21088', dense_work: '1431000000000', dense_score_exponent: '1', dense_data_exponent: '5', dense_position_exponent: '3', dense_registration_exponent: '0' };
        const good = raw.startsWith('build');
        return ended('check', finish('Verdict', { at: input.source.at, valid: good, detail: good ? 'Private application verified. Payload bytes 24006. Declaration bytes 58. Operations 2. Worst-panel work 611000000000. Worst-panel work fits score allowance true.' : 'payload declaration mismatch', ...(good && { growth: grown }) }));
      },
      'work/parent-status': input => {
        const found = every().find(({ row }) => row.id === input.commit);
        if (!found) throw { code: 'not-found', message: 'The requested item was not found.', hint: '' };
        const { row: { kind }, height } = found;
        return { at: at(head), commit: input.commit, deadline: trials(height + 16 + (data.early ?? 0))[0], author: me, payer: me, burn: '1100', registered: String(height), expected: hash('model'), due: String(height + 16), observed: null, actual: null, link: kind === 'cancelled' ? 'cancelled' : 'waiting', attempt: kind, occupied: kind === 'live', ...(data.missed && kind === 'live' && { observed: at(height + 16), actual: hash('the other model'), link: 'parent-result', occupied: data.missed === 'busy' }) };
      },
      'work/agent-status': input => { if (jobs.get(input.job_id)?.operation !== 'work/agent-start') throw { code: 'not-found', message: 'Not found.', hint: '' }; return jobs.get(input.job_id); },
      'exam/plan': input => {
        const start = Number(input.start);
        if (start < 1 || start > pick(input.source) + 1) throw { code: 'not-found', message: 'The requested item was not found.', hint: '' };
        return { at: at(head), deadline: trials(start + 16)[0], rules: hash('rules'), pool: hash('pool'), enabled: true, plan: 'AgAAAAAA', rows: '1688', draw: start + 6 <= head ? hash(`draw ${start}`) : null };
      },
      'serve/status': () => { if (scene === 'empty') throw { code: 'not-found', message: 'The requested item was not found.', hint: '' }; return service; },
      'upgrade/my-signals': () => data.mask,
    },
    start,
  };
  data.safety = safety({ at, height: () => head, base, me, other, hash, release, empty: scene === 'empty', coin: COIN });
  Object.assign(data.pages, data.safety.pages);
  Object.assign(data.single, data.safety.single);
  data.machines = keys({ at, height: () => head, base, me, coin: COIN, spendable: 1284n * COIN, empty: scene === 'empty', pays: { actions: 1n, on: () => { data.unpaid = false; } } });
  // The key of this page and one of an agent are in the same list. Without `unpaid` this page can pay.
  if (scene === 'busy') data.machines.items.push(
    ...(unpaid ? [] : [data.machines.machine('This page', true, 'active', { kind: 'payments', actions: String(ACTS), recipients: null, limit: String(200n * COIN), used: '1250000000', remaining: String(200n * COIN - 1250000000n) })]),
    data.machines.machine(null, false, 'active', { kind: 'other', actions: '1', recipients: [other], limit: String(40n * COIN), used: '1250000000', remaining: String(40n * COIN - 1250000000n) }));
  // An account that never received anything has no money and no keys.
  const listed = data.machines.single['wallet/training-machines'];
  Object.assign(data.single, data.machines.single, { 'wallet/training-machines': input => (fresh(input.account) ? { ...listed(input), spendable: '0', combined_limit: '0', items: [] } : listed(input)) });
  data.training = training(scene);
  Object.assign(data.pages, data.training.pages);
  Object.assign(data.single, data.training.single);
  return data;
}

/** `without` lists operations the grant of the page leaves out. `kind` is the kind of node. */
export function fake({ served = 'all', scene = 'busy', port = 0, kind = 'full', without = [], message, waits = null, keyless = null, idle = undefined, better = null, oldestFirst = false, earnings = null, unpaid = false } = {}) {
  const page = Buffer.from(JSON.stringify(manifest(served)));
  const operations = JSON.parse(page).operations;
  const data = world(scene, served, message, better, unpaid);
  if (keyless === 'watched') Object.assign(data.mining, { payout: null, start: false, running: false });
  Object.assign(data, { kind, waits, keyless, idle, oldestFirst, earnings, operations: Object.keys(operations).filter(name => operations[name].served && !without.includes(name)).sort() });
  const tickets = new Set();
  const sessions = new Map();
  const consents = new Map();
  let origin;
  const server = createServer(async (request, response) => {
    const { method, url, headers } = request;
    const send = (status, body, extra = {}) => { response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', Connection: 'close', ...extra }); response.end(JSON.stringify(body)); };
    const refuse = (status, code, message = code, hint = '', deadline = null) => send(status, { ok: false, error: { code, message, hint, deadline } });
    if (method === 'GET' && (ASSETS.has(url) || url === '/operations.json')) {
      const file = ASSETS.get(url);
      response.writeHead(200, {
        'Content-Type': file ? TYPES[file.split('.').pop()] : 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'; frame-ancestors 'none'",
      });
      response.end(file ? readFileSync(PAGE + file) : page);
      return;
    }
    let raw = '';
    for await (const chunk of request) raw += chunk;
    if (method !== 'POST' || headers.origin !== origin || headers.host !== origin.slice(7)) return refuse(400, 'invalid-argument');
    const input = JSON.parse(raw);
    if (url === '/v1/auth/exchange') {
      if (!tickets.delete(input.ticket)) return refuse(401, 'unauthenticated', 'Authentication is required.');
      const [cookie, csrf] = [token(), token()];
      sessions.set(cookie, csrf);
      return send(200, { ok: true, data: { id: hash(cookie), csrf, expires_ms: String(Date.now() + 28800000) } }, { 'Set-Cookie': `nacre_session=${cookie}; Path=/v1/; HttpOnly; SameSite=Strict; Max-Age=28800` });
    }
    const cookie = /nacre_session=([\w-]+)/.exec(headers.cookie ?? '')?.[1];
    if (!sessions.has(cookie) || sessions.get(cookie) !== headers['x-nacre-csrf']) return refuse(401, 'unauthenticated', 'Authentication is required.');
    if (url === '/v1/auth/revoke') { sessions.delete(cookie); return send(200, { ok: true, data: { accepted: true } }); }
    const name = url.slice(4);
    const row = operations[name];
    if (!row?.served) return refuse(404, 'not-found', 'The requested item was not found.');
    if (without.includes(name)) return refuse(403, 'permission-denied', 'The approved scope does not allow this operation.');
    if (data.failing.has(name)) return refuse(409, data.failing.get(name), 'The service is unavailable.');
    // The node takes nothing for the chain while it does not know the next rules.
    if (data.rules === 'stopped' && (row.money || ['node/sync', 'upgrade/set-signals', 'chain/relay-dispute'].includes(name))) return refuse(409, 'unsupported', 'This operation is not supported.');
    // The node signs only transfers, tabs and payments over time with a session key so far.
    const tags = (input.actions ?? [input.action]).filter(Boolean).map(action => Buffer.from(action, 'base64url')[0]);
    if (served === 'today' && tags.some(tag => ![0, 1, 9, 10, 11, 12, 13, 16, 17, 19, 20, 22, 23, 24, 36, 37, 39].includes(tag))) return refuse(409, 'unsupported', 'This operation is not supported.');
    // Paid answers are closed on every network so far. A node refuses all of these before it looks at anything.
    if (served === 'today' && ['serve/start', 'serve/set-price', 'serve/request', 'serve/check-external', 'serve/paid-check'].includes(name)) return refuse(409, 'unsupported', 'This operation is not supported.');
    if (['serve/start', 'serve/set-price'].includes(name)) {
      const running = scene !== 'empty' && data.single['serve/status']().enabled;
      if (input.account !== data.account || input.price.price_in !== data.agreed.price_in || input.price.price_out !== data.agreed.price_out) return refuse(403, 'human-action-required', 'This operation needs a human decision.');
      if (name === 'serve/start' && running) return refuse(409, 'busy', 'The operation is busy.');
      if (name === 'serve/set-price' && !running) return refuse(404, 'not-found', 'The requested item was not found.');
    }
    // Both files have to be imported first, and the operator approves a tab together with its account.
    if (name === 'serve/request') {
      if (!data.imported.has(input.request.id) || !data.imported.has(input.quote.id)) return refuse(404, 'not-found', 'The requested item was not found.');
      if (![data.account, hash('other account')].includes(input.budget.account)) return refuse(403, 'permission-denied', 'The approved scope does not allow this operation.');
    }
    // The operator agreed to one checker. Even then this build has no way to reach it.
    if (name === 'serve/check-external') return input.checker !== hash('checker') || input.disclose !== true ? refuse(403, 'human-action-required', 'This operation needs a human decision.') : refuse(409, 'unsupported', 'This operation is not supported.');
    // The next block holds a tenth of 40,000 T for one test here.
    if (name === 'bounty/open' && Buffer.from(input.action, 'base64url').readBigUInt64LE(49) > 4_000_000_000_000_000n) return refuse(400, 'invalid-argument', 'The request is invalid.');
    // The node checks the profile before it asks for an approval.
    if (name === 'work/agent-start' && !['inert', 'fixture'].includes(input.agent.profile)) return refuse(403, 'permission-denied', 'The approved scope does not allow this operation.');
    // Two steps, like the node: check it and hand out one consent, then run it.
    // A decision on someone else's request takes them too.
    if (row.money || ASKED.includes(name)) {
      const given = headers['x-nacre-consent'];
      const terms = `${name} ${raw}`;
      if (given === undefined) {
        const consent = token();
        consents.set(cookie, { consent, terms });
        response.setHeader('X-Nacre-Consent', consent);
        return refuse(403, 'human-action-required', 'This operation needs a human decision.');
      }
      const held = consents.get(cookie);
      consents.delete(cookie);
      if (held?.consent !== given || held.terms !== terms) return refuse(409, 'stale-reference', 'The reference is stale.');
      if (input.submit) {
        const { submit } = input;
        const { used } = data;
        if (submit.at.block_id !== data.single['chain/head']().block_id) return refuse(409, 'stale-reference', 'The reference is stale.');
        const fees = used.fees + baseFee(3n, submit.unit_limit) + BigInt(submit.tip);
        // What a new record puts down follows the price of this block, whatever the session key was made at.
        const bytes = { 9: 219, 10: 252, 13: 250, 16: 250, 19: 250, 22: 589, 36: 2173 }[tags[0]];
        if (bytes && BigInt(submit.budget.spend_cap) - used.spend < BigInt(bytes) * BigInt(data.price) + 1n) return refuse(409, 'limit-exceeded', 'An operation limit was exceeded.');
        if (bytes && (BigInt(submit.budget.spend_cap) - used.spend - BigInt(bytes) * BigInt(data.price)) % 1000000n) return refuse(409, 'limit-exceeded', 'An operation limit was exceeded.');
        if (used.requests + 1 > submit.budget.requests || fees > BigInt(submit.budget.fee_cap) || used.spend > BigInt(submit.budget.spend_cap)) return refuse(409, 'limit-exceeded', 'An operation limit was exceeded.');
        // The budget ends right after this payment, so what it adds is what the page says the payment takes.
        Object.assign(used, { requests: used.requests + 1, fees, spend: BigInt(submit.budget.spend_cap) });
        // The chain takes one payment per number. A second one would never land.
        if (submit.nonce !== String(data.next) || data.queued) return refuse(409, 'stale-reference', 'The reference is stale.');
        data.queued = true;
      }
    }
    try {
      let result;
      if (data.pages[name]) {
        const all = data.pages[name](input);
        const from = Number(input.cursor ?? 0);
        const limit = input.limit ?? 20;
        result = { items: all.slice(from, from + limit), next_cursor: from + limit < all.length ? String(from + limit) : null };
      } else if (data.single[name]) result = data.single[name](input);
      else if (row.job) result = data.start(name);
      else result = row.result === 'Id' ? { id: hash(name) } : { accepted: true };
      send(200, { ok: true, data: result });
    } catch (error) {
      if (!error.code) throw error;
      // The node answers `expired` with 401, like an ended session (http.rs `status`).
      refuse({ 'not-found': 404, expired: 401, 'permission-denied': 403, 'too-large': 413 }[error.code] ?? 409, error.code, error.message, error.hint, error.deadline);
    }
  });
  return new Promise(resolve => server.listen(port, '127.0.0.1', () => {
    origin = `http://127.0.0.1:${server.address().port}`;
    const link = () => { const ticket = token(); tickets.add(ticket); return `${origin}/#ticket=${ticket}`; };
    resolve({ origin, link, tick: data.tick, leap: data.leap, height: data.height, switchBranch: data.switchBranch, moveName: () => { data.moved = true; }, endVote: () => { data.ended = true; }, halt: kind => { data.conflict = kind; }, rules: state => { data.rules = state; }, idle: reason => { data.idle = reason; }, miss: how => { data.missed = how; }, pause: () => { [...data.jobs()].forEach(item => { if (item.operation === 'work/agent-start') item.state = 'paused'; }); }, undo: () => { data.undone = true; }, scaleOff: () => { data.off = true; }, crowd: (count, lost = false) => Object.assign(data, { crowd: count, lost }), both: () => { data.both = true; }, say: text => { data.said = text; }, record: fields => { data.record = fields; }, erase: id => { data.erased = id; }, fillJobs: data.fillJobs, early: blocks => { data.early = blocks; }, between: (on = true) => { data.between = on; }, speed: rate => { data.speed = rate; }, attempts: rows => { data.attempts = rows; }, wait: reason => { data.waits = reason; }, twin: () => { data.twin = true; }, price: units => { data.price = units; }, settle: name => { data.settled.add(name); }, finish: id => { data.over.add(id); }, finishAgents: () => { [...data.jobs()].forEach(item => { if (item.operation === 'work/agent-start') item.state = 'complete'; }); }, unapprove: () => { data.unapproved = true; }, openai: () => { data.openai = true; }, agree: (price_in, price_out) => Object.assign(data.agreed, { price_in, price_out }), recover: () => { data.recovery = true; }, fail: (name, code) => { if (code) data.failing.set(name, code); else data.failing.delete(name); }, safety: data.safety, training: data.training, machines: data.machines, permit: () => { without = []; data.operations = Object.keys(operations).filter(name => operations[name].served).sort(); }, close: () => server.close(), terminalMiner: () => { Object.assign(data.mining, { available: false, payout: null, threads: null, start: false }); }, mining: data.mining, account: hash('operator account') });
  }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const option = (name, fallback) => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : fallback);
  const node = await fake({ served: option('--served', 'all'), scene: option('--scene', 'busy'), waits: option('--wait', null) });
  setInterval(node.tick, 12000);
  console.log(node.link());
}
