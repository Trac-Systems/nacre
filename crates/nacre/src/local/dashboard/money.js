// Payments from an account with a session key this page may use. The node says
// which keys those are, their lane and next number, and what each may still
// spend. The main key never comes here.

import { ApiError, built, call, collect, everything, read, served, HEAD } from '/api.js';
import { info } from '/charts.js';
import { ask } from '/consent.js';
import { fill, h } from '/dom.js';
import { NACRE, address, amount, baseFee, blocks, count, money, short, until } from '/format.js';
import { digest, lockHash } from '/hash.js';
import { ACTIONS, HYBRID, actionTag, base64, decodeAction, encodeAction, pastedKey, proven, sessionKey, unbase64 } from '/nbe.js';
import { node } from '/state.js';
import { canSetUp, setUpPayments } from '/training-keys.js';
import { button, copyBox, dialog, form, id, kv, notice, toast } from '/ui.js';

const DAY = 144n;
const to = { name: 'to', label: 'To', kind: 'payee', example: 'Address or registered name' };
const total = { name: 'amount', label: 'Amount', kind: 'amount', unit: 'NACRE', example: '0.00' };
const object = { name: 'id', label: 'ID', kind: 'hash', example: '64 character ID' };
const tab = { ...object, label: 'Prepaid balance' };
const payment = { ...object, label: 'Payment' };
const lock = { ...object, label: 'Lock' };
const height = (name, label, hint) => ({ name, label, kind: 'number', half: true, hint, example: 'Block' });

/**
 * Size of the record each of these keeps on the chain. Names and session keys
 * add what varies. The sample file holds the node's own sizes.
 */
export const RECORD = {
  'bounty/open': 589, 'wallet/stream-open': 250, 'wallet/schedule-open': 250, 'wallet/time-lock': 219, 'wallet/hash-lock': 252, 'wallet/escrow-open': 250,
  'wallet/stake': 164, 'wallet/name-register': 171, 'wallet/asset-create': 206, 'wallet/asset-mint': 162, 'wallet/session-key-add': 3633,
};
const SHARED = 'The whole amount leaves this account now. You can cancel later and get back what is not earned yet.';
const EARNED = 'Pays out everything earned by the block that takes it.';

const HASHES = ['SHA-256', 'BLAKE3'];
const hexOf = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const shown = v => v.preimage && kv('Secret', h('code', { class: 'full' }, hexOf(v.preimage)), undefined, 'Everyone can read it once this is sent.');

/** Secrets this page made, by their hash. They leave with the page. */
const secrets = new Map();
export const secretOf = digest => secrets.get(digest);

/** Make the secret of a lock here. The form gets its hash, the person keeps the secret. */
function maker(inputs) {
  const out = h('div', { class: 'host', 'aria-live': 'polite' });
  let secret = null;
  const put = async () => {
    const digest = await lockHash(secret, inputs().kind.value === 'own');
    secrets.set(digest, hexOf(secret));
    inputs().digest.value = digest;
  };
  return h('div', { class: 'host' },
    h('div', { class: 'row' }, button('Make a new secret', async () => {
      secret = crypto.getRandomValues(new Uint8Array(32));
      await put();
      inputs().kind.onchange = put;
      keep(out, hexOf(secret));
    }, { small: true })), out);
}

/** Show a secret with what to do about it. */
export const keep = (place, secret) => fill(place, notice('Save this secret now', 'Whoever has it can release the money. This page forgets it.'), copyBox(secret, 'Secret'));

/** A secret as someone typed it. In plain text every space counts. Locks take at most 64 bytes. */
export function readSecret(text, plain) {
  const clean = text.trim();
  const bytes = plain ? new TextEncoder().encode(text) : /^(?:[0-9a-f]{2})+$/i.test(clean) ? Uint8Array.from(clean.match(/../g), pair => parseInt(pair, 16)) : null;
  if (!bytes) throw new Error('Secret: use pairs of hex digits, or choose plain text.');
  if (bytes.length > 64) throw new Error('Secret: a lock takes at most 64 bytes.');
  return bytes;
}

/** Tab keys the node made for this page. */
const made = new Set();

/**
 * Digests of the tab keys this browser session sent, by network. The node
 * lists such a key as unused until its tab is on the chain, and the page can
 * be loaded again before that.
 */
const SENT = 'nacre-tab-keys';
const sentKeys = () => JSON.parse(sessionStorage.getItem(SENT) ?? '{}');
function keepSent(network, key) {
  const all = sentKeys();
  all[network] = [...new Set([...all[network] ?? [], digest(key)])];
  sessionStorage.setItem(SENT, JSON.stringify(all));
}

/** The key of a new tab: a pasted one, one of the node that no tab uses, or a new one. */
async function tabKey(text, network) {
  if (text) {
    const key = pastedKey(text);
    if (!key || key[0] !== HYBRID) throw new Error('This is not a key for this. Paste the whole public key.');
    return key;
  }
  const sent = new Set(sentKeys()[network]);
  const spare = served('serve/tab-keys') ? (await everything('serve/tab-keys')).find(item => !sent.has(item.digest)) : null;
  const { key } = spare ?? await call('serve/tab-key-create');
  made.add(key);
  return unbase64(key);
}

const ownKey = key => made.has(base64(key));

const MOVES = [
  { operation: 'wallet/send', title: 'Send', yes: 'Send', fields: [to, total], units: '1600000' },
  {
    operation: 'wallet/time-lock', title: 'Lock until a block', yes: 'Lock', inline: true, fields: [to, total, height('unlock', 'Unlock at block')],
    terms: v => [['Unlocks at', v.unlock]], note: 'Nobody can take it back, not even you.',
  },
  {
    operation: 'wallet/hash-lock', title: 'Lock with a secret', yes: 'Lock', inline: true,
    fields: [
      to, total,
      { name: 'kind', label: 'Hash', half: true, options: [['sha', 'SHA-256, for other networks'], ['own', 'BLAKE3, only here']] },
      height('refund', 'Refund from block'),
      { name: 'digest', label: 'Hash of the secret', kind: 'hash', example: '64 character hash', hint: 'From the person you swap with, or make a new secret here.' },
      { part: maker },
    ],
    read: v => { v.own = v.kind === 'own'; },
    rows: v => [kv('Hash of the secret', id(v.digest, 'Hash'), HASHES[v.own ? 1 : 0])],
    terms: v => [['Can be refunded from', v.refund]],
    note: 'Whoever shows the secret before that block sends the money to the recipient. After it the money can only come back to you.',
  },
  {
    operation: 'wallet/stream-open', title: 'Pay over time', yes: 'Start paying', inline: true,
    fields: [to, { ...total, label: 'Total amount' }, height('start', 'From block'), height('end', 'Until block'), { ...height('cliff', 'First payout at block'), hint: 'What adds up before is paid out from this block on.' }],
    read: v => {
      const [start, end, cliff] = [v.start, v.end, v.cliff].map(BigInt);
      if (start >= end) throw new Error('The last block has to come after the first.');
      if (cliff < start || cliff > end) throw new Error('The first payout has to be between the two blocks.');
    },
    terms: v => [['From', v.start], ['Until', v.end], ['First payout at', v.cliff]],
    note: SHARED,
  },
  {
    operation: 'wallet/schedule-open', title: 'Pay in parts', yes: 'Start paying', inline: true,
    fields: [to, { ...total, label: 'Amount each time' }, height('first', 'First at block'), { ...height('every', 'Blocks between'), example: 'Blocks', hint: `${blocks(4320)}.` }, { ...height('count', 'Number of payments'), example: '12' }],
    read: v => { if (BigInt(v.every) === 0n || BigInt(v.count) === 0n) throw new Error('Use at least one block and one payment.'); },
    sum: v => v.amount * BigInt(v.count),
    rows: v => [kv('Each time', money(v.amount)), kv('Payments', count(v.count), v.count > 1n && `Every ${blocks(v.every)}`)],
    terms: v => [['First at', v.first], v.count > 1n && ['Last at', v.first + (v.count - 1n) * v.every]].filter(Boolean),
    note: SHARED,
  },
  {
    operation: 'wallet/escrow-open', title: 'Pay through escrow', yes: 'Fund escrow', inline: true,
    fields: [to, total, { ...to, name: 'arbiter', label: 'Who decides', hint: 'Can release it or send it back if you two disagree.' }, height('deadline', 'Deadline block')],
    terms: v => [['Deadline', v.deadline]],
    note: 'Before the deadline you or the arbiter can release it, and the recipient or the arbiter can send it back. After it the money can only come back to you.',
  },
  { operation: 'wallet/claim', title: 'Release a lock', yes: 'Release', inline: true, fields: [lock], rows: shown, note: 'The money goes to the recipient of the lock, whoever sends this.' },
  { operation: 'wallet/refund', title: 'Refund a lock', yes: 'Refund', inline: true, fields: [lock], note: 'The money goes back to the account that locked it.' },
  { operation: 'wallet/stream-withdraw', title: 'Collect a payment', yes: 'Collect', inline: true, fields: [payment], note: EARNED },
  { operation: 'wallet/schedule-claim', title: 'Collect a payment', yes: 'Collect', inline: true, fields: [payment], note: EARNED },
  {
    operation: 'wallet/tab-open', title: 'Prepay a provider', yes: 'Prepay', units: '1500000', stores: values => 188 + values.key.length,
    fields: [
      { ...to, name: 'provider', label: 'Provider' }, { ...total, label: 'Deposit' }, height('expiry', 'Ends at block', 'The provider can collect for 144 blocks after that.'),
      { name: 'key', label: 'Key', kind: 'long', free: () => served('serve/tab-key-create'), hint: 'The public key that confirms what you owe.', easy: 'Leave this empty and the node makes one.' },
    ],
    read: async (values, network) => { values.key = await tabKey(values.key, network); },
    rows: v => [kv('Key', id(digest(v.key), 'Key digest'), ownKey(v.key) ? 'Kept by this node' : 'Yours')],
    sent: (v, network) => keepSent(network, v.key),
    terms: v => [['Ends at', v.expiry], ['Can be closed from', v.expiry + GRACE]],
    note: 'The provider collects only what your questions cost. The rest comes back.',
  },
  { operation: 'wallet/tab-top-up', title: 'Add to a prepaid balance', yes: 'Add', units: '1500000', inline: true, fields: [tab, total], note: 'The end block stays the same.' },
  { operation: 'wallet/tab-close', title: 'Close a prepaid balance', yes: 'Close it', units: '1500000', inline: true, fields: [tab], note: 'The whole amount comes back to this account.' },
  // The screen for bounties adds the forms and the dates of these.
  { operation: 'bounty/open', title: 'Open a bounty', yes: 'Open bounty with', units: '1500000', inline: true, fields: [{ ...total, label: 'Reward' }] },
  { operation: 'bounty/reveal', title: 'Show a bounty test', yes: 'Show test', units: '1500000', inline: true, fields: [{ ...object, label: 'Bounty' }] },
  { operation: 'bounty/settle', title: 'Pay out a bounty', yes: 'Pay out', units: '1500000', inline: true, fields: [{ ...object, label: 'Bounty' }] },
];

/** After a tab ends, its provider can still collect for this many blocks. */
export const GRACE = 144n;

/** Blocks in a week, the usual length of a tab. */
export const WEEK = 1008n;

/** An inline move has its own place on the screen and starts there. */
export const moves = () => MOVES.filter(move => !move.inline && served(move.operation));
/** What the wallet can do once the node runs it. */
export const later = () => MOVES.filter(({ operation }) => operation.startsWith('wallet/') && !built(operation));
export const move = operation => MOVES.find(item => item.operation === operation);
export const balance = (account, asset = NACRE) => call('wallet/balance', { account, asset, source: HEAD });

const smaller = (a, b) => (a < b ? a : b);

/** What a payment over time earned its recipient by a block, collected or not. */
export function earned({ operation, amount: each, ...v }, height) {
  if (operation === 'wallet/stream-open') {
    if (height < v.cliff) return 0n;
    return (each * (smaller(height, v.end) - v.start)) / (v.end - v.start);
  }
  return height < v.first ? 0n : each * smaller((height - v.first) / v.every + 1n, v.count);
}

/** Everything a payment over time can pay, and the block where it is all earned. */
export const whole = v => (v.operation === 'wallet/stream-open' ? { total: v.amount, last: v.end } : { total: v.amount * v.count, last: v.first + (v.count - 1n) * v.every });

const pair = (cap, left) => ({ cap: BigInt(cap), left: BigInt(left) });

/** One approved key as the node reports it. All of it is about the next block. */
function status(session) {
  const nacre = session.assets.find(item => item.asset === NACRE);
  return {
    at: session.at, number: session.key_id, active: session.active, actions: BigInt(session.actions), recipients: session.recipients, lane: session.lane,
    limits: session.assets.map(item => ({ asset: item.asset, limit: BigInt(item.period_limit) })),
    // `queued` also counts payments that wait for a block, whoever sent them.
    nonce: BigInt(session.lanes[session.lane]), queued: BigInt((session.queued_lanes ?? session.lanes)[session.lane]), chainExpiry: BigInt(session.chain_expiry), expiry: smaller(BigInt(session.chain_expiry), BigInt(session.budget_expiry)),
    today: pair(nacre?.period_limit ?? 0, nacre?.period_remaining ?? 0),
    fees: pair(session.fee_cap, session.fee_remaining), spend: pair(session.spend_cap, session.spend_remaining), requests: pair(session.requests, session.requests_remaining),
  };
}

const session = async (account, number) => status((await call('wallet/session-status', { session: { account, key_id: number } })).session);

/** Accounts this page has a session key for. */
export const payers = async () => [...new Set((await call('wallet/session-status')).approved_sessions.map(item => item.account))];

const same = (a, b) => JSON.stringify(a, plain) === JSON.stringify(b, plain);
const plain = (_, value) => (typeof value === 'bigint' ? String(value) : value);

/**
 * Which record on the chain an approved key is. The node lists the records in
 * the order of their numbers and leaves out removed ones, so without a gap the
 * number is the place. With one, everything the record and the node's report
 * have in common decides, down to what is left of today's limit.
 */
function recordOf(key, records, numbers, head) {
  const fits = record => record && same([record.lane, record.actions, record.expiry, record.recipients, record.limits], [key.lane, key.actions, key.chainExpiry, key.recipients, key.limits]);
  if (records.length === numbers && fits(records[key.number])) return records[key.number];
  const alike = records.filter(fits);
  return alike.find(record => allowance(record, head + 1n).left === key.today.left) ?? alike[0];
}

/**
 * Session keys of an account. `keys` are those this page may use. `others` are
 * on the chain without an approval for it. They have a number where the list has no gap.
 */
export async function sessionKeys(account) {
  const load = async item => read(item.id, 0, Math.min(Number(item.bytes), 1048576));
  const [now, { approved_sessions: approved }] = await Promise.all([balance(account), call('wallet/session-status')]);
  const owner = proven(await load(now.proof));
  // The node does not know an account that never received anything, and its proof shows that it has no keys.
  const references = owner === null ? [] : await collect('wallet/session-keys', { account }, 32);
  const records = (await Promise.all(references.map(load))).map(sessionKey).filter(Boolean);
  const found = owner === null ? [] : await Promise.all(approved.filter(item => item.account === account).map(({ key_id: number }) => session(account, number).catch(error => {
    // An approval can outlive its key.
    if (error instanceof ApiError && error.code === 'not-found') return null;
    throw error;
  })));
  const keys = found.filter(Boolean);
  const others = records.map((record, i) => ({ ...record, number: records.length === owner.keys ? i : null }));
  for (const key of keys) {
    const record = recordOf(key, others, owner.keys, BigInt(now.at.height));
    if (record) others.splice(others.indexOf(record), 1, null);
  }
  return { owner, at: now.at, now, spendable: BigInt(now.spendable), keys, others: others.filter(Boolean) };
}

/** What a key not approved for this page may spend in the current 144 blocks, from its own record. */
export function allowance(key, head) {
  const at = key.limits.findIndex(limit => limit.asset === NACRE);
  if (at < 0) return { cap: 0n, left: 0n };
  const now = BigInt(head);
  const used = key.spent[at].reduce((sum, [block, units]) => (block <= now && now - block < DAY ? sum + units : sum), 0n);
  const { limit } = key.limits[at];
  return { cap: limit, left: limit > used ? limit - used : 0n };
}

/** The rights of a training key: lock the pledge, register an improvement and publish it. None of them pays anyone. */
const TRAINING = (1n << 47n) | (1n << 48n) | (1n << 49n);
export const trains = key => key.actions !== 0n && (key.actions & ~TRAINING) === 0n;

const can = (key, move) => key.active && ((key.actions >> BigInt(actionTag(move.operation))) & 1n) === 1n && (move.fits?.(key) ?? true);

/** Whether one of these keys can make a kind of payment at all. */
export const payable = (keys, move) => keys.some(key => can(key, move));

/** The first limit a payment does not fit under, in words. The node checks all of them again. */
function shortfall(key, fees, leaves) {
  if (key.requests.left < 1n) return 'This page has no payments left.';
  if (fees > key.fees.left) return `This page has ${money(key.fees.left)} left for fees. This needs ${money(fees)}.`;
  if (leaves > key.spend.left) return `This page has ${money(key.spend.left)} left to spend. This needs ${money(leaves)}.`;
  if (fees + leaves > key.today.left) return `You can spend ${money(key.today.left)} more today. This needs ${money(fees + leaves)} with its fees.`;
  return null;
}

/** The budget of a request ends right after it: what was used before, and this payment. */
const budgetOf = (key, fees, leaves) => ({
  fee_cap: String(key.fees.cap - key.fees.left + fees), spend_cap: String(key.spend.cap - key.spend.left + leaves), requests: Number(key.requests.cap - key.requests.left + 1n),
});

/**
 * What a new record on the chain costs, and the block that price is from. The
 * price of an older record says nothing: it keeps the one it was made at.
 */
export async function storage(size) {
  const { at, per_byte: price } = await call('wallet/storage-price');
  return { at, price: BigInt(price), stored: BigInt(size) * BigInt(price) };
}

/**
 * Open the form for one kind of payment. `given` holds values the caller
 * knows, and `facts` rows the review shows with them. An ID among them is what
 * the facts are about, so the form keeps it. `done` gets the transaction ID.
 */
export async function pay({ move, from, network, done, given = {}, facts = [] }) {
  const { owner, keys, others, spendable } = await sessionKeys(from);
  const usable = keys.filter(key => can(key, move));
  if (!usable.length) {
    noKey(move, from, keys, others, () => pay({ move, from, network, done, given, facts }));
    return;
  }
  const name = (key, i) => `Key ${i + 1}, ${amount(smaller(key.today.left, key.spend.left))} NACRE left today`;
  const plan = form({
    network,
    fields: [
      ...move.fields.map(field => (field.part ? { part: field.part(() => plan.inputs) } : { ...field, value: given[field.name] ?? field.value, fixed: field.name === 'id' && Boolean(given.id), ...(field.free?.() && { optional: true, hint: field.easy }) })),
      { name: 'memo', label: 'Note', optional: true, hint: 'Everyone can read it. Up to 256 letters.' },
      usable.length > 1 && { name: 'session', label: 'Spending key', options: usable.map((key, i) => [String(i), name(key, i)]) },
      { heading: 'Fee', folded: true },
      { name: 'units', label: 'Work limit', kind: 'number', half: true, value: move.units ?? '600000', unit: 'units', hint: 'The most work the network may do for this payment.' },
      { name: 'rate', label: 'Highest price per unit', kind: 'number', half: true, value: String(owner.rate * 2n || 1n), unit: 'units', hint: `Now ${count(owner.rate)}. You pay only the price in the block.` },
      { name: 'tip', label: 'Tip', kind: 'amount', half: true, value: '0', unit: 'NACRE', hint: 'An extra for the miner.' },
      { name: 'window', label: 'Valid for', kind: 'number', half: true, value: '36', unit: 'blocks', hint: 'If no block takes it by then, it is dropped.' },
    ],
    yes: 'Review',
    tone: 'go',
    chain: true,
    extra: h('p', { class: 'wait' }, `${money(spendable)} ready to spend`),
    submit: async values => {
      if (given.id && values.id !== given.id) throw new Error(`This form is only for the ${move.fields[0].label.toLowerCase()} you opened. Open the other one first.`);
      const key = usable[Number(values.session ?? 0)];
      await move.read?.(values, network);
      const named = await resolve(values);
      // Collecting, releasing or closing names no recipient. The node checks those.
      if (key.recipients && [values.to, values.provider, values.arbiter].some(who => who && who !== from && !key.recipients.includes(who))) throw new Error('This page may not pay that account.');
      // The form can be open for a while, so the number and the limits are read again.
      const now = await session(from, key.number);
      await review({ move, from, network, values, named, key: now, rate: owner.rate, facts, sent: () => move.sent?.(values, network), finish: tx => { box.close(); done?.(tx, values); } });
    },
  });
  const box = dialog({ title: move.title, body: plan });
}

/** What an account says while this page has no key to pay from it. A person approves one outside of the page, which never asks for the main key (08, 11.7). */
export const OFF = 'Payments from this page are off';
export const KEYLESS = 'Paying from here takes a spending key with a daily limit and an end. You approve it once with your wallet password, on the computer with your wallet.';
export const SET_UP = 'Set up payments from this page';

/** The way out of `OFF`, where the wallet of the account is on this computer. */
export const payDoor = (account, done, small = true) => canSetUp(account) && button(SET_UP, () => setUpPayments({ account, done }), { small, tone: 'go', chain: true });

/** Why this page cannot pay from an account, or null when it can. */
export function unpayable(all, rest) {
  // A key that trains is no way to pay.
  const [keys, others] = [all, rest].map(list => list.filter(key => !trains(key)));
  if (keys.some(key => key.active)) return null;
  if (keys.length) return `The spending key for this page has ended. ${KEYLESS}`;
  return others.length ? `This account has a spending key, but not one for this page. ${KEYLESS}` : KEYLESS;
}

/** Why no key of the account fits. */
function noKey(move, from, keys, others, again) {
  const off = unpayable(keys, others);
  const [title, text] = off ? [OFF, off] : ['The spending key does not allow this', move.misfit ?? 'A spending key can do only what it was made for.'];
  const box = dialog({ title: move.title, body: h('div', { class: 'state' }, h('b', null, title, ' ', info(text)), h('p', null, off ? 'You can still receive money and mine.' : `This page may: ${[...new Set(keys.filter(key => key.active).flatMap(allowed))].join(', ')}.`), off && canSetUp(from) && button(SET_UP, async () => { await setUpPayments({ account: from, done: () => ready(from, again) }); box.close(); }, { small: true, tone: 'go', chain: true })) });
}

/** Go on with what a person wanted to pay, if the way to it is open by now. */
async function ready(account, go) {
  const { keys, others } = await sessionKeys(account);
  if (!unpayable(keys, others)) await go();
}

/** Ask which account pays when this page has keys for more than one. */
export async function fromAccount(title, go) {
  const accounts = await payers();
  if (!accounts.length) {
    const own = node.own.has(node.payout) ? node.payout : [...node.own.keys()][0];
    const box = dialog({ title, body: h('div', { class: 'state' }, h('b', null, OFF, ' ', info(KEYLESS)),
      own && canSetUp(own) ? button(SET_UP, async () => { await setUpPayments({ done: from => ready(from, () => go(from)) }); box.close(); }, { small: true, tone: 'go', chain: true })
        : h('a', { class: 'btn sec small', href: '#/wallet/security', onclick: () => box.close() }, 'See spending keys')) });
    return;
  }
  if (accounts.length === 1) {
    await go(accounts[0]);
    return;
  }
  const labels = served('wallet/accounts') ? new Map((await collect('wallet/accounts', {}, 200)).map(item => [item.account, item.label])) : new Map();
  const box = dialog({ title, body: form({
    fields: [{ name: 'from', label: 'Pay from', options: accounts.map(account => [account, labels.get(account) || short(account)]) }], yes: 'Next', tone: 'sec',
    submit: async ({ from }) => { await go(from); box.close(); },
  }) });
}

const target = async name => (await call('wallet/resolve', { name, source: HEAD })).account;

/** Names become accounts here. The review shows both. */
export async function resolve(values) {
  const named = {};
  for (const [field, value] of Object.entries(values)) {
    // A chosen file has a name too, and that is not one of an account.
    if (!value?.name || value instanceof File) continue;
    const account = await target(value.name);
    values[field] = account;
    named[account] = value.name;
  }
  return named;
}

async function review({ move, from, network, values, named, key, rate, facts, sent: mark, finish }) {
  const { operation } = move;
  // A lane takes its payments in order, and the node takes only the next one.
  if (key.queued !== key.nonce) throw new Error('Your last payment still waits for its block. Send this one after it.');
  const memo = new TextEncoder().encode(values.memo ?? '');
  if (memo.length > 256) throw new Error('The note is too long.');
  const paid = terms => (move.sum ? move.sum(terms) : (terms.amount ?? 0n));
  // A new record on the chain costs a deposit for its size.
  const size = move.stores?.(values) ?? RECORD[operation];
  // The price belongs to the block the payment names. After another block the node refuses it, and the next review asks again.
  const { at, stored } = size ? await storage(size) : { at: served('chain/head') ? await call('chain/head') : key.at, stored: 0n };
  // What it can cost now, and at most until it lands.
  const [units, tip] = [BigInt(values.units), values.tip];
  const [fees, most] = [rate, values.rate].map(price => baseFee(price, units) + tip);
  const leaves = (values.amount === undefined ? 0n : paid(values)) + stored;
  const lacks = shortfall(key, fees, leaves);
  if (lacks) throw new Error(lacks);
  const latest = BigInt(at.height) + BigInt(values.window);
  // Some requests are of no use after a block. They end there and cost nothing.
  const valid = move.last ? smaller(latest, move.last(values)) : latest;
  const input = {
    submit: {
      at,
      sender: from,
      lane: key.lane,
      nonce: String(key.nonce),
      max_base_fee: values.rate,
      tip: String(values.tip),
      unit_limit: values.units,
      valid_until: String(valid),
      sponsor: null,
      payer_proof: null,
      memo: base64(memo),
      budget: { account: from, key_id: key.number, ...budgetOf(key, most, leaves), expiry: String(valid + 1n) },
    },
  };
  input.action = encodeAction(operation, { ...values, asset: NACRE });
  const person = account => [named[account] && h('b', null, named[account]), ' ', h('code', { class: 'full' }, address(account, network))];
  await ask({
    operation,
    input,
    title: `Review: ${move.title.toLowerCase()}`,
    yes: values.amount === undefined ? move.yes : `${move.yes} ${money(paid(values))}`,
    network,
    // Read back from the request, so a mistake above cannot hide here.
    terms: sent => {
      const now = decodeAction(operation, sent.action);
      return {
        sum: now.amount === undefined ? undefined : paid(now),
        warn: move.warn,
        leaves: paid(now) + stored,
        rows: [
          now.to && kv('To', person(now.to)),
          now.provider && kv('Provider', person(now.provider)),
          now.arbiter && kv('Arbiter', person(now.arbiter)),
          now.id && kv(move.fields[0].label, id(now.id)),
          facts,
          move.rows?.(now),
          stored > 0n && kv('Deposit', money(stored), undefined, 'It comes back when this is settled.'),
          now.asset && now.asset !== NACRE && kv('Asset', id(now.asset)),
          (move.terms?.(now) ?? []).map(([label, block]) => kv(label, `Block ${count(block)}`, until(block, at.height))),
          values.memo && kv('Public note', values.memo),
          kv('Left after this', `${money(key.today.left - fees - leaves)} today`, `${money(key.spend.left - leaves)} and ${count(key.requests.left - 1n)} ${key.requests.left === 2n ? 'payment' : 'payments'} in all`, 'What this page may still spend with its key.'),
          !move.note && kv('Can be undone', 'No'),
        ],
        note: move.note,
      };
    },
    // The owner of a name can point it somewhere else during the review.
    before: async () => {
      for (const [account, name] of Object.entries(named)) {
        if (await target(name) !== account) throw new Error(`${name} now belongs to another account.`);
      }
    },
    // It may be on its way even when the answer got lost.
    lost: mark,
    run: ({ id: tx }) => {
      mark();
      toast('Sent. It waits for the next block', 'ok');
      finish(tx);
    },
  });
}

/** Names of the payments a session key may make. */
export const allowed = key => [...new Set(MOVES.filter(move => ((key.actions >> BigInt(ACTIONS[move.operation][0])) & 1n) === 1n).map(move => move.title))];
