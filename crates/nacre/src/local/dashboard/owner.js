// What only the main key may change: stakes, names, assets, session keys, a
// recovery and the account itself. The page fills in one named command and says
// what it can cost. The terminal shows the exact effect and asks for the key.

import { call, collect, served } from '/api.js';
import { h } from '/dom.js';
import { NACRE, address, amount, count, money, short, until } from '/format.js';
import { STOP, hand, humanCommand } from '/human.js';
import { RECORD, balance, resolve, sessionKeys, storage } from '/money.js';
import { ACTIONS, PASSKEY, actionBytes, pastedKey } from '/nbe.js';
import { node } from '/state.js';
import { account, button, command, dialog, facts, form, id, kv, paged, pill } from '/ui.js';

const YEAR = 52560;
const NAME = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

/** Every change with the fields it takes. The keys are the operations. */
const DO = {
  'wallet/stake': ['Stake NACRE', 'amount', 'delay'],
  'wallet/unstake': ['Ask for a stake back', 'stake'],
  'wallet/withdraw': ['Take a stake back', 'stake'],
  'wallet/name-register': ['Register a name', 'name', 'years'],
  'wallet/name-renew': ['Renew a name', 'name', 'years'],
  'wallet/name-set-target': ['Point a name to an account', 'name', 'to'],
  'wallet/name-transfer': ['Give a name away', 'name', 'owner'],
  'wallet/asset-create': ['Create an asset', 'form', 'decimals', 'most', 'issuer', 'about'],
  'wallet/asset-mint': ['Issue units of an asset', 'asset', 'to', 'units', 'detail'],
  'wallet/asset-burn': ['Destroy units of an asset', 'asset', 'units'],
  'wallet/asset-set-authority': ['Change who can issue', 'asset', 'next'],
  'wallet/close-account': ['Close this account', 'rest'],
};
const FIELDS = [
  { name: 'amount', label: 'Amount', kind: 'amount', unit: 'NACRE' },
  { name: 'delay', label: 'Wait before it comes back', kind: 'number', unit: 'blocks', value: '1008', hint: `From 1 to ${count(YEAR)} blocks, counted from the day you ask for it.` },
  { name: 'stake', label: 'Stake', kind: 'hash' },
  { name: 'name', label: 'Name', example: 'coffee-bar', hint: '3 to 63 small letters, digits and hyphens.' },
  { name: 'years', label: 'Years', kind: 'number', value: '1', hint: 'Up to 10. The rent is burned.' },
  { name: 'to', label: 'Account', kind: 'payee', example: 'Address or registered name' },
  { name: 'owner', label: 'New owner', kind: 'payee', example: 'Address or registered name' },
  { name: 'asset', label: 'Asset', kind: 'hash' },
  { name: 'units', label: 'Units', kind: 'number', hint: 'Whole units. For single items this is the number of the item.' },
  { name: 'form', label: 'Kind', half: true, options: [['equal', 'Equal units'], ['single', 'Single items']] },
  { name: 'decimals', label: 'Decimals', kind: 'number', half: true, value: '0' },
  { name: 'most', label: 'Most that can exist', kind: 'number', optional: true, hint: 'Empty means no limit.' },
  { name: 'issuer', label: 'Who can issue it', kind: 'payee', optional: true, hint: 'Empty means nobody, ever.' },
  { name: 'about', label: 'Description', kind: 'hash', example: '64 character ID', hint: 'BLAKE3 hash of the text or file that describes it.' },
  { name: 'detail', label: 'Description of the item', kind: 'hash', example: '64 character ID', optional: true, hint: 'Only for single items.' },
  { name: 'next', label: 'New issuer', kind: 'payee', optional: true, hint: 'Empty ends issuing for good.' },
  { name: 'rest', label: 'Everything left goes to', kind: 'payee', example: 'Address or registered name', hint: 'The account has to be empty of stakes, names, assets, locks and tabs.' },
];

/** The fields of an action in the order it is written. */
const terms = v => ({
  provider: false, amount: v.amount ?? v.units, delay: v.delay, id: v.stake ?? v.asset, name: v.name, years: v.years, to: v.to ?? v.owner ?? v.rest,
  form: v.form && { single: v.form === 'single', decimals: v.decimals, most: v.most }, authority: v.issuer ?? v.next, metadata: v.about ?? v.detail,
});

/** The rent of a name, in base units. Every letter below six makes it ten times as much. */
const rent = ({ name, years }) => BigInt(years) * 10n ** BigInt(12 - Math.min(name.length, 6));

/** What can leave the account besides fees. A deposit is the largest the record can need. */
async function costs(operation, v, owner) {
  const size = RECORD[operation] ? RECORD[operation] + (v.name?.length ?? 0) : 0;
  const [{ stored }, all] = await Promise.all([size ? storage(size) : { stored: 0n }, operation === 'wallet/close-account' ? balance(owner) : null]);
  const burned = ['wallet/name-register', 'wallet/name-renew'].includes(operation) ? rent(v) : 0n;
  const paid = all ? BigInt(all.spendable) : operation === 'wallet/stake' ? v.amount : 0n;
  return { stored, burned, paid };
}

/** The review of a change and its command. `rows` say what it changes. The account signs and pays, unless `payer` does. */
async function give({ change: operation, owner, payer = owner, action, title, rows, stored = 0n, burned = 0n, paid = 0n, before, after }) {
  const units = 1500000n;
  const spend = stored + burned + paid;
  const line = await humanCommand(operation, payer, action, { units, spend });
  hand({
    title, line, before: before ?? STOP,
    rows: facts(
      kv('Account', h('code', { class: 'full' }, address(owner, node.network))),
      payer !== owner && kv('Signed and paid by', h('code', { class: 'full' }, address(payer, node.network))),
      rows,
      stored > 0n && kv('Storage deposit', `At most ${money(stored)}`, 'It comes back when the record is removed'),
      burned > 0n && kv('Rent', money(burned), 'Burned, not returned')),
    after: after ?? 'Start the node again to send it with its next block.',
  });
}

const LABELS = Object.fromEntries(FIELDS.map(({ name, label }) => [name, label]));
const shown = (name, value, named) => {
  if (value === undefined) return null;
  if (name === 'amount') return money(value);
  if (name === 'form') return value === 'single' ? 'Single items' : 'Equal units';
  if (/^[0-9a-f]{64}$/.test(value)) return ['to', 'owner', 'issuer', 'next', 'rest'].includes(name) ? [named[value] && h('b', null, named[value], ' '), h('code', { class: 'full' }, address(value, node.network))] : h('code', { class: 'full' }, value);
  return name === 'name' ? value : count(value);
};

/** The form for one kind of change. `given` holds what the caller knows about the record. */
export function change(owner, operations, given = {}) {
  const fixed = Object.keys(given);
  const box = dialog({
    title: operations.length === 1 ? DO[operations[0]][0] : 'New',
    body: form({
      network: node.network,
      fields: [
        operations.length > 1 && { name: 'operation', label: 'What to do', options: operations.map(operation => [operation, DO[operation][0]]) },
        ...FIELDS.map(field => ({ ...field, value: given[field.name] ?? field.value, fixed: fixed.includes(field.name), when: inputs => {
          if (field.name === 'decimals' && inputs.form.value === 'single') return null;
          return DO[inputs.operation?.value ?? operations[0]].includes(field.name, 1) && field.label;
        } })),
      ],
      yes: 'Make the command', tone: 'sec',
      submit: async ({ operation = operations[0], ...values }) => {
        for (const name of fixed) if (values[name] !== given[name]) throw new Error(`This form is only for the ${LABELS[name].toLowerCase()} you opened.`);
        if (values.name && !NAME.test(values.name)) throw new Error('Name: use 3 to 63 small letters, digits and hyphens.');
        if (values.years && !(BigInt(values.years) >= 1n && BigInt(values.years) <= 10n)) throw new Error('Years: use 1 to 10.');
        const named = await resolve(values);
        const action = actionBytes(operation, terms(values));
        const cost = await costs(operation, values, owner);
        box.close();
        await give({ change: operation, owner, action, title: DO[operation][0], ...cost, rows: Object.entries(values).map(([name, value]) => { const text = shown(name, value, named); return text && kv(LABELS[name], text); }) });
      },
    }),
  });
}

// ---- session keys and recovery

/** What a session key can be allowed to do, in groups a person can tell apart. */
const MAY = [
  ['send', 'Send', true, 'wallet/send', 'wallet/batch-send'],
  ['later', 'Lock money and pay over time', true, 'wallet/time-lock', 'wallet/hash-lock', 'wallet/claim', 'wallet/refund', 'wallet/escrow-open', 'wallet/stream-open', 'wallet/stream-withdraw', 'wallet/schedule-open', 'wallet/schedule-claim'],
  ['tabs', 'Open, fill and close tabs', true, 'wallet/tab-open', 'wallet/tab-top-up', 'wallet/tab-close'],
  ['bounties', 'Open, show and pay out bounties', false, 'bounty/open', 'bounty/reveal', 'bounty/settle'],
];
const LANES = 16;

/** Add a session key. Its secret half stays wherever the key was made. */
export async function addKey(owner) {
  const [{ keys, others }, { height }] = await Promise.all([sessionKeys(owner), call('chain/head')]);
  const taken = new Set([...keys, ...others].map(key => key.lane));
  // Lane 0 is the main key's. Two keys on one lane wait for each other.
  const lane = Array.from({ length: LANES - 1 }, (_, i) => i + 1).find(free => !taken.has(free)) ?? 1;
  const box = dialog({
    title: 'Add a session key',
    className: 'big',
    body: form({
      network: node.network,
      fields: [
        { name: 'key', label: 'Public key', kind: 'long', hint: 'From the program that will use the key. It keeps the secret half.' },
        { name: 'limit', label: 'Can spend each day', kind: 'amount', half: true, unit: 'NACRE' },
        { name: 'expiry', label: 'Ends at block', kind: 'number', half: true, value: String(BigInt(height) + 4320n), hint: `Now block ${count(height)}. 144 blocks are about a day.` },
        { name: 'only', label: 'Can pay only', kind: 'payee', optional: true, example: 'Address or registered name', hint: 'Empty means anyone.' },
        { heading: 'What it may do' },
        ...MAY.map(([name, label, value]) => ({ name, label, kind: 'flag', value })),
      ],
      yes: 'Make the command', tone: 'sec',
      submit: async ({ key: text, limit, expiry, ...values }) => {
        const key = pastedKey(text);
        if (!key) throw new Error('This is not a public key. Paste the whole line.');
        // The chain takes a passkey only next to a second key, and this form has one.
        if (key[0] === PASSKEY) throw new Error('A passkey cannot be a session key by itself. Paste the public key a program made for this.');
        if (limit === 0n) throw new Error('Can spend each day: use more than zero.');
        if (BigInt(expiry) <= BigInt(height) + 1n) throw new Error('Ends at block: use a later block.');
        const may = MAY.filter(([name]) => values[name]);
        if (!may.length) throw new Error('Choose at least one thing it may do.');
        if (values.bounties && values.only) throw new Error('Opening a bounty needs a key that can pay anyone.');
        const named = await resolve(values);
        const actions = may.flatMap(([, , , ...operations]) => operations).reduce((all, operation) => all | (1n << BigInt(ACTIONS[operation][0])), 0n);
        const recipients = values.only ? [values.only] : null;
        const { stored } = await storage(RECORD['wallet/session-key-add'] + key.length + (recipients ? 33 : 0));
        box.close();
        await give({
          change: 'wallet/session-key-add', owner, title: 'Add a session key', stored,
          action: actionBytes('wallet/session-key-add', { key, co: null, expiry, limits: [{ asset: NACRE, limit }], recipients, actions, lane }),
          rows: [
            kv('Can spend each day', money(limit)), kv('Can pay', recipients ? shown('to', values.only, named) : 'Anyone'), kv('May', may.map(([, label]) => label).join(', ')),
            kv('Ends at', `Block ${count(expiry)}`, until(expiry, height)), kv('Lane', count(lane), taken.has(lane) && 'Shared with another key')],
          after: 'Start the node again to send it. To use the key on this page, the operator then names it with its limits in the sessions folder of the node.',
        });
      },
    }),
  });
}

/** End one session key before its last block. */
export const revokeKey = (owner, { number, expiry }) => give({
  change: 'wallet/session-key-revoke', owner, title: 'End a session key', action: actionBytes('wallet/session-key-revoke', { account: owner, key: number }),
  rows: [kv('Session key', count(number)), kv('Would end at', `Block ${count(expiry)}`)], after: 'Start the node again to send it. Nobody can pay with the key after that, and its storage deposit comes back.',
});

export const cancelRecovery = owner => give({
  change: 'wallet/recovery-cancel', owner, title: 'Cancel the recovery', action: actionBytes('wallet/recovery-cancel', {}),
  rows: null, after: 'Start the node again to send it. Then find out who has your recovery key, and replace it.',
});

/**
 * Anyone can finish a recovery whose time has come, and pays for it. The old
 * main key of the account is often lost, so another account does it by default.
 */
export async function finishRecovery(owner) {
  const own = served('wallet/accounts') ? (await collect('wallet/accounts', {}, 200)).filter(item => !item.watch_only) : [];
  const others = own.filter(item => item.account !== owner);
  const OTHER = 'other';
  const box = dialog({
    title: 'Finish the recovery',
    body: form({
      network: node.network,
      fields: [
        { name: 'from', label: 'Signed and paid by', options: [...others.map(item => [item.account, item.label || short(item.account)]), [OTHER, 'Another account'], [owner, 'This account, with its old main key']], hint: 'You need the main key of this account. It pays the fee and changes nothing else.' },
        { name: 'other', label: 'Address of that account', kind: 'account', example: 'Address', when: inputs => inputs.from.value === OTHER && 'Address of that account' },
      ],
      yes: 'Make the command', tone: 'sec',
      submit: async ({ from, other }) => {
        const payer = other ?? from;
        if (payer !== owner && (await balance(payer)).spendable === '0') throw new Error('This account has nothing to pay the fee with. Choose another one.');
        await give({
          change: 'wallet/recovery-finish', owner, payer, title: 'Finish the recovery', action: actionBytes('wallet/recovery-finish', { account: owner }),
          rows: null, after: 'Start the node again to send it. The new keys then control this account.',
        });
        box.close();
      },
    }),
  });
}

/** Changes whose bytes come from another program. Everything else is filled in. */
export async function byProgram(operation, owner, title, text, more = '') {
  const line = (await humanCommand(operation, owner, [], { units: 1500000n })).trimEnd();
  dialog({ title, className: 'big', body: [h('p', null, text), command(`${line} ACTION${more}`), h('p', { class: 'note' }, 'Copy it, stop the node, run it, and start the node again. If it needs a deposit or pays something out, raise spend_cap to what the terminal says.')] });
}

// ---- what the account holds

const NAMES = { stake: 'Stake', name: 'Name', asset: 'Asset', 'asset-balance': 'Asset balance', 'unique-item': 'Item' };
const who = value => account(value, node.network);
const most = (used, cap) => `${count(used)}${cap === null ? '' : ` of at most ${count(cap)}`}`;
const small = value => h('small', null, value);

/** What a record is, its state, and the changes its owner can make at the next block. */
const LOOK = {
  stake: (r, next) => {
    const free = BigInt(r.withdrawal_height) <= next;
    return {
      what: money(r.amount), note: r.provider ? 'For a provider' : `Comes back ${count(r.delay)} blocks after you ask for it`,
      state: r.release === null ? pill('Staked', 'ok') : free ? pill('Can be taken back', 'warn') : [pill('On its way back'), small(`Block ${count(r.withdrawal_height)}, ${until(r.withdrawal_height, next)}`)],
      can: r.release === null ? ['wallet/unstake'] : free ? ['wallet/withdraw'] : [],
    };
  },
  name: (r, next) => {
    const live = next < BigInt(r.expiry);
    return {
      what: r.name, note: ['Points to ', who(r.target)],
      state: [live ? pill('Live', 'ok') : pill('Expired', 'warn'), small(live ? `Through block ${count(BigInt(r.expiry) - 1n)}, ${until(BigInt(r.expiry) - 1n, next)}` : `Yours to renew through block ${count(BigInt(r.grace_end) - 1n)}`)],
      can: next >= BigInt(r.grace_end) ? [] : live ? ['wallet/name-renew', 'wallet/name-set-target', 'wallet/name-transfer'] : ['wallet/name-renew'],
    };
  },
  asset: (r, next, owner) => ({
    what: r.decimals === null ? 'Single items' : `Equal units, ${r.decimals} decimals`, note: r.decimals === null ? `${most(r.issued, r.cap)} issued` : `${most(r.outstanding, r.cap)} in use`,
    state: r.authority === null ? pill('Issuing ended') : r.authority === owner ? pill('You can issue', 'ok') : [pill('Someone else issues'), small(who(r.authority))],
    can: r.authority === owner ? ['wallet/asset-mint', 'wallet/asset-set-authority'] : [],
  }),
  'asset-balance': r => ({ what: `${amount(r.amount, r.asset)} units`, note: ['Of ', id(r.asset, 'Asset ID')], can: ['wallet/asset-burn'] }),
  'unique-item': r => ({ what: `Item ${count(r.item)}`, note: ['Of ', id(r.asset, 'Asset ID')], can: ['wallet/asset-burn'], units: r.item }),
};

const SHORT = {
  'wallet/unstake': 'Ask back', 'wallet/withdraw': 'Take back', 'wallet/name-renew': 'Renew', 'wallet/name-set-target': 'Point', 'wallet/name-transfer': 'Give away',
  'wallet/asset-mint': 'Issue', 'wallet/asset-set-authority': 'Change issuer', 'wallet/asset-burn': 'Destroy',
};

/** Every stake, name, asset and item of an account, each with what its main key can do about it. */
export const holdings = (scope, owner) => paged({
  scope, operation: 'wallet/holdings', input: { account: owner }, head: ['Kind', 'What', 'State', ''],
  row: ({ kind, id: value, state: { record, deposit }, at }) => {
    const { what, note, state, can, units } = LOOK[kind](record, BigInt(at.height) + 1n, owner);
    const given = kind === 'name' ? { name: record.name } : kind === 'stake' ? { stake: value } : { asset: kind === 'asset' ? value : record.asset, ...(units && { units }) };
    return [[NAMES[kind], small(id(value, `${NAMES[kind]} ID`))], [what, small(note)], [state, deposit !== '0' && small(`${money(deposit)} deposit`)],
      h('div', { class: 'row tight' }, can.map(operation => button(SHORT[operation], () => change(owner, [operation], given), { small: true, tone: 'ghost' })))];
  },
  none: h('p', { class: 'note' }, 'No stakes, names or assets.'),
});

/** What someone can start without having anything yet. */
export const FRESH = ['wallet/stake', 'wallet/name-register', 'wallet/asset-create'];
