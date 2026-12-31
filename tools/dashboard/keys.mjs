// Training machines and payment keys of the fake node: the four rows, the
// requests a person approves outside of the page, and what becomes of them.
// `approve` and `make` stand for the two commands a person runs.

import { createHash, randomBytes } from 'node:crypto';

import { derive } from '../../crates/nacre/src/local/dashboard/hash.js';

const hash = text => createHash('sha256').update(String(text)).digest('hex');
const row = (role, result, fields, page = false) => ({
  role, money: false, result, job: false, served: true, terminal: false, fixture: true,
  fields: [...fields.map(([name, schema]) => ({ name, schema, required: true })), ...(page ? [{ name: 'limit', schema: 'U', required: false }, { name: 'cursor', schema: 'Text', required: false }] : [])],
});

/** The rows while the manifest of this build does not have them. */
export const KEY_ROWS = {
  'wallet/training-machines': row('R', 'TrainingMachines', [['account', 'H']], true),
  'wallet/training-request': row('L', 'TrainingRequest', [['at', 'At'], ['account', 'H'], ['items', '[Item,16]']]),
  'wallet/training-join': row('L', 'TrainingJoin', [['id', 'H']]),
  'wallet/training-cancel': row('L', 'Ack', [['id', 'H']]),
};
/** The page confirms these like a payment. */
export const KEY_ASKED = ['wallet/training-request', 'wallet/training-join', 'wallet/training-cancel'];

/** Lock the pledge, register an improvement and publish it. */
export const TRAINS = (1n << 47n) | (1n << 48n) | (1n << 49n);
const DAY = 86400000;
const PLEDGE = 4000000n;
const refuse = (code, message = 'The request cannot be used.') => { throw { code, message, hint: '' }; };

/** A file another computer would save. Its bytes mean nothing here. */
export const joinFile = name => Buffer.concat([Buffer.from([1, 0]), createHash('sha512').update(name).digest(), Buffer.alloc(2100, name)]);
export const codeOf = bytes => derive('nacre/local/training-join/v1', new Uint8Array(bytes));

/**
 * `at` and `height` give the chain, `me` the account of this node, `record` puts a payment key into the other
 * answers of the fake node. Flows call `approve`, `make`, `block` and set the rest directly.
 */
export function keys({ at, height, base, me, coin, spendable, pays, empty }) {
  const drafts = new Map();
  const machine = (label, local, state, more = {}) => ({
    label, local, fingerprint: hash(`key ${label} ${local}`), kind: 'training', actions: String(TRAINS), recipients: [], limit: String(2n * PLEDGE), used: '0', remaining: String(2n * PLEDGE), local_remaining: local ? String(2n * PLEDGE) : null,
    expiry: String(base + 900), end_ms: String(Date.now() + 6 * DAY), state, tx: null, blocker: null, id: null, comparison: null, ...more,
  });
  const self = {
    /** What the node says is missing on this computer. */
    missing: [],
    spendable,
    pledge: PLEDGE,
    items: empty ? [] : [
      machine('Studio', true, 'active', { used: String(PLEDGE), remaining: String(PLEDGE), local_remaining: String(PLEDGE) }),
      machine('Garage', false, 'expiring', { expiry: String(base + 130), end_ms: String(Date.now() + 20 * 3600000), comparison: codeOf(joinFile('Garage')) }),
    ],
    drafts,
    machine,
    /** What a person does in the terminal of the wallet computer: one yes for the whole request. */
    approve(id = [...drafts.keys()].at(-1)) {
      const { items } = drafts.get(id);
      drafts.delete(id);
      for (const item of items) {
        if (item.kind === 'revoke') { self.items.find(found => found.fingerprint === item.fingerprint).state = 'revoking'; continue; }
        if (item.replace) self.items.find(found => found.fingerprint === item.replace).state = 'revoking';
        const file = item.kind === 'import' && Buffer.from(item.file, 'base64url');
        const paid = item.kind === 'payments';
        self.items.push(machine(file ? `Computer ${codeOf(file).slice(0, 2)}` : item.label, !file, 'queued', {
          fingerprint: hash(randomBytes(8)), id, comparison: file ? codeOf(file) : null, ...(item.limit && { limit: item.limit, remaining: item.limit, local_remaining: item.limit, end_ms: item.end_ms }),
          ...(paid && { kind: 'payments', actions: String(pays.actions), recipients: item.recipients, expiry: String(base + 4000) }),
        }));
      }
    },
    /** What a person does in the terminal of a computer without the wallet: it makes its key. */
    make(id = [...drafts.keys()].at(-1)) { drafts.get(id).file = joinFile(id); },
    /** The approval of a join comes with the chain, from the other computer. */
    joined(id = [...drafts.keys()].at(-1)) {
      const { items: [item], file } = drafts.get(id);
      drafts.delete(id);
      self.items.push(machine(item.label, true, 'queued', { fingerprint: hash(randomBytes(8)), id, comparison: codeOf(file), limit: item.limit, remaining: item.limit, local_remaining: item.limit, end_ms: item.end_ms }));
    },
    /** With `slow` a block takes a key a moment before this computer has it in place. */
    slow: false,
    install() { for (const item of self.items) if (item.state === 'incomplete') Object.assign(item, { state: 'active', blocker: null }); },
    /** A block takes what is queued. */
    block() {
      for (const item of self.items) {
        if (item.state === 'queued') { Object.assign(item, self.slow && item.local ? { state: 'incomplete', blocker: 'Local installation is disabled. Check the original approval or revoke this key.' } : { state: 'active' }); if (item.kind === 'payments') pays.on(item); }
        if (item.state === 'revoking') item.state = 'revoked';
      }
    },
    pages: {},
    single: {
      'wallet/training-machines': ({ account }) => {
        // A request is no key yet. Only the key that a computer made for a join is listed before the chain has it.
        const waiting = [...drafts].filter(([, { file }]) => file).map(([id, { items: [item], file }]) => ({ ...machine(item.label, true, 'waiting'), fingerprint: hash(id), id, comparison: codeOf(file), limit: item.limit, end_ms: item.end_ms }));
        const all = [...waiting, ...self.items];
        const live = all.filter(item => item.kind === 'training' && ['active', 'expiring', 'limit-reached'].includes(item.state));
        return {
          at: at(height()), author: account, spendable: String(self.spendable), pledge: String(self.pledge), registration_fee: '0', suggested_limit: String(self.pledge), suggested_end_ms: String(Date.now() + 7 * DAY), minimum_end_ms: String(Date.now() + DAY),
          prerequisites: self.missing, combined_limit: String(live.reduce((sum, item) => sum + BigInt(item.limit), 0n)), pending_exposure: '0', items: all, next_cursor: null,
        };
      },
      'wallet/training-request': ({ at: point, account, items }) => {
        if (point.block_id !== at(height()).block_id) refuse('stale-reference', 'The reference is stale.');
        if (!items.length || items.length > 16 || (items.length > 1 && items.some(({ kind }) => kind === 'join'))) refuse('invalid-argument');
        const local = items.some(({ kind }) => ['local', 'import', 'revoke', 'payments'].includes(kind));
        if (local && account !== me) refuse('permission-denied');
        for (const item of items) {
          if ('limit' in item && (BigInt(item.limit) <= 0n || BigInt(item.end_ms) <= BigInt(Date.now()))) refuse('invalid-argument');
          if (item.kind === 'payments' && item.recipients !== null && !item.recipients.length) refuse('invalid-argument');
          if (item.kind === 'import' && !item.file) refuse('invalid-argument');
          const old = item.replace ?? (item.kind === 'revoke' ? item.fingerprint : null);
          if (old && !self.items.some(({ fingerprint }) => fingerprint === old)) refuse('not-found');
        }
        const id = randomBytes(32).toString('hex');
        drafts.set(id, { account, items });
        return { id, expires_ms: String(Date.now() + (self.lives ?? 15 * 60000)) };
      },
      'wallet/training-join': ({ id }) => {
        const file = drafts.get(id)?.file ?? refuse('not-found');
        return { file: file.toString('base64url'), fingerprint: codeOf(file) };
      },
      'wallet/training-cancel': ({ id }) => { if (!drafts.delete(id)) refuse('not-found'); return { accepted: true }; },
    },
    coin,
  };
  return self;
}
