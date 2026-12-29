// Money held by a time lock, a secret or an escrow. The node lists what an
// account locked itself. Whoever else is in it needs the transaction that locked it.

import { collect, served } from '/api.js';
import { h } from '/dom.js';
import { address, count, money, until, words } from '/format.js';
import { lockHash } from '/hash.js';
import { decideEscrow } from '/human.js';
import { move, pay, readSecret } from '/money.js';
import { node } from '/state.js';
import { account, button, dialog, empty, facts, id, kv, paged, pill } from '/ui.js';

const TITLES = { 'wallet/time-lock': 'Locked until a block', 'wallet/hash-lock': 'Locked with a secret', 'wallet/escrow-open': 'Escrow' };
export const held = act => act.operation in TITLES;

/** A row of the node's list, as the action that locked the money. */
function locked({ kind, id: made, to, asset, amount, height, domain_hash: own, digest, arbiter }) {
  const act = { to, asset, amount: BigInt(amount), made: [kind === 'escrow' ? 'Escrow' : 'Lock', made] };
  const at = BigInt(height);
  return kind === 'time-lock' ? { ...act, operation: 'wallet/time-lock', unlock: at }
    : kind === 'hash-lock' ? { ...act, operation: 'wallet/hash-lock', own, digest, refund: at } : { ...act, operation: 'wallet/escrow-open', arbiter, deadline: at };
}

/** Whether a lock is settled, from the list of the account that made it. Undefined while nobody here can tell. */
export async function settledLock(owner, made) {
  if (!served('wallet/locks')) return undefined;
  const rows = await collect('wallet/locks', { account: owner }, 400).catch(() => []);
  return rows.find(row => row.id === made)?.settled;
}

/** What an account locked, newest first. `act` gets a row and shows it with its controls. */
export const lockList = (scope, owner, open) => paged({
  scope, operation: 'wallet/locks', input: { account: owner }, head: ['Kind', 'Amount', 'To', 'State', ''],
  row: row => {
    const act = locked(row);
    const [text, tone] = row.settled ? ['Settled', 'off'] : stage(act, BigInt(row.at.height) + 1n);
    const [name, height] = act.unlock !== undefined ? ['Opens at', act.unlock] : act.refund !== undefined ? ['Refund from', act.refund] : ['Deadline', act.deadline];
    return [TITLES[act.operation], money(act.amount, act.asset), account(act.to, node.network), [pill(text, tone), !row.settled && h('small', null, `${name} block ${count(height)}, ${until(height, row.at.height)}`)],
      button('Details', () => open(act, row), { small: true, tone: 'ghost' })];
  },
  none: empty('Nothing locked yet', 'Money you lock for someone shows up here until it is settled, and after.'),
});

/** One lock of the list in full. */
export function showLock(act, { settled, at }, mine, sender, done) {
  const box = dialog({ title: act.made[0], className: 'big', body: holding(act, { sender, mine, next: BigInt(at.height) + 1n, worked: true, settled, close: () => box.close(), done }) });
}

/** What can happen to it in the block after `next - 1`. */
function stage(act, next) {
  if (act.operation === 'wallet/time-lock') return next >= act.unlock ? ['Can be released', 'ok'] : ['Locked', 'off'];
  if (act.operation === 'wallet/hash-lock') return next < act.refund ? ['Waiting for the secret', 'off'] : ['Can be refunded', 'warn'];
  return next < act.deadline ? ['Waiting for a decision', 'off'] : ['Can be sent back', 'warn'];
}

/** Showing the secret is what releases a hash lock, so a wrong one never leaves the page. */
const unlocking = act => ({
  ...move('wallet/claim'),
  fields: [
    ...move('wallet/claim').fields,
    { name: 'secret', label: 'Secret', example: 'Hex digits', raw: true },
    { name: 'plain', label: 'Written as', options: [['hex', 'Hex digits'], ['plain', 'Plain text']] },
  ],
  read: async values => {
    values.preimage = readSecret(values.secret, values.plain === 'plain');
    const loose = values.plain === 'plain' && values.secret !== values.secret.trim();
    if (await lockHash(values.preimage, act.own) !== act.digest) throw new Error(`This is not the secret of this lock. Nothing was sent.${loose ? ' It has a space at one of its ends, and that counts.' : ''}`);
  },
  note: 'Everyone can read the secret once this is sent. The money goes to the recipient of the lock.',
});

/**
 * One lock or escrow. `mine` holds the accounts this person can act for with
 * their names. `worked` is null while nobody knows whether it was made, and
 * `settled` is undefined while nobody here can tell whether the money left it.
 */
export function holding(act, { sender, mine, next, worked, settled, close, done }) {
  const [, made] = act.made;
  const escrow = act.operation === 'wallet/escrow-open';
  const [text, tone] = settled ? ['Settled', 'off'] : stage(act, next);
  const people = [...new Set([sender, act.to, act.arbiter])].filter(who => who && mine.has(who));
  // The request names only the lock, so the review adds who gets the money.
  const settle = (plan, from, who = act.to) => button(plan.yes, async () => {
    close();
    await pay({ move: plan, from, network: node.network, given: { id: made }, done,
      facts: [kv('Amount', money(act.amount, act.asset)), kv('Goes to', h('code', { class: 'full' }, address(who, node.network)))] });
  }, { tone: 'go', chain: true });
  const decide = (release, who) => button(release ? 'Release it' : 'Send it back', async () => { close(); await decideEscrow({ account: who, escrow: made, act, sender, release }); });
  const early = next < act.deadline;
  const [claims, refunds] = ['wallet/claim', 'wallet/refund'].map(served);
  // Each action with the accounts that may send it. One without a key here must not hide another that has one.
  const actions = [
    [claims && act.unlock <= next, () => true, who => settle(move('wallet/claim'), who)],
    [claims && act.refund > next, () => true, who => settle(unlocking(act), who)],
    [refunds && act.refund <= next, () => true, who => settle(move('wallet/refund'), who, sender)],
    [escrow && early, who => who === sender || who === act.arbiter, who => decide(true, who)],
    [escrow, who => !early || who === act.to || who === act.arbiter, who => decide(false, who)],
  ].filter(([possible]) => possible);
  const choices = people.map(who => [who, actions.filter(([, may]) => may(who)).map(([, , make]) => make(who))]).filter(([, buttons]) => buttons.length);
  const role = who => [who === sender && 'locked it', who === act.to && 'recipient', who === act.arbiter && 'arbiter'].filter(Boolean).join(', ');
  return [
    h('div', { class: 'row' }, h('h3', null, TITLES[act.operation]), worked && pill(text, tone)),
    worked === false && h('p', { class: 'note' }, 'It failed, so nothing is locked.'),
    facts(
      worked !== false && kv(act.made[0], id(made, `${act.made[0]} ID`)),
      kv('Amount', money(act.amount, act.asset)),
      kv('To', account(act.to, node.network)),
      escrow && kv('Arbiter', account(act.arbiter, node.network)),
      act.digest && kv('Hash of the secret', id(act.digest, 'Hash'), act.own ? 'BLAKE3, only on this network' : 'SHA-256'),
      act.unlock !== undefined && kv('Unlocks at', `Block ${count(act.unlock)}`, until(act.unlock, next)),
      act.refund !== undefined && kv('Can be refunded from', `Block ${count(act.refund)}`, until(act.refund, next)),
      escrow && kv('Deadline', `Block ${count(act.deadline)}`, until(act.deadline, next))),
    worked && settled && h('p', { class: 'note' }, 'The money went out in an earlier block. Its transaction is in the history of whoever got it.'),
    worked && !settled && people.length > 0 && [
      settled === undefined && h('p', { class: 'note' }, 'Another account made this, so the page cannot tell whether it is settled already. The node refuses a second time.'),
      choices.length === 1 ? h('div', { class: 'row' }, choices[0][1])
        : choices.map(([who, buttons]) => h('div', { class: 'line tab' }, h('div', null, h('b', null, mine.get(who)), ' ', account(who, node.network), h('small', null, words(role(who)))), buttons)),
    ],
  ];
}
