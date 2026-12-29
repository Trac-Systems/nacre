// One transaction: whether it worked and what it did, read from the signed
// bytes on the checked chain.

import { ApiError, call, collect, read, served } from '/api.js';
import { h, icon } from '/dom.js';
import { count, money } from '/format.js';
import { objectId } from '/hash.js';
import { held, holding, settledLock } from '/locks.js';
import { payers } from '/money.js';
import { receipt, signedTx } from '/nbe.js';
import { lasting as goesOn, livePayment, running } from '/payments.js';
import { node } from '/state.js';
import { account, button, dialog, explain, facts, id, kv, pill } from '/ui.js';

const FAILED = { 1: 'A condition was not met', 2: 'Ran out of work' };

/** What a receipt says about its transaction. */
export const outcome = item => (item.status === 0 ? pill('Done', 'ok')
  : [pill('Failed', 'bad'), h('small', null, `${FAILED[item.status] ?? 'Error'}${item.failed === null ? '' : `, action ${item.failed + 1}`}`)]);

/** Receipts of one block in order. */
export const receipts = async items => Promise.all(items.map(async item => receipt(await read(item.id, 0, Number(item.bytes))) ?? { tx: item.id }));

/**
 * The receipt of one transaction. The list of its block is read to the end if
 * it has to be. Without a receipt nobody knows how it ended, and `unknown` says why.
 */
async function receiptOf(tx, at) {
  if (!served('chain/receipts')) return { unknown: 'This page is not approved to read receipts. Add chain/receipts to its grant.' };
  try {
    let cursor;
    do {
      const page = await call('chain/receipts', { source: { at }, ...(cursor && { cursor }) });
      const found = (await receipts(page.items)).find(item => item.tx === tx);
      if (found) return found;
      cursor = page.next_cursor;
    } while (cursor);
  } catch (error) {
    const { title, next } = explain(error);
    return { unknown: `Its receipt could not be read. ${title} ${next}`.trim() };
  }
  return { unknown: 'None of the receipts of its block belongs to it, or this version cannot read it.' };
}

/** A transaction with its receipt and the block it is in. */
async function load(tx) {
  let found;
  try {
    found = (await call('chain/search', { id: tx })).items.find(item => item.kind === 'tx');
    if (!found) throw new ApiError('chain/tx', { code: 'not-found', message: '' });
  } catch (error) {
    if (error.code !== 'not-found') throw error;
    throw new Error('This transaction is not on the checked chain. A new one shows up after its block is checked.');
  }
  const [reference, result] = await Promise.all([call('chain/tx', { id: tx }), receiptOf(tx, found.at)]);
  const signed = signedTx(await read(reference.id, 0, Math.min(Number(reference.bytes), 1048576)));
  return { found, bytes: reference.bytes, signed, result };
}

const person = who => account(who, node.network);

/** The record an action made, by the network's number for its kind. */
const MADE = { 'bounty/open': ['Bounty', 7], 'wallet/stake': ['Stake', 8], 'wallet/asset-create': ['Asset', 10], 'wallet/tab-open': ['Tab', 12], 'wallet/stream-open': ['Payment', 6], 'wallet/schedule-open': ['Payment', 18],
  'wallet/time-lock': ['Lock', 4], 'wallet/hash-lock': ['Lock', 4], 'wallet/escrow-open': ['Escrow', 5] };

const DID = {
  'wallet/send': v => ['Sent', money(v.amount, v.asset), ['To ', person(v.to)]],
  'wallet/batch-send': v => ['Sent', money(v.outputs.reduce((sum, item) => sum + item.amount, 0n), v.asset), `To ${count(v.outputs.length)} accounts`],
  'wallet/claim': v => ['Released', 'A lock', v.preimage && 'It showed the secret'],
  'wallet/refund': () => ['Refunded', 'A lock with a secret'],
  'wallet/escrow-release': () => ['Released', 'An escrow'],
  'wallet/escrow-refund': () => ['Sent back', 'An escrow'],
  'wallet/stream-withdraw': () => ['Collected', 'What was earned by its block'],
  'wallet/schedule-claim': () => ['Collected', 'What was earned by its block'],
  'wallet/stream-cancel': () => ['Cancelled', 'A payment over time'],
  'wallet/schedule-cancel': () => ['Cancelled', 'Installments'],
  'wallet/stake': v => ['Staked', money(v.amount), `Comes back ${count(v.delay)} blocks after you ask for it`],
  'wallet/unstake': () => ['Asked back', 'A stake'],
  'wallet/withdraw': () => ['Took back', 'A stake'],
  'wallet/name-register': v => ['Registered', v.name, `For ${v.years} ${v.years === 1 ? 'year' : 'years'}`],
  'wallet/name-renew': v => ['Renewed', v.name, `For ${v.years} ${v.years === 1 ? 'year' : 'years'}`],
  'wallet/name-transfer': v => ['Gave away', v.name, ['To ', person(v.to)]],
  'wallet/name-set-target': v => ['Pointed', v.name, ['To ', person(v.to)]],
  'wallet/asset-create': () => ['Created', 'An asset'],
  'wallet/asset-mint': v => ['Issued', count(v.amount), ['To ', person(v.to)]],
  'wallet/asset-burn': v => ['Destroyed', count(v.amount)],
  'wallet/asset-set-authority': v => ['Changed', 'Who can issue an asset', v.authority ? ['Now ', person(v.authority)] : 'Nobody can issue more'],
  'wallet/tab-open': v => ['Opened a tab', money(v.amount), ['Provider ', person(v.provider)]],
  'wallet/tab-top-up': v => ['Added to a tab', money(v.amount)],
  'wallet/tab-close': () => ['Closed', 'A tab'],
  'bounty/open': v => ['Opened a bounty', money(v.amount), `Takes edits until block ${count(v.openUntil)}`],
  'bounty/reveal': () => ['Showed', 'The test of a bounty'],
  'bounty/settle': () => ['Paid out', 'A bounty'],
};

/** Those of `accounts` this person can act for, with their names: their own, and watched ones with a session key here. */
export async function owned(accounts) {
  if (!served('wallet/accounts')) return new Map();
  const [list, able] = await Promise.all([collect('wallet/accounts', {}, 200), payers()]);
  return new Map(list.filter(({ account: own, watch_only: watched }) => accounts.includes(own) && (!watched || able.includes(own))).map(({ account: own, label }) => [own, label]));
}

/** Show a transaction by its ID. `done` runs after a payment made from here. */
export async function openTx(tx, { done } = {}) {
  const [{ found, bytes, signed, result }, { height }] = await Promise.all([load(tx), call('chain/head')]);
  const next = BigInt(height) + 1n;
  const acts = (signed?.actions ?? []).map((act, index) => ({ ...act, made: MADE[act.operation] && [MADE[act.operation][0], objectId(tx, index, MADE[act.operation][1])] }));
  const lasting = acts.filter(act => goesOn(act) || held(act));
  // Without a permission to look, the payment shows without its buttons.
  const mine = lasting.length ? await owned([found.account, ...lasting.flatMap(act => [act.to, act.arbiter].filter(Boolean))]).catch(() => new Map()) : new Map();
  // True, false, or null while nobody knows.
  const worked = result.unknown ? null : result.status === 0;
  // The lists of the accounts in it say what became of each since.
  const since = new Map(worked ? await Promise.all(lasting.map(async act => [act, held(act) ? await settledLock(found.account, act.made[1])
    : await livePayment([act.to, found.account].filter(who => mine.has(who)), act.made[1])])) : []);
  const box = dialog({
    title: 'Transaction',
    className: 'big',
    body: [
      facts(
        kv('ID', id(tx, 'Transaction ID')),
        kv('Result', worked === null ? pill('Not known', 'warn') : outcome(result), worked !== null && `${money(result.burned)} fee burned${result.tip > 0n ? `, ${money(result.tip)} tip` : ''}`),
        kv('In block', count(found.at.height)),
        kv('Sender', person(found.account), signed && `Signed with ${signed.session ? 'a session key' : 'the main key'}, lane ${signed.lane}, number ${count(signed.nonce)}`),
        signed?.sponsor && kv('Fees paid by', person(signed.sponsor)),
        acts.filter(act => !lasting.includes(act)).map(act => {
          const [name, what, note] = DID[act.operation]?.(act) ?? ['Did', act.operation];
          return [kv(name, what, note), act.made && kv(act.made[0], id(act.made[1], `${act.made[0]} ID`))];
        }),
        signed && signed.actions.length < signed.total && kv('Also', `${count(signed.total - signed.actions.length)} more`, 'This page cannot read them'),
        kv('Size', `${count(bytes)} bytes`)),
      worked === null && h('div', { class: 'notice' }, icon('alert'), h('div', null, h('b', null, 'Nobody can say yet whether it worked'), h('p', null, `${result.unknown}${lasting.length ? ' Nothing can be done with its money here until then.' : ''}`),
        h('div', { class: 'row' }, button('Look again', async () => { await openTx(tx, { done }); box.close(); }, { small: true })))),
      lasting.map(act => {
        const about = { sender: found.account, mine, next, worked, close: () => box.close(), done };
        return held(act) ? holding(act, { ...about, settled: since.get(act) }) : running(act, { ...about, live: since.get(act) });
      }),
    ],
  });
}
