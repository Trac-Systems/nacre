// One transaction: whether it worked and what it did, read from the signed
// bytes on the checked chain.

import { ApiError, call, collect, read, served } from '/api.js';
import { coin } from '/charts.js';
import { h, icon } from '/dom.js';
import { count, money, size } from '/format.js';
import { objectId } from '/hash.js';
import { held, holding, settledLock } from '/locks.js';
import { move, payers } from '/money.js';
import { TAGS, receipt, signedTx } from '/nbe.js';
import { lasting as goesOn, livePayment, running } from '/payments.js';
import { node } from '/state.js';
import { account, button, dialog, explain, facts, id, kv, pill } from '/ui.js';

const SPENT = 'Not enough money, or the spending limit was reached';
const PASSED = 'Not enough money, or its block had already passed';
const COLLECTED = 'Nothing was ready to collect, or the payment had ended';
const CANCELLED = 'The payment had ended, or someone else pays it';
/**
 * Why the network turns down each kind of transaction. A receipt says only that
 * it did, so each line names everything that can be the reason (08, 6).
 */
const REFUSED = {
  'wallet/send': SPENT, 'wallet/batch-send': SPENT, 'wallet/stream-open': SPENT, 'wallet/schedule-open': SPENT, 'wallet/stake': SPENT,
  'wallet/time-lock': PASSED, 'wallet/hash-lock': PASSED, 'wallet/escrow-open': PASSED, 'bounty/open': PASSED,
  'wallet/claim': 'It was settled already, not due yet, or the secret was wrong',
  'wallet/refund': 'It was settled already, or it was too early',
  'wallet/escrow-release': 'It was settled already, too late, or not up to this account',
  'wallet/escrow-refund': 'It was settled already, too early, or not up to this account',
  'wallet/stream-withdraw': COLLECTED, 'wallet/schedule-claim': COLLECTED, 'wallet/stream-cancel': CANCELLED, 'wallet/schedule-cancel': CANCELLED,
  'bounty/reveal': 'It was outside its time, or it was another test',
  'bounty/settle': 'It was paid already, or it was too early',
  'wallet/unstake': 'It was asked back already, or belongs to someone else',
  'wallet/withdraw': 'It was too early, or it was taken back already',
  'wallet/name-register': 'The name was taken, or there was not enough money',
  'wallet/name-renew': 'The name has another owner, or there was not enough money',
  'wallet/name-transfer': 'The name has another owner, or the recipient does not exist',
  'wallet/name-set-target': 'The name has another owner, or the recipient does not exist',
  'wallet/asset-create': 'Not enough money, or its issuer does not exist',
  'wallet/asset-mint': 'This account may not issue it, or its limit was reached',
  'wallet/asset-burn': 'The account did not have enough of it',
  'wallet/asset-set-authority': 'This account may not change it',
  'wallet/tab-open': 'Not enough money, or the provider was not active',
  'wallet/tab-top-up': 'Not enough money, or it had ended',
  'wallet/tab-close': 'It was closed already, or it was too early',
};

/** Why a transaction failed, from its receipt and from what it was meant to do. Of several things in one, it names the one that failed. */
function reason({ status, failed }, signed) {
  if (status === 2) return 'Its work limit was too low';
  const act = signed?.actions[failed ?? 0];
  const why = (status === 1 && REFUSED[act?.operation]) || 'The rules of the network did not allow it';
  const name = act && signed.total > 1 && move(act.operation)?.title;
  return name ? `${name}: ${why.charAt(0).toLowerCase()}${why.slice(1)}` : why;
}

/** What a receipt says about its transaction. */
export const outcome = (item, signed = item.signed) => (item.status === 0 ? pill('Done', 'ok') : [pill('Failed', 'bad'), h('small', null, reason(item, signed))]);

/** Receipts of one block in order. */
export const receipts = async items => Promise.all(items.map(async item => receipt(await read(item.id, 0, Number(item.bytes))) ?? { tx: item.id }));

/**
 * The receipt of one transaction. The list of its block is read to the end if
 * it has to be. Without a receipt nobody knows how it ended, and `unknown` says why.
 */
async function receiptOf(tx, at) {
  if (!served('chain/receipts')) return { unknown: 'This page may not read results.' };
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
    return { unknown: `${title} ${next}`.trim() };
  }
  return { unknown: 'Its block has no result for it.' };
}

/** A transaction with its receipt and the block it is in. */
async function load(tx) {
  let found;
  try {
    found = (await call('chain/search', { id: tx })).items.find(item => item.kind === 'tx');
    if (!found) throw new ApiError('chain/tx', { code: 'not-found', message: '' });
  } catch (error) {
    if (error.code !== 'not-found') throw error;
    throw new Error('This transaction is not in a block yet. Look again after the next one.');
  }
  const [reference, result] = await Promise.all([call('chain/tx', { id: tx }), receiptOf(tx, found.at)]);
  const signed = signedTx(await read(reference.id, 0, Math.min(Number(reference.bytes), 1048576)));
  return { found, bytes: reference.bytes, signed, result };
}

const person = who => (node.mine(who) ? [h('b', null, 'You'), ' ', account(who, node.network)] : account(who, node.network));

/** What each kind of transaction is called in a list. */
const WHAT = {
  'wallet/send': 'Payment', 'wallet/batch-send': 'Payments', 'wallet/time-lock': 'Lock', 'wallet/hash-lock': 'Lock', 'wallet/claim': 'Lock released', 'wallet/refund': 'Lock refunded',
  'wallet/escrow-open': 'Escrow', 'wallet/escrow-release': 'Escrow released', 'wallet/escrow-refund': 'Escrow refunded',
  'wallet/stream-open': 'Scheduled payment', 'wallet/schedule-open': 'Installments', 'wallet/stream-withdraw': 'Payment collected', 'wallet/schedule-claim': 'Payment collected', 'wallet/stream-cancel': 'Payment cancelled', 'wallet/schedule-cancel': 'Payment cancelled',
  'bounty/open': 'Bounty', 'bounty/reveal': 'Bounty test', 'bounty/settle': 'Bounty paid', 'wallet/stake': 'Stake', 'wallet/unstake': 'Stake asked back', 'wallet/withdraw': 'Stake returned',
  'wallet/name-register': 'Name', 'wallet/name-renew': 'Name', 'wallet/name-transfer': 'Name', 'wallet/name-set-target': 'Name', 'wallet/asset-create': 'New asset', 'wallet/asset-mint': 'Asset issued', 'wallet/asset-burn': 'Asset destroyed', 'wallet/asset-set-authority': 'Asset changed',
  'wallet/tab-open': 'Prepaid balance', 'wallet/tab-top-up': 'Prepaid balance', 'wallet/tab-close': 'Prepaid balance closed', 'wallet/session-key-add': 'Spending key', 'wallet/session-key-revoke': 'Spending key ended', 'wallet/recovery-cancel': 'Recovery cancelled', 'wallet/recovery-finish': 'Recovery', 'wallet/close-account': 'Account closed',
};
/** Kinds this page has no fields for. */
const OTHER = { 2: 'New main key', 5: 'Recovery', 38: 'Prepaid balance collected', 40: 'Program', 41: 'Program', 42: 'Mining stake', 43: 'Mining stake closed', 50: 'Rule proposal', 51: 'Provider', 52: 'Provider', 53: 'Report', 55: 'Score report', 56: 'Test question', 57: 'Test question shown', 58: 'Safety report', 59: 'Safety report' };

/** The kind of a transaction from the numbers of what it does. */
export function doing(tags) {
  const names = [...new Set(tags.map(tag => WHAT[TAGS.get(tag)] ?? OTHER[tag] ?? 'Other'))];
  return names.length > 1 ? `${names[0]} and more` : names[0] ?? 'Other';
}

/** The kind and the amount of a signed transaction, for a list. */
export function did(signed) {
  const act = signed?.actions[0];
  if (!act) return [signed ? 'Other' : '', ''];
  const units = act.operation === 'wallet/batch-send' ? act.outputs.reduce((sum, item) => sum + item.amount, 0n) : act.amount;
  return [`${WHAT[act.operation]}${signed.total > 1 ? ' and more' : ''}`, units === undefined || act.operation.startsWith('wallet/asset') ? '' : coin(units, act.asset)];
}

/** The record an action made, by the network's number for its kind. */
const MADE = { 'bounty/open': ['Bounty', 7], 'wallet/stake': ['Stake', 8], 'wallet/asset-create': ['Asset', 10], 'wallet/tab-open': ['Prepaid balance', 12], 'wallet/stream-open': ['Payment', 6], 'wallet/schedule-open': ['Payment', 18],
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
  'wallet/stake': v => ['Staked', money(v.amount), `Back ${count(v.delay)} blocks after you ask`],
  'wallet/unstake': () => ['Asked back', 'A stake'],
  'wallet/withdraw': () => ['Took back', 'A stake'],
  'wallet/name-register': v => ['Registered', v.name, `For ${v.years} ${v.years === 1 ? 'year' : 'years'}`],
  'wallet/name-renew': v => ['Renewed', v.name, `For ${v.years} ${v.years === 1 ? 'year' : 'years'}`],
  'wallet/name-transfer': v => ['Gave away', v.name, ['To ', person(v.to)]],
  'wallet/name-set-target': v => ['Pointed', v.name, ['To ', person(v.to)]],
  'wallet/asset-create': () => ['Created', 'An asset'],
  'wallet/asset-mint': v => ['Issued', money(v.amount, v.id), ['To ', person(v.to)]],
  'wallet/asset-burn': v => ['Destroyed', money(v.amount, v.id)],
  'wallet/asset-set-authority': v => ['Changed', 'Who can issue an asset', v.authority ? ['Now ', person(v.authority)] : 'Nobody can issue more'],
  'wallet/tab-open': v => ['Prepaid', money(v.amount), ['Provider ', person(v.provider)]],
  'wallet/tab-top-up': v => ['Added to a prepaid balance', money(v.amount)],
  'wallet/tab-close': () => ['Closed', 'A prepaid balance'],
  'bounty/open': v => ['Opened a bounty', money(v.amount), `Open until block ${count(v.openUntil)}`],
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
        kv('Result', worked === null ? pill('Not known', 'warn') : outcome(result, signed)),
        kv('ID', id(tx, 'Transaction ID')),
        kv('Block', h('a', { class: 'id', href: `#/blocks/${found.at.height}`, onclick: () => box.close() }, count(found.at.height))),
        kv('From', person(found.account)),
        signed?.sponsor && kv('Fees paid by', person(signed.sponsor)),
        acts.filter(act => !lasting.includes(act)).map(act => {
          const [name, what, note] = DID[act.operation]?.(act) ?? ['What', WHAT[act.operation] ?? 'Other'];
          return [kv(name, what, note), act.made && kv(act.made[0], id(act.made[1], `${act.made[0]} ID`))];
        }),
        signed && signed.actions.length < signed.total && kv('Also', `${count(signed.total - signed.actions.length)} more`, undefined, 'Kinds of action this page cannot read.'),
        worked !== null && kv('Fee', money(result.burned + result.tip), result.tip > 0n && `With ${money(result.tip)} tip`),
        kv('Size', size(bytes))),
      worked === null && h('div', { class: 'notice' }, icon('alert'), h('div', null, h('b', null, 'Not known yet whether it worked'), h('p', null, result.unknown),
        h('div', { class: 'row' }, button('Look again', async () => { await openTx(tx, { done }); box.close(); }, { small: true })))),
      lasting.map(act => {
        const about = { sender: found.account, mine, next, worked, close: () => box.close(), done };
        return held(act) ? holding(act, { ...about, settled: since.get(act) }) : running(act, { ...about, live: since.get(act) });
      }),
    ],
  });
}
