// Payments that go on for a while. The node lists the live ones for whoever
// pays and whoever is paid. One that ended is only in the history.
// The rewards of an edit are paid the same way: in seven parts, by the rules.

import { call, everything, HEAD, served } from '/api.js';
import { bins, columns, limits, segments } from '/charts.js';
import { h, icon } from '/dom.js';
import { compact, count, day, money, until } from '/format.js';
import { cancelPayment } from '/human.js';
import { earned, move, pay, whole } from '/money.js';
import { node } from '/state.js';
import { account, button, dialog, empty, facts, id, kv, lead, paged, pages, pill, stats, table } from '/ui.js';

export const lasting = act => ['wallet/stream-open', 'wallet/schedule-open'].includes(act.operation);

/** A row of the node's list, as the action that opened the payment. */
function opened({ kind, id: made, to, asset, amount, terms }) {
  const heights = Object.fromEntries(Object.entries(terms).map(([name, value]) => [name, BigInt(value)]));
  return { operation: kind === 'stream' ? 'wallet/stream-open' : 'wallet/schedule-open', to, asset, amount: BigInt(amount), ...heights, made: ['Payment', made] };
}

/** What the list of anyone in it says about one payment: its row, null once it ended, or undefined while nobody here can tell. */
export async function livePayment(owners, made) {
  if (!served('wallet/recurring-payments')) return undefined;
  for (const owner of owners) {
    // An account without an approval for this page has no list here.
    const rows = await everything('wallet/recurring-payments', { account: owner }).catch(() => null);
    if (rows) return rows.find(row => row.id === made) ?? null;
  }
  return undefined;
}

const share = (part, all, asset) => `${money(part, asset)} of ${money(all, asset)}`;

/** The live payments of an account, in both directions. */
export const paymentList = (scope, owner, open) => paged({
  scope, operation: 'wallet/recurring-payments', input: { account: owner }, head: ['', 'With', 'Collected', 'Ready now', ''],
  row: row => {
    const act = opened(row);
    const next = BigInt(row.at.height) + 1n;
    const inward = row.to === owner;
    const { last } = whole(act);
    const ready = earned(act, next) - BigInt(row.collected);
    return [[inward ? 'You get' : 'You pay', h('small', null, row.kind === 'stream' ? 'Over time' : `${count(act.count)} installments`)], account(inward ? row.creator : row.to, node.network),
      [share(BigInt(row.collected), BigInt(row.payment_deposit), act.asset), h('small', null, `All earned at block ${count(last)}, ${until(last, next)}`)], ready > 0n ? money(ready, act.asset) : 'Nothing',
      button('Details', () => open(act, row), { small: true, tone: 'ghost' })];
  },
  none: empty('No payments right now', 'A payment you start or get shows up here until it is paid out or cancelled.'),
});

/** One payment of the list in full. */
export function showPayment(act, row, mine, done) {
  const box = dialog({ title: 'Payment', className: 'big', body: running(act, { sender: row.creator, mine, next: BigInt(row.at.height) + 1n, worked: true, live: row, close: () => box.close(), done }) });
}

/**
 * A payment over time. `live` is the node's row of it, null once it ended, or
 * undefined while nobody here can tell. `worked` is null while nobody knows whether it was opened.
 */
export function running(act, { sender, mine, next, worked, live, close, done }) {
  const [, made] = act.made;
  const { total, last } = whole(act);
  const so = earned(act, next);
  const paid = live ? BigInt(live.collected) : 0n;
  const stream = act.operation === 'wallet/stream-open';
  const begins = stream ? act.cliff : act.first;
  const take = move(stream ? 'wallet/stream-withdraw' : 'wallet/schedule-claim');
  const show = units => money(units, act.asset);
  const ended = worked && live === null;
  return [
    h('div', { class: 'row' }, h('h3', null, stream ? 'Payment over time' : 'Installments'), ended && pill('Ended')),
    worked ? !ended && limits({ label: 'Earned', goal: true, show, rows: [{ name: 'Earned so far', used: so, limit: total }, live && { name: 'Collected', used: paid, limit: total }].filter(Boolean) })
      : worked === false && h('p', { class: 'note' }, 'It failed, so this payment does not exist.'),
    ended && h('p', { class: 'note' }, 'It was paid out in full or cancelled in an earlier block.'),
    facts(
      worked !== false && kv('Payment', id(made, 'Payment ID')),
      kv('From', account(sender, node.network)),
      kv('To', account(act.to, node.network)),
      kv('Paid in', show(total), live && `${money(live.storage_deposit)} storage deposit on top`),
      !stream && kv('Each time', show(act.amount), `${count(act.count)} times, every ${count(act.every)} blocks`),
      kv('First payout', `Block ${count(begins)}`, until(begins, next)),
      kv('All earned', `Block ${count(last)}`, until(last, next))),
    worked && !ended && (mine.has(act.to) || mine.has(sender)) && [
      live === undefined && h('p', { class: 'note' }, 'This page has no approval for these accounts, so it cannot tell what was collected or whether the payment was cancelled.'),
      h('div', { class: 'row' },
        mine.has(act.to) && served(take.operation) && so > paid && button('Collect', async () => {
          close();
          await pay({ move: take, from: act.to, network: node.network, given: { id: made }, facts: live ? kv('You get', `At least ${show(so - paid)}`) : kv('Earned so far', show(so), 'Minus what was already collected'), done });
        }, { tone: 'go', glyph: 'receive', chain: true }),
        mine.has(sender) && so < total && button('Cancel payment', async () => { close(); await cancelPayment(sender, made, act); }))],
  ];
}

// ---- rewards of edits

/** A quarter after 2,016 blocks of review, and the rest in six parts, 4,383 blocks apart (16, Vesting and due events). */
const REVIEW = 2017n;
const STEP = 4383n;

export function installments(award, origin) {
  const first = award / 4n;
  const each = (award - first) / 6n;
  return [first, each, each, each, each, each, award - first - 5n * each].map((units, i) => ({ units, due: origin + REVIEW + BigInt(i) * STEP })).filter(({ units }) => units > 0n);
}

const LOTS = { 'author-award': 'Edit reward', 'repair-award': 'Repair payment' };
export const STAGE = { review: ['In review', 'warn'], vesting: ['Vesting', 'ok'], paid: ['Paid', 'ok'], canceled: ['Cancelled', 'bad'] };
/** Why something was cancelled or taken. Anything else is not repeated here. */
export const CAUSE = { 'proven-finding': 'A fault in this edit was proven', 'wrong-report': 'The report was wrong', 'report-expired': 'The report was not opened in time', omitted: 'The edit did not land' };
export const cause = reason => CAUSE[reason] ?? 'The node gives no reason';

/** Everything the safety rules hold for an account or owe it: rewards, pledges, deposits of reports and their payments, as the node settled them at its head. */
export async function obligations(owner) {
  const status = await call('wallet/safety', { account: owner, source: HEAD });
  return { ...status, holdings: status.holdings.map(row => ({ ...row, at: status.at })) };
}

const lotsOf = rows => rows.filter(row => LOTS[row.source]);
const sum = (rows, field) => rows.reduce((total, row) => total + BigInt(row[field]), 0n);

/** What is still to come, with the parts the node and the rules agree on. */
function coming(row) {
  if (row.next_due === null) return [];
  const ahead = installments(BigInt(row.amount), BigInt(row.origin)).filter(part => part.due >= BigInt(row.next_due));
  const same = ahead.length > 0 && ahead[0].due === BigInt(row.next_due) && ahead[0].units === BigInt(row.next_amount) && ahead.reduce((total, part) => total + part.units, 0n) === BigInt(row.unpaid);
  return same ? ahead : [{ due: BigInt(row.next_due), units: BigInt(row.next_amount) }];
}

/** Rewards for edits: in review, vesting, paid and cancelled. What mining pays is never in here. */
export function editRewards(scope, owner) {
  const panel = scope.panel({
    title: 'Edit rewards',
    needs: ['wallet/safety'],
    wide: true,
    live: true,
    load: () => obligations(owner),
    render: ({ checked_safety: checked, checked_history: history, holdings: rows }) => {
      if (!checked) return empty('No edit rewards in parts', 'This network pays an edit in one sum. It shows up in the history of the wallet.');
      const lots = lotsOf(rows);
      if (!lots.length) return empty('No edit rewards yet', 'An edit that lands is paid in parts. They show up here with their dates.');
      const { height } = lots[0].at;
      const stage = name => sum(lots.filter(row => row.state === name), 'unpaid');
      const parts = lots.flatMap(row => coming(row)).sort((a, b) => Number(a.due - b.due));
      const next = parts[0];
      return [
        history === false && h('p', { class: 'note' }, 'Some payment history is unavailable at this checked source.'),
        stats(
          next ? lead(money(parts.filter(part => part.due === next.due).reduce((total, part) => total + part.units, 0n)), 'Next unlock', `Block ${count(next.due)}, about ${day(next.due, height)}`) : lead('None', 'Next unlock'),
          lead(count(lots.filter(row => ['review', 'vesting'].includes(row.state)).length), 'Rewards still being paid')),
        segments({ label: 'Edit rewards', parts: [
          { name: 'In review', value: stage('review'), color: 'var(--c2)', text: money(stage('review')) },
          { name: 'Vesting', value: stage('vesting'), color: 'var(--c4)', text: money(stage('vesting')) },
          { name: 'Paid', value: sum(lots, 'paid'), color: 'var(--c3)', text: money(sum(lots, 'paid')) },
          { name: 'Cancelled', value: sum(lots, 'canceled'), color: 'var(--c1)', text: money(sum(lots, 'canceled')) }] }),
        parts.length > 1 && [h('h3', null, 'Unlocks ahead'), columns({
          label: 'Edit rewards that unlock, by block', unit: 'NACRE', series: ['Unlocks'], colors: ['var(--c4)'], show: n => compact(+n.toFixed(4)),
          rows: bins(parts.map(part => ({ ...part, at: { height: part.due } })), () => 0, 1, part => part.units).map(bin => ({ ...bin, parts: bin.sums.map(units => Number(units) / 1e8), notes: [[`About ${day(bin.from, height)}`, '']] })),
        })],
        h('h3', null, 'Edits'),
        pages([...lots].sort((a, b) => Number(BigInt(b.origin) - BigInt(a.origin))), row => lot(row, rows), null),
      ];
    },
  });
  return panel;
}

function lot(row, rows) {
  const { height } = row.at;
  return h('div', { class: 'line' },
    h('div', null, h('b', null, money(row.amount)), ` ${LOTS[row.source]}`,
      h('small', null, 'Edit ', id(row.commit, 'Edit ID'), `, landed at block ${count(row.landing)}`),
      h('small', null, row.state === 'canceled' ? `${money(row.canceled)} cancelled. ${cause(row.reason)}.`
        : row.next_due === null ? 'Everything is paid out.'
          : `Next ${money(row.next_amount)} at block ${count(row.next_due)}, about ${day(row.next_due, height)}`)),
    pill(...(STAGE[row.state] ?? ['Not known', 'off'])),
    button('Details', () => showLot(row, rows), { small: true, tone: 'ghost' }));
}

/** The parts of one reward and the pledge that stands for its edit. */
export function showLot(row, rows = []) {
  const { height } = row.at;
  const pledge = rows.find(item => item.source === 'pledge' && item.commit === row.commit);
  const paid = BigInt(row.paid);
  const next = row.next_due === null ? null : BigInt(row.next_due);
  let so = 0n;
  dialog({
    title: LOTS[row.source],
    className: 'big',
    body: [
      row.state === 'canceled' && h('div', { class: 'notice bad' }, icon('alert'), h('div', null, h('b', null, `${money(row.canceled)} cancelled`), h('p', null, `${cause(row.reason)}. What was paid before stays paid.`))),
      stats(lead(money(row.amount), 'Whole reward'), lead(money(row.paid), 'Paid'), lead(money(row.unpaid), 'Still to come')),
      table(['Part', 'Block', 'Day', 'Amount', 'State'], installments(BigInt(row.amount), BigInt(row.origin)).map((part, i) => {
        so += part.units;
        const state = so <= paid ? ['Paid', 'ok'] : row.state === 'canceled' ? ['Cancelled', 'bad'] : part.due === next ? ['Next', 'warn'] : ['Later', 'off'];
        return [i + 1, count(part.due), `About ${day(part.due, height)}`, money(part.units), pill(...state)];
      })),
      facts(
        kv('Edit', id(row.commit, 'Edit ID'), `Landed at block ${count(row.landing)}`),
        row.author && kv('Author', account(row.author, node.network)),
        row.source === 'repair-award' && kv('Paid from', `Block ${count(row.origin)}`, 'The day the safety fund could pay it'),
        row.filing && kv('Report', id(row.filing, 'Transaction ID')),
        pledge && kv('Pledge', money(pledge.amount), pledged(pledge))),
      h('p', { class: 'note' }, 'Until a part is paid, a proven fault in the edit cancels it.'),
    ],
  });
}

/** What happens to the deposit an author put down for an edit. */
export const pledged = ({ state, deadline, reason, at }) => (state === 'held' ? `Comes back at block ${count(deadline)}, ${until(deadline, at.height)}` : state === 'returned' ? 'Came back' : `Taken. ${cause(reason)}`);
