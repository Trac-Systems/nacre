// Four answers at a glance: is this node in sync, what do I own, is mining on
// and what did it earn, and is training on. Below them the newest blocks.

import { call, collect, everything, served, HEAD } from '/api.js';
import { coin, fork } from '/charts.js';
import { h, fill, icon } from '/dom.js';
import { NACRE, address, ago, clock, compact, count, until } from '/format.js';
import { CONFLICT, chosenSplit, follows, headers, miner, node, standstill, startFollowing, synced, upgrade, warnings } from '/state.js';
import { trainer } from '/training.js';
import { button, copyBox, empty, id, notice, pill, table } from '/ui.js';
import { strip } from '/views/blocks.js';
import { makeAccount } from '/views/wallet.js';

const MINED = ['block-pay', 'producer-cut', 'tips'];
/** Blocks in a day. */
const DAY = 144n;
const sum = rows => rows.reduce((all, row) => all + BigInt(row.amount), 0n);

const go = (href, text, tone = 'sec') => h('a', { class: `btn ${tone} small`, href }, text);
const pairs = rows => h('dl', null, rows.filter(Boolean).map(([name, value]) => h('div', null, h('dt', null, name), h('dd', null, value))));
const coins = units => coin(units, NACRE, h('small', null, 'NACRE'));

/** One of the four. `load` answers the question and `render` gives the state, the figure, two facts and the way on. */
function tile(scope, { title, glyph, load, render, every = 15 }) {
  const body = h('div', { class: 'card-body', 'aria-busy': 'true' }, h('div', { class: 'skeleton' }), h('div', { class: 'skeleton short' }));
  const state = h('span');
  let shown;
  const reload = async () => {
    const found = await load().catch(error => ({ error: error.code ?? 'internal' }));
    if (scope.ended || (found.error === 'offline' && shown !== undefined)) return;
    const next = JSON.stringify(found, (_, value) => (typeof value === 'bigint' ? String(value) : value));
    if (next !== shown) {
      const { mark, figure, rows = [], actions } = found.error ? { mark: ['Not known', 'warn'], figure: 'Not known', rows: [] } : render(found, reload);
      fill(state, mark && pill(...mark));
      fill(body, h('div', { class: 'figure' }, figure), pairs(rows), h('div', { class: 'row' }, actions));
      shown = next;
    }
    body.removeAttribute('aria-busy');
  };
  reload();
  scope.every(every, reload);
  scope.follow(reload);
  const box = h('section', { class: 'card tile' }, h('header', null, icon(glyph, 's'), h('h2', null, title), state), body);
  box.reload = reload;
  return box;
}

const sync = scope => tile(scope, {
  title: 'Node', glyph: 'blocks', every: 5,
  load: async () => {
    const { status } = node;
    const peers = served('node/peers') ? (await call('node/peers', { limit: 100 }).catch(() => null))?.items.filter(peer => peer.up).length : undefined;
    const [newest] = await headers([status.verified]).catch(() => []);
    return { status, peers, time: newest?.time, state: synced(status), minute: Math.floor(Date.now() / 60000) };
  },
  render: ({ status, peers, time, state: [state, tone] }, reload) => {
    const behind = BigInt(status.lag);
    const following = follows(status);
    const figure = behind > 0n ? `${count(behind)} ${behind === 1n ? 'block' : 'blocks'} to go` : state;
    // Without a sync job the figure says what the node does, and the pill what is missing.
    const mark = behind > 0n ? [state, tone] : following.start ? [following.tone === 'bad' ? 'Sync failed' : 'Sync is off', following.tone === 'bad' ? 'bad' : 'warn'] : [following.text, following.tone];
    return {
      mark, figure,
      rows: [['Newest block', count(status.head.height)], time && ['Mined', ago(time)], peers !== undefined && ['Connected to', `${count(peers)} ${peers === 1 ? 'computer' : 'computers'}`]],
      actions: following.start && served('node/sync') ? startFollowing(reload, true) : go('#/blocks', 'See blocks'),
    };
  },
});

/**
 * The accounts the wallet and the last payments are both about: this person's
 * own and the one a miner pays, or else those they watch.
 */
function accounts() {
  const mine = new Set([...node.own.keys(), node.payout].filter(Boolean));
  return [...(mine.size ? mine : node.watched.keys())].slice(0, 8);
}
const nameOf = account => node.own.get(account) || node.watched.get(account) || `${address(account, node.network).slice(0, 14)}…`;
/** Where these accounts are. The wallet does not list one that a miner pays with a key kept elsewhere. */
const place = ([first]) => (!first || node.own.size || node.watched.has(first) ? '#/wallet' : `#/blocks/${address(first, node.network)}`);

const wallet = scope => tile(scope, {
  title: 'Wallet', glyph: 'wallet',
  load: async () => {
    const shown = accounts();
    const all = await Promise.all(shown.map(account => call('wallet/balance', { account, asset: NACRE, source: HEAD })));
    const add = name => all.reduce((total, row) => total + BigInt(row[name]), 0n);
    return { shown, here: shown.filter(account => node.own.has(account)).length, ready: add('spendable'), later: add('immature') };
  },
  // Only an account with its key here can spend from here.
  render: ({ shown, here, ready, later }) => (shown.length ? {
    mark: here ? undefined : ['Watching'],
    figure: [coins(ready), h('span', null, here === shown.length ? 'Ready to spend' : 'Balance')],
    rows: [['Ready soon', coin(later)], here || shown.length > 1 ? ['Accounts', count(shown.length)] : ['Account', nameOf(shown[0])]],
    actions: go(place(shown), place(shown) === '#/wallet' ? 'Open wallet' : 'Open account'),
  } : {
    figure: 'Nothing yet', rows: [],
    actions: served('wallet/new-account') ? button('Make an account', () => makeAccount(() => dispatchEvent(new HashChangeEvent('hashchange'))), { tone: 'go', small: true, glyph: 'plus' }) : go('#/wallet', 'Open wallet'),
  }),
});

const mining = scope => tile(scope, {
  title: 'Mining', glyph: 'mine',
  load: async () => {
    if (!node.payout) return { off: true };
    const [now, earned] = await Promise.all([
      served('work/mining-status') ? call('work/mining-status', { payout: node.payout }) : null,
      served('wallet/earnings') ? collect('wallet/earnings', { account: node.payout }, 400).catch(() => []) : [],
    ]);
    const rows = earned.filter(row => MINED.includes(row.kind) && row.asset === NACRE);
    const from = BigInt(node.status.head.height) - DAY;
    const more = earned.length >= 400;
    // The node counts every block. The list of earnings is cut, so it stands in only while it is whole.
    const found = now?.blocks_won ?? (more ? null : rows.filter(row => row.kind === 'block-pay').length);
    return { now, today: sum(rows.filter(row => BigInt(row.at.height) > from)), all: sum(rows), found, more };
  },
  render: ({ off, now, today, all, found, more }) => {
    const { state } = now ? miner(now) : { state: 'off' };
    const [mark, figure] = { on: [['On', 'ok'], 'Mining'], waiting: [['Waiting', 'warn'], 'Waiting'], off: [['Off'], 'Not mining'] }[standstill() ? 'off' : state];
    return {
      mark, figure: off || (state === 'off' && all === 0n) ? figure : [coins(today), h('span', null, 'Earned today')],
      rows: off ? [] : [[more ? 'Earned lately' : 'Earned in all', coin(all)], found !== null && ['Blocks found', count(found)], state === 'on' && now.hash_rate != null && ['Speed', `${compact(now.hash_rate)} H/s`]],
      actions: go('#/mining', state === 'off' ? 'Start mining' : 'Open mining', state === 'off' && !standstill() ? 'go' : 'sec'),
    };
  },
});

const training = scope => tile(scope, {
  title: 'Training', glyph: 'train',
  load: async () => {
    const found = served('work/training-status') ? await call('work/training-status') : null;
    const rows = found?.loop && served('work/training-history') ? await everything('work/training-history').catch(() => []) : [];
    return { state: found?.control ? trainer(found) : null, tries: rows.length, good: rows.filter(row => row.verdict === 'accepted').length, earned: rows.reduce((all, row) => all + BigInt(row.award ?? 0), 0n) };
  },
  render: ({ state, tries, good, earned }) => (state ? {
    mark: [state.on ? 'On' : state.label, state.tone], figure: state.title,
    rows: [['Attempts', count(tries)], ['Accepted', count(good)], ['Earned', coin(earned)]], actions: go('#/training', 'Open training'),
  } : { mark: ['Off'], figure: 'Not set up', rows: [], actions: [go('#/training', 'Open training'), served('chat/complete') && go('#/training/chat', 'Chat with the model', 'ghost')] }),
});

// ---- what needs a person

const point = ({ height, block_id: block }) => [`Block ${count(height)}`, id(block, 'Block ID')];

/** Two histories disagree. The page shows both. The choice needs a person at the stopped node. */
function stopped(status) {
  const { kind, selected, alternative, common_ancestor: shared, fault } = status.finality_conflict;
  const wrong = kind === 'proven-error';
  return h('section', { class: 'card' }, h('div', { class: 'card-body' },
    h('div', { class: 'hero-top' }, h('div', null, h('h2', null, `Stopped at block ${count(selected.height)}`), h('p', null, wrong ? 'A final block turned out to be wrong.' : 'There are two versions of the past.'))),
    notice('Someone has to choose on this computer', 'Payments, mining and training stay off until then. Compare the block IDs with people you trust.', 'bad'),
    fork({ shared: shared.height, ours: selected.height, theirs: alternative.height, pin: status.finalized.height, fault: fault?.height }),
    table(['', 'Block', 'ID'], [
      ['This node', ...point(selected)],
      [wrong ? 'Last good block' : 'The other version', ...point(alternative)],
      fault && ['Wrong block', ...point(fault)],
      shared.block_id !== alternative.block_id && ['Last block they share', ...point(shared)],
      ['Final here', ...point(status.finalized)],
    ].filter(Boolean))));
}

/** An upgrade of the network and what it means for this node. */
function accepted({ state, at }, { head }) {
  const [title, text, tone] = {
    coming: [`New network rules from block ${count(at)}`, `${until(at, head.height)}. This version is ready.`, 'info'],
    lacking: ['Nacre needs an update', `Install it before block ${count(at)}, ${until(at, head.height)}. Otherwise this node stops there.`, 'bad'],
    stopped: ['Nacre needs an update', 'The network has new rules. Install the newest version and start it again. Until then you can only look.', 'bad'],
    refused: [`This node goes its own way from block ${count(at)}`, until(at, head.height), ''],
  }[state];
  return h('div', { class: `notice ${tone}` }, icon(state === 'coming' ? 'check' : 'alert'), h('div', null, h('b', null, title), h('p', null, text), h('div', { class: 'row' }, go('#/settings/updates', 'See the update'))));
}

/** Everything the node wants a person to know, above the four answers. */
function alerts(scope) {
  const box = h('div', { class: 'stack' });
  let shown;
  node.watch(scope, ({ status, error }) => {
    const next = JSON.stringify([status?.warning, status?.finality_conflict, status?.head.height, error?.code]);
    if (next === shown) return;
    shown = next;
    if (!status) { fill(box, empty('Starting', error ? 'The node does not answer yet.' : 'Waiting for the node to answer.')); return; }
    const rules = upgrade(status);
    const split = chosenSplit(status);
    const said = warnings(status.warning).filter(({ title }) => title !== CONFLICT);
    fill(box, status.finality_conflict && stopped(status), rules && accepted(rules, status),
      split && h('div', { class: 'notice' }, icon('alert'), h('div', null, h('b', null, 'This node is on its own version of the chain'), h('p', null, 'It refused an update others took.'), copyBox(split, 'Version ID'))),
      said.map(({ title, next: step }) => notice(title, step)));
    box.hidden = !box.childNodes.length;
  });
  return box;
}

function activity(scope) {
  const list = h('div', { class: 'feed' });
  let shown;
  node.watch(scope, ({ events }) => {
    if (events[0] === shown && shown) return;
    shown = events[0];
    fill(list, events.length
      ? h('ol', null, events.slice(0, 8).map(({ at, text, tone }) => h('li', { class: tone }, h('time', null, clock(at)), h('span', null, text))))
      : empty('Nothing new yet', 'New blocks and warnings show up here.'));
  });
  return h('section', { class: 'card' }, h('header', null, h('h2', null, 'Since you opened this page')), h('div', { class: 'card-body' }, list));
}

/** The last things that moved money in or out of the accounts of the wallet tile. */
function moneyMoves(scope) {
  const shown = accounts();
  if (!shown.length || !served('wallet/history')) return null;
  const last = async account => (await collect('wallet/history', { account }, 100)).filter(row => NAMES[row.kind]).slice(0, 6).map(row => ({ ...row, account }));
  return scope.panel({
    title: 'Last payments', live: true, every: 30,
    tools: h('a', { class: 'btn ghost small', href: place(shown) }, 'All'),
    load: async () => (await Promise.all(shown.map(last))).flat().sort((a, b) => Number(BigInt(b.at.height) - BigInt(a.at.height))).slice(0, 6),
    render: rows => (rows.length ? rows.map(row => h('div', { class: 'line' },
      h('div', null, NAMES[row.kind], h('small', null, `Block ${count(row.at.height)}${shown.length > 1 ? `, ${nameOf(row.account)}` : ''}`)), h('strong', null, coin(row.amount, row.asset))))
      : empty('No payments yet', 'Mined coins and payments show up here.')),
  });
}
const NAMES = { 'transfer-in': 'Received', 'transfer-out': 'Sent', 'block-pay': 'Mined', author: 'Training reward', installment: 'Training reward' };

export default scope => {
  if (!node.status) return alerts(scope);
  return [
    alerts(scope),
    h('div', { class: 'tiles' }, sync(scope), wallet(scope), mining(scope), training(scope)),
    strip(scope, { most: 12, tools: h('a', { class: 'btn ghost small', href: '#/blocks' }, 'All blocks') }),
    h('div', { class: 'grid' }, moneyMoves(scope), activity(scope)),
  ];
};
