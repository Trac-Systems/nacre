// The explorer: a strip of the newest blocks with the one that comes next, one
// box to find anything, and what is in a block, a transaction or an account.

import { call, collect, read, served, HEAD } from '/api.js';
import { coin } from '/charts.js';
import { h, icon } from '/dom.js';
import { address, ago, baseFee, count, date, digits, money, parseAccount, parseName, short, size, until } from '/format.js';
import { receipt, signedTx } from '/nbe.js';
import { canReadHeaders, headers, node } from '/state.js';
import { did, doing, openTx, outcome } from '/tx.js';
import { account, button, copyBox, dialog, empty, explain, facts, id, kindName, kv, lead, paged, pill, start, stats, table, toast, unlock } from '/ui.js';

/** Who made something: this wallet by its name, or the start of an address. */
export const maker = who => (node.mine(who) ? 'You' : `${address(who, node.network).slice(0, 10)}…`);
const person = who => (node.mine(who) ? [h('b', null, 'You'), ' ', account(who, node.network)] : account(who, node.network));
const go = place => { location.hash = `#/blocks/${place}`; };

/** The transactions this node holds for the next block. Null while it does not say. */
const waiting = () => (served('chain/pending') ? collect('chain/pending', {}, 64).catch(() => null) : null);

/** `6 transactions`, with the number large. */
const amountOf = number => [h('strong', null, count(number)), h('small', null, Number(number) === 1 ? 'transaction' : 'transactions')];

function cube(row, open) {
  const own = node.mine(row.producer);
  return h('a', { class: `cube${own ? ' own' : ''}`, href: `#/blocks/${row.height}`, 'aria-current': row.height === open ? 'true' : undefined, 'aria-label': `Block ${count(row.height)}, ${ago(row.time)}, ${count(row.transactions)} transactions, mined by ${maker(row.producer)}${row.gain === '0' ? '' : ', made the model better'}` },
    h('b', null, count(row.height)),
    h('span', { class: 'cube-face' }, row.gain !== '0' && h('span', { class: 'better' }, icon('star', 's')), h('small', null, ago(row.time)), amountOf(row.transactions), h('small', null, size(row.size))),
    h('span', null, maker(row.producer)));
}

function nextCube(rows, open) {
  const bytes = rows?.reduce((sum, row) => sum + BigInt(row.bytes), 0n);
  return h('a', { class: 'cube next', href: '#/blocks/next', 'aria-current': open === 'next' ? 'true' : undefined, 'aria-label': `Next block, ${rows ? count(rows.length) : 'unknown'} waiting` },
    h('b', null, 'Next'),
    h('span', { class: 'cube-face' }, h('small', null, 'About 10 min'), rows ? [h('strong', null, count(rows.length)), h('small', null, 'waiting'), rows.length > 0 && h('small', null, size(bytes))] : h('small', null, 'Not known')),
    h('span', null, 'Not mined yet'));
}

const KEYS = [['own', 'Mined by you'], ['next', 'Next block']];

/**
 * The strip. Without `open` it shows the newest `most` blocks. A block further
 * back moves the strip to it.
 */
export function strip(scope, { most, open, title = 'Newest blocks', tools }) {
  if (!canReadHeaders()) return null;
  let line;
  /** The open block is in view at first. After that the strip stays where someone moved it. */
  const settle = (row, before) => requestAnimationFrame(() => {
    const at = row.querySelector('[aria-current]');
    if (before !== undefined) row.scrollLeft = before;
    else if (at) row.scrollLeft += at.getBoundingClientRect().left - row.getBoundingClientRect().left - (row.clientWidth - at.offsetWidth) / 2;
  });
  return scope.panel({
    title, tools, wide: true, live: true, every: 20,
    load: async () => {
      const top = Number(node.status.head.height);
      const near = open && open !== 'next' && Number(open) < top - most + 3 ? Math.min(top, Number(open) + 3) : top;
      const [rows, next] = await Promise.all([headers(Array.from({ length: Math.min(most, near) }, (_, i) => near - i)), near === top ? waiting() : undefined]);
      // The minute is part of what is shown, so the times move on.
      return { rows: rows.reverse(), next, newest: near === top, own: [...node.own.keys(), node.miningPayout], minute: Math.floor(Date.now() / 60000) };
    },
    render: ({ rows, next, newest }) => {
      const before = line?.scrollLeft;
      line = h('div', { class: 'strip', tabindex: '0', role: 'group', 'aria-label': title },
        newest && [nextCube(next, open), h('span', { class: 'strip-end' })],
        rows.map(row => cube(row, open)));
      settle(line, before);
      return [line, h('div', { class: 'keys' }, KEYS.map(([name, text]) => h('span', null, h('i', { class: name }), text)), h('span', null, icon('star', 's'), 'Made the model better'))];
    },
  });
}

// ---- find

const LOST = ['Nothing found', 'Check what you typed. A new transaction shows up after its block.'];

/**
 * Take a person to whatever they typed: a block, a transaction, an account or
 * a name. `here` says whether they still wait for it on this screen.
 */
async function find(text, here) {
  const clean = text.trim();
  if (!clean) throw new Error('Type a block number, a transaction, an address or a name.');
  const height = digits(clean, 19);
  if (height !== null) {
    if (BigInt(height) > BigInt(node.status.head.height)) throw new Error(`The newest block is ${count(node.status.head.height)}.`);
    go(BigInt(height));
    return;
  }
  const lower = clean.toLowerCase();
  if (/^[0-9a-f]{64}$/.test(lower)) {
    const held = (await waiting())?.find(row => row.id === lower);
    if (!here()) return;
    if (held) { showWaiting(held); return; }
    const [found] = served('chain/search') ? (await call('chain/search', { id: lower })).items : [];
    if (!here()) return;
    if (found) {
      go(found.at.height);
      if (found.kind === 'tx') await openTx(lower);
      return;
    }
    go(lower);
    return;
  }
  const owner = parseAccount(clean, node.network);
  if (owner) { go(address(owner, node.network)); return; }
  const name = parseName(lower, node.network);
  if (!name || !served('wallet/resolve')) throw new Error(LOST.join('. '));
  const { account: target } = await call('wallet/resolve', { ...name, source: HEAD });
  if (here()) go(address(target, node.network));
}

function finder() {
  const input = h('input', { type: 'search', id: 'find', name: 'find', autocomplete: 'off', spellcheck: 'false', placeholder: 'Block, transaction, address or name', 'aria-label': 'Find a block, transaction, address or name' });
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const seek = button('Find', null, { small: true, type: 'submit' });
  return h('form', { novalidate: true, onsubmit: async event => {
    event.preventDefault();
    error.hidden = true;
    seek.disabled = true;
    try {
      await find(input.value, () => input.isConnected);
    } catch (cause) {
      const { title, next } = explain(cause);
      error.textContent = `${title} ${next}`.trim();
      error.hidden = false;
    } finally {
      seek.disabled = false;
    }
  } }, h('div', { class: 'finder' }, icon('search', 's'), input, seek), error);
}

// ---- a block

/** Final for good, checked here, or only heard of. */
function trust(height) {
  const { finalized, verified } = node.status;
  const at = BigInt(height);
  return at <= BigInt(finalized.height) ? ['Final', 'ok'] : at <= BigInt(verified.height) ? ['Checked', 'ok'] : ['Being checked', 'warn'];
}

const PAID = ['block-pay', 'producer-cut', 'tips'];
/** How far back the list of what a miner earned is read for one block. */
const DEEP = 5;

/** What the miner of a block got for it, or null when it is too far back. */
async function reward({ producer, height, id }) {
  if (!served('wallet/earnings')) return null;
  let cursor;
  let sum = null;
  for (let page = 0; page < DEEP; page += 1) {
    const { items, next_cursor: next } = await call('wallet/earnings', { account: producer, limit: 100, ...(cursor && { cursor }) });
    for (const row of items) {
      if (row.at.height !== height) continue;
      // The branch can change between the header and any page of earnings.
      if (row.at.block_id !== id) return null;
      if (PAID.includes(row.kind)) sum = (sum ?? 0n) + BigInt(row.amount);
    }
    if (!next || items.some(row => BigInt(row.at.height) < BigInt(height))) return sum;
    cursor = next;
  }
  // The last page may end partway through this block's reward.
  return null;
}

/** The receipts of a page of a block, each with what its transaction did. Older nodes keep only the receipt. */
const carried = items => Promise.all(items.map(async item => {
  const done = receipt(await read(item.id, 0, Number(item.bytes)));
  if (!done) return { tx: item.id };
  if (!served('chain/tx')) return done;
  const signed = await call('chain/tx', { id: done.tx }).then(async found => signedTx(await read(found.id, 0, Math.min(Number(found.bytes), 1048576))), () => null);
  return { ...done, signed };
}));

const link = (tx, text) => h('a', { class: 'row-link', href: `#tx-${tx}`, onclick: event => { event.preventDefault(); openTx(tx).catch(error => toast(`${explain(error).title}`, 'bad')); } }, text);

export function block(scope, height) {
  const top = BigInt(node.status.head.height);
  const at = BigInt(height);
  const step = (to, glyph, text) => (to >= 1n && to <= top ? h('a', { class: 'ib', href: `#/blocks/${to}`, 'aria-label': text }, icon(glyph, 's')) : h('span', { class: 'ib', 'aria-hidden': 'true' }));
  const source = { height: String(height) };
  return [
    scope.panel({
      title: `Block ${count(height)}`, wide: true, live: true,
      tools: [step(at - 1n, 'back', 'Older block'), step(at + 1n, 'chevron', 'Newer block')],
      load: async () => {
        const [row] = await headers([String(height)]);
        return row ? { row, state: trust(height), own: node.mine(row.producer), paid: await reward(row).catch(() => null) } : null;
      },
      render: found => {
        if (!found) return h('div', null, at === 0n ? empty('The very first block', 'It has no miner and no transactions.') : empty('Not here yet', 'This block is still on its way.'));
        const { row, state, paid } = found;
        return [
          stats(
            lead(ago(row.time), 'Mined', date(row.time)),
            lead(count(row.transactions), 'Transactions'),
            lead(size(row.size), 'Size'),
            paid !== null && lead(coin(paid), 'Reward', undefined, 'What the miner got: the block reward, tips, and a share if the block made the model better.')),
          facts(
            kv('Mined by', person(row.producer)),
            kv('State', pill(...state), undefined, 'A final block can no longer change. A checked one was verified on this computer and becomes final soon.'),
            kv('Model', row.gain === '0' ? 'Not changed' : pill(`Better by ${count(row.gain)} points`, 'ok'), undefined, 'A block can carry an improvement of the AI model. Points say how much better the model did in the test.'),
            kv('Block ID', id(row.id, 'Block ID'))),
          h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'More'), h('div', { class: 'fold' },
            facts(kv('Model version', id(row.model, 'Model ID')), kv('Improvements so far', count(row.improvements)), kv('Difficulty', count(row.work), undefined, 'How much work the network asked for this block.')),
            served('verify/block') && h('div', { class: 'row' }, button('Check again', () => start('verify/block', { source, check: 'sample' }, `Check of block ${count(height)}`), { small: true })))),
        ];
      },
    }),
    served('chain/receipts') && scope.panel({
      title: 'Transactions in this block', wide: true, live: true,
      // They belong to exactly the block above, also when another one takes its place.
      load: async () => (await headers([String(height)]))[0]?.id ?? null,
      render: block => block === null ? empty(at === 0n ? 'No transactions' : 'Not here yet') : paged({
        operation: 'chain/receipts', input: { source: { at: { network: node.status.head.network, fork: node.status.head.fork, height: String(height), block_id: block } }, limit: 10 }, head: ['Transaction', 'What', 'Amount', 'Fee', 'Result'], expand: carried,
        row: item => {
          const [name, what] = did(item.signed);
          return [link(item.tx, short(item.tx)), name, what, item.burned === undefined ? '' : coin(item.burned + item.tip), item.units === undefined ? '' : outcome(item)];
        },
        none: empty('No transactions', 'This block only paid its miner.'),
      }),
    }),
  ];
}

// ---- the next block

function showWaiting(row) {
  dialog({
    title: 'Transaction', className: 'big',
    body: facts(
      kv('State', pill('Waiting for a block', 'warn')),
      kv('ID', id(row.id, 'Transaction ID')),
      kv('What', doing(row.tags)),
      row.amount !== null && kv('Amount', money(row.amount, row.asset)),
      row.to && kv('To', person(row.to)),
      kv('From', person(row.account)),
      kv('Fee', `At most ${money(baseFee(row.max_base_fee, row.units) + BigInt(row.tip))}`),
      kv('Size', size(row.bytes)),
      kv('Expires', `Block ${count(row.valid_until)}`, until(row.valid_until, row.at.height), 'If no block takes it by then, it is dropped and costs nothing.')),
  });
}

const upcoming = scope => scope.panel({
  title: 'Waiting for the next block', wide: true, live: true, every: 10,
  why: 'Transactions sent from this computer wait here until a miner puts them into a block, about every 10 minutes.',
  needs: ['chain/pending'],
  load: () => collect('chain/pending', {}, 64),
  render: rows => (rows.length ? table(['Transaction', 'What', 'Amount', 'Highest fee', 'Size'], rows.map(row => [
    h('a', { class: 'row-link', href: `#tx-${row.id}`, onclick: event => { event.preventDefault(); showWaiting(row); } }, short(row.id)),
    doing(row.tags), row.amount === null ? '' : coin(row.amount, row.asset), money(baseFee(row.max_base_fee, row.units) + BigInt(row.tip)), size(row.bytes)]))
    : empty('Nothing is waiting', 'What you send shows up here first.', h('a', { class: 'btn sec small', href: '#/wallet' }, 'Open wallet'))),
});

// ---- an account

export function profile(scope, owner, { watching = false } = {}) {
  const known = node.own.get(owner);
  return [
    scope.panel({
      title: watching ? 'Payout account' : known || (node.mine(owner) ? 'Your account' : 'Account'),
      tools: watching && pill('Watching'),
      wide: true, live: true, needs: ['wallet/balance'],
      load: async () => {
        const now = await call('wallet/balance', { account: owner, asset: '0'.repeat(64), source: HEAD });
        const recent = served('wallet/earnings') ? (await call('wallet/earnings', { account: owner, limit: 100 }).catch(() => null)) : null;
        return { now, mined: recent && recent.items.filter(row => row.kind === 'block-pay').length, more: Boolean(recent?.next_cursor) };
      },
      render: ({ now, mined, more }) => [
        stats(lead(coin(now.spendable), 'Balance'), BigInt(now.immature) > 0n && lead(coin(now.immature), 'Not ready yet', undefined, 'Mined coins can be spent after 100 blocks, about 17 hours.'), mined !== null && lead(`${count(mined)}${more ? '+' : ''}`, 'Blocks mined')),
        copyBox(address(owner, node.network), 'Address'),
      ],
    }),
    served('wallet/history') && scope.panel({
      title: 'Activity', wide: true,
      render: () => paged({
        scope, operation: 'wallet/history', input: { account: owner }, head: ['Block', 'What', 'Amount', 'State'],
        row: entry => [h('a', { class: 'row-link', href: `#/blocks/${entry.at.height}` }, count(entry.at.height)), kindName(entry.kind), coin(entry.payment_deposit ?? entry.tab_deposit ?? entry.amount, entry.asset), unlock(entry, node.status.head.height)],
        none: empty('Nothing here', 'This account was never used, or it does not exist.'),
      }),
    }),
  ];
}

// ---- all blocks

const list = scope => canReadHeaders() && scope.panel({
  title: 'All blocks', wide: true, needs: ['chain/blocks'],
  render: () => paged({
    scope, operation: 'chain/blocks', input: { source: HEAD }, head: ['Block', 'Mined', 'Transactions', 'Size', 'Mined by', 'Model'],
    expand: async items => {
      const rows = new Map((await headers(items)).map(row => [row.id, row]));
      return items.map(item => ({ ...item, row: rows.get(item.block_id) }));
    },
    row: ({ height, row }) => [h('a', { class: 'row-link', href: `#/blocks/${height}` }, count(height)),
      ...(row ? [ago(row.time), count(row.transactions), size(row.size), person(row.producer), row.gain === '0' ? '' : pill('Better', 'ok')] : ['First block', '', '', '', ''])],
    none: empty('No blocks yet', 'They show up as soon as this node is in sync.'),
  }),
});

export default (scope, place) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const height = place && place !== 'next' ? digits(place, 19) : null;
  const owner = place && place !== 'next' && height === null ? parseAccount(place, node.network) : null;
  if (place && place !== 'next' && height === null && !owner) return [finder(), h('section', { class: 'card' }, h('div', { class: 'card-body' }, empty(...LOST)))];
  const open = height !== null ? String(height) : place === 'next' ? 'next' : undefined;
  const all = place && h('a', { class: 'btn ghost small', href: '#/blocks' }, 'All blocks');
  return [finder(), strip(scope, { most: 24, open, title: open && open !== 'next' ? 'Blocks' : 'Newest blocks', tools: all }),
    h('div', { class: 'grid' }, height !== null ? block(scope, height) : owner ? profile(scope, owner) : place === 'next' ? upcoming(scope) : list(scope))];
};
