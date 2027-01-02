// Mining: one switch, what it earned, and the blocks it found. What the miner
// tried and its stake have tabs of their own.

import { call, collectPages, everything, propose, served } from '/api.js';
import { bins, coin, columns, segments, trace } from '/charts.js';
import { h } from '/dom.js';
import { BLOCKS_PER_DAY, NACRE, ago, blocks, compact, count, money, until, words } from '/format.js';
import { big } from '/plan.js';
import { canReadHeaders, follows, headers, miner, minerSays, node, sample, startFollowing, stopNode } from '/state.js';
import { account, button, confirm, dialog, empty, explain, facts, form, id, kindName, kv, lead, notice, paged, pages, pill, sections, stats, table, toast, TRAINING_PAY } from '/ui.js';
import { makeAccount } from '/views/wallet.js';

const MODES = { idle: 'Idle', rowless: 'Plain block', full: 'With improvements', backed: 'With improvements, on stake' };

/** The account that improvements and votes on these screens are about. */
export function choosePayout({ label = 'Account', hint = 'Rewards go here.', yes = 'Show' } = {}) {
  const own = [...node.own];
  return form({
    network: node.network,
    fields: [own.length ? { name: 'payout', label, hint, options: own.map(([value, name]) => [value, name || `Account ${value.slice(0, 6)}`]) } : { name: 'payout', label, kind: 'account', example: 'Address', hint }],
    yes, tone: 'sec',
    submit: ({ payout }) => { node.setPayout(payout); redraw(); },
  });
}
const redraw = () => dispatchEvent(new HashChangeEvent('hashchange'));

/** What the miner reports. It can write its state anew during the read, and then the node asks for one more. */
const minerStatus = payout => {
  const read = () => call('work/mining-status', { payout });
  return read().catch(error => { if (error.code !== 'missing-data') throw error; return read(); });
};

/** After every block the miner needs a moment for the next one. Only a long wait is a problem. */
let waiting = null;
function settled(status) {
  if (status.warning !== 'stale-template') waiting = null;
  else if (Date.now() - (waiting ??= Date.now()) < 60000) return { ...status, warning: '', next: true };
  return status;
}

/** Speeds this page saw, by payout address, and whether the block being searched now had one. */
const speeds = new Map();
function speed(payout, status) {
  const { state } = miner(status);
  if (state === 'off' || !speeds.has(payout)) speeds.set(payout, { points: [], block: null, measured: false });
  const seen = speeds.get(payout);
  if (seen.block !== status.at.block_id) Object.assign(seen, { block: status.at.block_id, measured: false });
  // A waiting miner searches nothing, and that is a real zero. Without a
  // reading nobody knows the speed, so the chart keeps a gap for it.
  const now = state === 'waiting' ? 0 : status.hash_rate ?? null;
  // Between two searches the speed is that of the one before, not of this block.
  if (state === 'on' && now !== null && status.template !== null) seen.measured = true;
  if (state !== 'off') sample(seen.points, { y: now === null ? null : Number(now) });
  return { points: seen.points, measured: seen.measured };
}

/** The speed now and what it means. The node gives none while it sets up a search and none once the last reading is old. */
function pace({ hash_rate: now, speeds: { measured } }) {
  if (now !== null && now !== undefined) return [`${compact(now)} H/s`, 'How many hashes your computer tries each second.'];
  return measured ? ['No reading', 'The last reading is too old. A new one shows up here by itself.']
    : ['Getting ready', 'Your computer prepares the search for this block. The speed shows once it has measured one.'];
}

// The page starts and stops the miner of a running node. The node keeps the
// choice in its protected mining file, so its next start mines the same way.
const START_MINING = 'work/mining-start';
const STOP_MINING = 'work/mining-stop';

const UNMINED = {
  'not-found': ['This account is not on this node.', 'Pick another one, or make one.'],
  'limit-exceeded': ['This computer has less power for it.', 'Choose a lower setting.'],
  busy: ['This node makes training blocks already.', 'It cannot mine at the same time.'],
  unavailable: ['This node cannot mine.', ''],
  // A private network's isolated choice on another network, or a mining file that cannot be read.
  'permission-denied': ["This computer's mining settings do not allow it here.", ''],
  unsupported: ['This node is read-only until it runs software with the new rules.', ''],
};

function unmined(error) {
  const [title, next] = UNMINED[error.code] ?? [];
  return title ? { title, next } : explain(error);
}

/** Two steps, as for a payment: the node checks the request, the person confirms it here. */
async function order(operation, input, ask) {
  let step;
  try {
    step = await propose(operation, input);
  } catch (error) {
    const { title, next } = unmined(error);
    throw new Error(`${title} ${next}`.trim());
  }
  confirm({
    ...ask,
    run: async () => {
      try {
        await step.approve();
      } catch (error) {
        const { title, next } = unmined(error);
        toast(`${title} ${next}`.trim(), 'bad');
        return;
      }
      ask.done();
    },
  });
}

/** Four steps from easy to everything, and the setting in force if it is another one. */
function power(cores, now, usual) {
  const steps = [['Low', Math.max(1, Math.round(cores / 4))], ['Medium', usual], ['High', Math.max(1, Math.round(cores * 0.8))], ['Full', cores]];
  const list = steps.filter(([, threads], i) => steps.findIndex(([, other]) => other === threads) === i);
  if (now && !list.some(([, threads]) => threads === now)) list.push(['Custom', now]);
  return list.sort((a, b) => a[1] - b[1]).map(([name, threads]) => [String(threads), `${name}, ${count(threads)} of ${count(cores)} cores`]);
}

/** The count follows the chain, not this run of the miner. */
const WON = 'Blocks in the chain that paid this account. A restart keeps the count. If the network replaces one of these blocks, it no longer counts.';

const RESTART = 'Mining starts again by itself after a restart, until you stop it here.';

/** The form that starts the miner. */
function starter({ setup, accounts }, reload) {
  const own = accounts.filter(item => !item.watch_only).concat(accounts.filter(item => item.watch_only));
  const made = () => { reload(); redraw(); };
  if (!own.length) return empty('You need an account first', 'Mined coins go there.', button('Make an account', () => makeAccount(made), { small: true, glyph: 'plus', tone: 'go' }));
  const cores = Number(setup.cores);
  const chosen = own.find(item => item.account === (setup.payout ?? node.payout)) ?? own[0];
  return form({
    fields: [
      { name: 'payout', label: 'Pay to', half: true, value: chosen.account, options: own.map(item => [item.account, `${item.label || 'Account'} ${item.address.slice(0, 14)}…${item.watch_only ? ' (watched)' : ''}`]), hint: 'Mined coins go to this account.' },
      { name: 'threads', label: 'Computer power', half: true, value: String(setup.threads ?? setup.default_threads), options: power(cores, setup.threads, setup.default_threads), hint: 'More power finds blocks more often and leaves less for other programs.' },
    ],
    yes: 'Start mining',
    submit: async ({ payout, threads }) => {
      const share = Number(threads);
      await order(START_MINING, { payout, threads: share }, {
        title: 'Start mining?', why: RESTART,
        body: facts(kv('Pay to', account(payout, node.network)), kv('Computer power', `${count(share)} of ${count(cores)} cores`)),
        yes: 'Start mining', tone: 'go',
        done: () => { toast('Mining starts'); node.livePayout = payout; node.setPayout(payout); redraw(); },
      });
    },
  });
}

/** One card for the miner: whether it is on, its numbers and its one switch. */
function machine(scope) {
  const hosted = served(START_MINING) && served(STOP_MINING) && served('work/mining-setup') && served('wallet/accounts');
  return scope.panel({
    title: 'Mining', wide: true, every: 5, live: true, needs: ['work/mining-status'],
    why: 'Your computer searches for the next block. Whoever finds it gets the block reward.',
    load: async () => {
      const setup = hosted ? await call('work/mining-setup') : null;
      // Stop needs no chain state. Only the start form lists the accounts, all of them.
      const accounts = setup?.available && !setup.running && !setup.start && !setup.blocked ? await everything('wallet/accounts') : [];
      const payout = (setup?.running || setup?.start) && setup.payout ? setup.payout : node.miningPayout;
      const status = payout ? settled(await minerStatus(payout)) : null;
      return { setup, accounts, status: status && { ...status, paged: setup?.available === true, speeds: speed(payout, status), resync: follows(node.status).start && served('node/sync') } };
    },
    render: ({ setup, accounts, status }, reload) => {
      const seen = status ? miner(status) : { state: 'off' };
      const starting = Boolean(setup?.start) && !setup.running;
      const state = seen.state === 'off' && (setup?.running || starting) ? 'starting' : seen.state;
      const on = state !== 'off';
      const [title, label, tone] = { on: ['Mining is on', 'On', 'ok'], waiting: ['Mining is waiting', 'Waiting', 'warn'], starting: ['Mining starts', 'Starting', 'warn'], off: ['Mining is off', 'Off', 'off'] }[state];
      const failed = setup?.problem && !setup.running;
      // A node that refuses every start now offers none.
      const blocked = setup?.blocked === true;
      const stop = () => order(STOP_MINING, {}, {
        title: 'Stop mining?', why: 'The node keeps running and stays in sync.', body: h('p', { class: 'say' }, 'It stays off until you start it here.'),
        yes: 'Stop mining', tone: 'warn', done: () => { toast('Mining stops'); reload(); },
      }).catch(error => toast(error.message, 'bad'));
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, title), on && status && h('small', null, 'Pays ', account(status.payout, node.network))), pill(label, tone)),
        failed && h('div', { class: 'notice' }, h('div', null, h('b', null, blocked ? 'Mining cannot start here' : 'Mining stopped by itself'), h('p', null, (UNMINED[setup.problem] ?? [blocked ? '' : 'Start it again.']).join(' ').trim()))),
        seen.problem && h('div', { class: 'notice' }, h('div', null, h('b', null, seen.problem), seen.next && h('p', null, seen.next),
          seen.more && h('div', { class: 'row' }, status.warning === 'not-following' && status.resync ? startFollowing(reload) : h('a', { class: 'btn sec small', href: seen.more[0] }, seen.more[1])))),
        on && status && [
          stats(
            state === 'on' && lead(pace(status)[0], 'Speed', undefined, pace(status)[1]),
            lead(count(status.blocks_won ?? 0), 'Blocks found', undefined, WON),
            lead(count(status.stale_work ?? 0), 'Interrupted searches', undefined, 'A search stops early when a new block comes in, when there is something new to include, or when mining stops. Counted since mining was last started.')),
          state === 'on' && status.speeds.points.filter(point => point.y !== null).length > 2 && trace({ label: 'Mining speed', unit: 'hashes per second', points: status.speeds.points, show: count })],
        setup?.available ? on ? h('div', { class: 'row' }, button('Stop mining', stop, { glyph: 'stop' })) : !blocked && starter({ setup, accounts }, reload)
          // A miner that is one program with the node ends with it.
          : on && !status.paged && served('node/stop') ? h('div', { class: 'row' }, button('Stop mining and the node', stopNode, { glyph: 'stop' }))
            : !on && empty('This node cannot mine from here', 'It is set up for something else.'),
      ];
    },
  });
}

// ---- what it earned

/** Chart groups. Three colors stay apart for every reader, so tips share one. */
const PAY = [
  ['Block reward and tips', 'var(--c1)', ['block-pay', 'tips']],
  ['Improvement share', 'var(--c3)', ['producer-cut']],
  ['Training reward', 'var(--c2)', TRAINING_PAY],
];
const LIMIT = 400;
const mined = row => ['block-pay', 'producer-cut', 'tips'].includes(row.kind);
const sum = rows => rows.reduce((total, row) => total + big(row.amount), 0n);

/** Wallet earnings are newest first. Even a single block can straddle the last page. */
export async function income(owner, keep = mined, operation = 'wallet/earnings') {
  const { items, more } = await collectPages(operation, { account: owner }, LIMIT);
  const rows = items.filter(row => keep(row) && row.asset === NACRE);
  const head = big(node.status.head.height);
  const from = head - BigInt(BLOCKS_PER_DAY);
  const covered = !more || (operation === 'wallet/earnings' && big(items.at(-1).at.height) <= from);
  const recent = covered ? sum(rows.filter(row => big(row.at.height) > from)) : null;
  return { rows, recent, all: sum(rows), more, head };
}

export const WINDOW = `Last ${BLOCKS_PER_DAY} blocks`;
export const LATEST = `Latest ${LIMIT} entries`;

/** Income by block in at most 24 groups. Every kind keeps its color. */
export function earnings(scope, owner, title, { keep = () => true, operation = 'wallet/earnings', why, none = 'Rewards show up here.' } = {}) {
  return scope.panel({
    title, why,
    needs: [operation],
    wide: true,
    live: true,
    load: () => income(owner, keep, operation),
    render: ({ rows, recent, all, more, head }) => {
      if (!rows.length) return more ? empty(LATEST, 'No matching rewards in these entries.') : empty('Nothing yet', none);
      const seen = [...new Set(rows.map(entry => entry.kind))];
      const groups = PAY.filter(([, , kinds]) => kinds.some(kind => seen.includes(kind)));
      const rest = seen.filter(kind => !PAY.some(([, , kinds]) => kinds.includes(kind)));
      if (rest.length) groups.push([rest.length === 1 ? kindName(rest[0]) : 'Other', groups.length ? 'var(--quiet)' : 'var(--c2)', rest]);
      const locked = sum(rows.filter(entry => entry.unlock !== null && big(entry.unlock) > head));
      return [
        stats(lead(recent === null ? 'Not known' : coin(recent), WINDOW), lead(coin(all), more ? LATEST : 'In all'),
          rows.some(entry => entry.unlock !== null) && lead(coin(locked), more ? 'Locked in these entries' : 'Not ready yet', undefined, 'You can spend mined coins after 100 blocks, about 17 hours.')),
        columns({
          label: title, unit: 'NACRE', series: groups.map(([name]) => name), colors: groups.map(([, color]) => color),
          rows: bins(rows, entry => groups.findIndex(([, , kinds]) => kinds.includes(entry.kind)), groups.length, entry => BigInt(entry.amount)).map(bin => ({ ...bin, parts: bin.sums.map(units => Number(units) / 1e8) })),
          show: n => compact(+n.toFixed(4)),
        }),
      ];
    },
  });
}

/** What the live network pays (spec 07). A test network can pay something else. */
const TERMS = 'Each block pays 0.25 NACRE and its tips. If it makes the model better, the miner also gets one eighth of that reward.';
export const miningPay = (scope, owner, title) => earnings(scope, owner, title, { keep: mined, why: node.network === 1 ? TERMS : `On the live network: ${TERMS}`, none: 'Your first block shows up here.' });

/** The blocks this account mined, newest first. */
const found = (scope, owner) => canReadHeaders() && scope.panel({
  title: 'Blocks you found', wide: true, live: true, needs: ['wallet/earnings'],
  load: async () => {
    const { items, more } = await collectPages('wallet/earnings', { account: owner }, LIMIT);
    const rows = items.filter(row => mined(row) && row.asset === NACRE);
    const won = rows.filter(row => row.kind === 'block-pay').slice(0, 10);
    const all = new Map((await headers(won.map(row => row.at))).map(row => [row.id, row]));
    const cut = more && items.at(-1).at.height;
    const blocks = won.map(row => ({
      height: row.at.height, time: all.get(row.at.block_id)?.time, unlock: row.unlock,
      paid: row.at.height === cut ? null : sum(rows.filter(item => item.at.height === row.at.height)),
    }));
    return { blocks, more };
  },
  render: ({ blocks, more }) => (blocks.length ? table(['Block', 'Mined', 'Reward', 'State'], blocks.map(row => [
    h('a', { class: 'row-link', href: `#/blocks/${row.height}` }, count(row.height)), row.time ? ago(row.time) : '', row.paid === null ? 'Not known' : coin(row.paid),
    row.unlock === null || big(row.unlock) <= big(node.status.head.height) ? pill('Ready to spend', 'ok') : pill(`Ready ${until(row.unlock, node.status.head.height).replace(/^in [\d,]+ blocks?, about/, 'in about')}`)]))
    : more ? empty(LATEST, 'No mined blocks in these entries.') : empty('No blocks yet', 'It can take a while. Everyone who mines competes for each block.')),
});

// ---- what the miner tried

/**
 * How an attempt ended: its label and tone, what that means, and what its
 * reward is. Only a block in the chain pays. Someone else's block and another
 * attempt of this miner end an attempt the same way, so neither is named.
 */
const JOB = {
  selected: ['Found', 'ok', 'Its block is in the chain.', 'Paid'],
  reversed: ['Undone', 'bad', 'The network replaced its block with another one, so the reward is gone.', 'Lost'],
  unmined: ['Still open', 'off', 'Nobody has found this block yet.', 'Would pay'],
  superseded: ['No block', 'off', 'Another block took this place in the chain.', 'Would have paid'],
  abandoned: ['Dropped', 'off', 'The block it built on is no longer in the chain.', 'Would have paid'],
};
const job = item => JOB[item.state] ?? [words(item.state), 'off', '', 'Estimated reward'];

/** Every search of the miner lately and what came of it. */
function history(scope) {
  const payout = node.miningPayout;
  if (!payout) return none();
  return scope.panel({
    title: 'Latest attempts',
    why: 'One block can take several attempts. The miner starts a new one whenever there is something new to include.',
    needs: ['work/mining-templates'],
    wide: true,
    live: true,
    every: 15,
    load: () => call('work/mining-templates', { payout }),
    render: ({ items, truncated, at }) => {
      if (!items.length) return empty('No attempts yet', 'Start mining to see them here.');
      const won = items.filter(item => item.state === 'selected');
      const undone = items.filter(item => item.state === 'reversed');
      const share = (item, state) => (state.includes(item.state) ? Number(item.producer_award) / 1e8 : 0);
      return [
        stats(
          lead(count(items.length), items.length === 1 ? 'Attempt' : 'Attempts', truncated && 'Newest ones only'),
          lead(count(won.length), 'Found a block'),
          lead(coin(won.reduce((sum, item) => sum + big(item.producer_award), 0n)), 'Paid', undefined, 'Only an attempt whose block is in the chain pays.'),
          undone.length > 0 && lead(coin(undone.reduce((sum, item) => sum + big(item.forfeited_producer_award), 0n)), 'Undone', undefined, 'The network replaced these blocks with others, so they pay nothing.')),
        columns({
          label: 'Reward of each attempt', unit: 'NACRE', foot: 'Attempt', series: ['Paid', 'Undone', 'Not paid, estimate'], colors: ['var(--c3)', 'var(--c1)', 'var(--quiet)'],
          rows: items.map(item => ({ from: Number(item.job), to: Number(item.job), parts: [share(item, ['selected']), share(item, ['reversed']), share(item, ['unmined', 'superseded', 'abandoned'])], notes: [[`For block ${count(big(item.parent.height) + 1n)}`, '']] })),
          show: n => compact(+n.toFixed(4)),
        }),
        pages(items.toReversed(), item => h('div', { class: 'line' },
          h('div', null, h('b', null, `Attempt for block ${count(big(item.parent.height) + 1n)}`), h('small', null, `${MODES[item.mode] ?? words(item.mode)}. ${job(item)[3]} `, coin(item.producer_award))),
          pill(...job(item).slice(0, 2)),
          button('Details', () => openWork(item, at.height), { small: true, tone: 'ghost' }))),
      ];
    },
  });
}

function openWork(item, head) {
  const reward = big(item.producer_award);
  const [text, tone, why, pays] = job(item);
  const paid = item.state === 'selected';
  const undone = item.state === 'reversed';
  dialog({
    title: `Attempt for block ${count(big(item.parent.height) + 1n)}`,
    className: 'big',
    body: [
      // Only a block in the chain has a payout and a day it can be spent.
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, money(reward)), h('small', null, paid ? ['Paid to ', account(item.payout, node.network)] : `${pays}${undone ? '' : ', an estimate'}`)), pill(text, tone)),
      undone ? notice(text, `${why} It will not be paid.`, 'bad') : !paid && why && h('p', { class: 'say' }, why),
      segments({ label: paid || undone ? 'Reward' : 'Estimated reward', parts: [
        { name: 'Block reward', value: big(item.block_pay), color: 'var(--c1)', text: money(item.block_pay) },
        { name: 'Improvement share', value: big(item.cut), color: 'var(--c3)', text: money(item.cut) },
        { name: 'Tips', value: big(item.tips), color: 'var(--c2)', text: money(item.tips) },
      ] }),
      facts(
        kv('Kind', MODES[item.mode] ?? words(item.mode), item.warning && minerSays(item.warning)),
        item.mined && kv(undone ? 'Replaced block' : 'Block', id(item.mined, 'Block ID')),
        paid && kv('Ready to spend', `Block ${count(item.award_unlock)}`, until(item.award_unlock, head)),
        item.gross !== '0' && kv(paid ? 'Improvement reward' : 'Improvement in it', money(item.gross), `${money(item.authors)} of it ${paid ? 'to' : 'for'} whoever trained it`),
        undone && item.forfeited_author_pool !== '0' && kv('Trainers lost', money(item.forfeited_author_pool)),
        item.required !== '0' && kv(paid ? 'Stake used' : 'Stake for it', money(item.bond), `${money(item.required)} needed`),
        item.parent_free !== null && kv('Free stake', money(item.parent_free), item.post_tx_free !== null && `${money(item.post_tx_free)} after its transactions`),
        paid && item.bond_return !== null && kv('Stake returns', `Block ${count(item.bond_return)}`, until(item.bond_return, head)),
        kv('Block before', id(item.parent.block_id, 'Block ID'), `Block ${count(item.parent.height)}`),
        item.grant && kv('Stake key', id(item.grant)),
        kv('Attempt', id(item.template))),
    ],
  });
}

// ---- the stake

const STAKE = 'Mining works without one. With a stake, a miner can include larger improvements before it has checked them in full. A wrong block costs part of the stake.';

function stake(scope) {
  const payout = node.miningPayout;
  if (!payout) return none();
  return [
    scope.panel({
      title: 'Mining stake', why: STAKE, wide: true, live: true, every: 10, needs: ['work/mining-status'],
      load: () => call('work/mining-status', { payout }),
      render: status => {
        if (big(status.limit) === 0n) return empty('No stake', 'You can mine without one.');
        const terms = status.authority;
        return [
          segments({ label: 'Mining stake', parts: [
            { name: 'Free', value: big(status.free), color: 'var(--c3)' },
            { name: 'Locked', value: big(status.locked), color: 'var(--c2)' },
            { name: 'Lost', value: big(status.lost), color: 'var(--c1)' },
          ] }),
          facts(
            kv('In this block', coin(status.bond), big(status.required) > 0n && [coin(status.required), ' needed']),
            status.return_height !== null && kv('Comes back', `Block ${count(status.return_height)}`, until(status.return_height, status.at.height)),
            kv('Can still be lost', coin(status.remaining_risk), undefined, 'The most a block that turns out wrong can cost.'),
            terms && [kv('Locked for', blocks(terms.bond_lock_blocks), undefined, 'After each block that uses it.'), kv('Key', id(terms.key_fingerprint, 'Key fingerprint'))]),
        ];
      },
    }),
    scope.panel({
      title: 'Stake keys',
      needs: ['work/mining-status', 'work/mining-exposure'],
      wide: true,
      live: true,
      // Both reads have to be about the same block.
      load: async () => (await call('work/mining-status', { payout })).at,
      render: at => paged({
        operation: 'work/mining-exposure', input: { payout, source: { at } },
        head: ['Stake', 'Added', 'Lost', 'Returned', 'State'],
        row: row => [id(row.grant), coin(row.limit), coin(row.lost), coin(row.returned),
          row.closed === null ? pill('Open', 'ok') : pill(row.pinned ? `Closed at block ${count(row.closed)}` : 'Closing', row.pinned ? 'off' : 'warn')],
        none: empty('No stake keys', 'You can mine without one.'),
      }),
    }),
  ];
}

const none = () => h('section', { class: 'card wide' }, h('div', { class: 'card-body' }, empty('You need an account first', 'Start mining to set one up.', h('a', { class: 'btn go small', href: '#/mining' }, 'Set up mining'))));

const VIEWS = {
  overview: ['Overview', scope => {
    const payout = node.miningPayout;
    return [machine(scope), payout && [miningPay(scope, payout, 'Earnings'), found(scope, payout)]];
  }],
  history: ['History', history], stake: ['Stake', stake],
};

export default (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const open = VIEWS[section] ? section : 'overview';
  return [sections('mining', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), h('div', { class: 'grid' }, VIEWS[open][1](scope))];
};
