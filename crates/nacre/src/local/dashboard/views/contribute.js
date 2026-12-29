import { built, call, collect, everything, propose, read, served, HEAD } from '/api.js';
import { bounties } from '/bounties.js';
import { bins, columns, limits, phase, segments, timeline, trace } from '/charts.js';
import { ask } from '/consent.js';
import { h, fill } from '/dom.js';
import { ATTEMPT, builds, outcomes, showEdit } from '/edits.js';
import { amount, blocks, compact, count, digits, money, size, until, words } from '/format.js';
import { STOP, closeGrant, fundGrant, humanSubmit, quote } from '/human.js';
import { manual } from '/manual.js';
import { view } from '/nbe.js';
import { editRewards } from '/payments.js';
import { big, budget, planOf, planView, scaled, value } from '/plan.js';
import { atRisk, safety } from '/risk.js';
import { follows, miner, minerSays, node, sample, startFollowing, stopNode } from '/state.js';
import { attempts, sources, training } from '/training.js';
import { openTx } from '/tx.js';
import { account, active, button, command, confirm, dialog, empty, explain, facts, finding, finished, form, id, jobRow, kindName, kv, lead, nameJob, outcome, paged, pages, pill, sections, start, stats, table, toast } from '/ui.js';
import { makeAccount } from '/views/wallet.js';

// ---- trials

function trials(scope) {
  return [
    scope.panel({
      title: 'Live trials',
      needs: ['chain/trials'],
      wide: true,
      live: true,
      load: async () => ({ rows: await collect('chain/trials', { source: HEAD }, 40), head: node.status.verified.height }),
      render: ({ rows, head }) => {
        if (!rows.length) return empty('No live trials', 'The first trial opens after the first block.');
        const open = rows.filter(trial => phase(trial, head).name === 'Enrolling');
        return [
          h('p', { class: 'caption' }, open.length
            ? `${open.length === 1 ? `The trial from block ${count(open[0].start)} takes edits now. It` : `${open.length} trials take edits now. The first one`} closes ${until(open[0].seal, head)}.`
            : `No trial takes edits right now. The next one opens ${until(rows.at(-1).start, head)}.`),
          timeline({ trials: rows, head }),
        ];
      },
    }),
    scope.panel({
      title: 'Follow one edit',
      needs: ['work/parent-status'],
      render: () => form({
        fields: [{ name: 'commit', label: 'Edit ID', kind: 'hash', example: '64 characters', hint: 'You get this ID when you register an edit.' }],
        yes: 'Show', tone: 'sec',
        submit: async ({ commit }) => showEdit(commit),
      }),
    }),
  ];
}

// ---- mining

const MODES = { idle: 'Idle', rowless: 'Blocks without improvements', full: 'Fully checked improvements', backed: 'Improvements backed by a stake' };

/** The account that mining, edits and votes on these screens are about. */
export function choosePayout({ label = 'Payout address', hint = 'Rewards of this miner go here.', yes = 'Show mining' } = {}) {
  const network = node.network;
  return form({
    network,
    fields: [{ name: 'payout', label, kind: 'account', example: 'Address or account ID', hint: `${hint} Kept for this browser tab only.` }],
    yes,
    submit: ({ payout }) => {
      node.setPayout(payout);
      dispatchEvent(new HashChangeEvent('hashchange'));
    },
  });
}

/** After every block the miner needs a moment for the next one. Only a long wait is a problem. */
let waiting = null;
function settled(status) {
  if (status.warning !== 'stale-template') waiting = null;
  else if (Date.now() - (waiting ??= Date.now()) < 60000) return { ...status, warning: '', next: true };
  return status;
}

/** Speeds this page saw, by payout address. */
const speeds = new Map();
function speed(payout, status) {
  const { state } = miner(status);
  if (state === 'off' || !speeds.has(payout)) speeds.set(payout, []);
  const seen = speeds.get(payout);
  // A waiting miner searches nothing.
  const now = state === 'waiting' ? 0 : status.hash_rate;
  if (state !== 'off' && now !== null && now !== undefined) sample(seen, { y: Number(now) });
  return seen;
}

/** Hashes per second, as people write them. */
export const rate = value => (value === null || value === undefined ? 'Measuring' : `${compact(value)} H/s`);

const RUN = (payout, grant) => `nacre mining run --payout ${payout}${grant ? ` --grant ${grant}` : ''}`;

// The page starts and stops the miner of a running node. The node keeps the
// choice in its protected mining file, so its next start mines the same way.
const START_MINING = 'work/mining-start';
const STOP_MINING = 'work/mining-stop';

const UNMINED = {
  'not-found': ['This node does not list that account.', 'Pick one of its accounts, or make one.'],
  'limit-exceeded': ['This computer has fewer cores for the node.', 'Choose fewer threads.'],
  busy: ['This node makes training blocks already.', 'A second producer would compete with it. Mine with nacre mining run instead.'],
  unavailable: ['This node cannot start a miner now.', 'It may be a light node or run a miner from the terminal.'],
  'permission-denied': ['The mining file of this computer mines without peers.', 'Only a private network may. Remove "isolated" from mining.json in the terminal, then start here again.'],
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

function control(scope) {
  const network = node.network;
  return scope.panel({
    title: 'Mining on this computer',
    needs: ['work/mining-setup', START_MINING, STOP_MINING, 'wallet/accounts'],
    wide: true,
    every: 5,
    // Stop needs no chain state. Only the start form lists the accounts, all of them.
    load: async () => {
      const setup = await call('work/mining-setup');
      const accounts = setup.available && !setup.running && !setup.start ? await everything('wallet/accounts') : [];
      return { setup, accounts };
    },
    render: ({ setup, accounts }, reload) => {
      const on = setup.running || setup.start;
      const [title, label, tone] = setup.running ? ['The miner runs', 'Running', 'ok'] : setup.start ? ['The miner starts', 'Starting', 'warn'] : ['The miner is off', 'Off', 'off'];
      const head = h('div', { class: 'line' },
        h('div', null, h('b', { class: 'big' }, title), setup.payout && on && h('small', null, 'Pays ', account(setup.payout, network), setup.threads && ` with ${count(setup.threads)} of ${count(setup.cores)} threads`)),
        pill(label, tone));
      // A miner from the terminal shows in the card below. This one would only say it is off.
      if (!setup.available) return h('p', { class: 'note' }, 'This node starts no miner from this page. It runs one from the terminal, or it makes training blocks itself.');
      const failed = setup.problem && !setup.running && h('div', { class: 'notice' }, h('div', null, h('b', null, 'The miner stopped.'),
        h('p', null, UNMINED[setup.problem]?.join(' ') ?? `The node answered ${words(setup.problem)}. Start it again, or look at the node log.`)));
      if (on) {
        const stop = () => order(STOP_MINING, {}, {
          title: 'Stop mining?', body: h('p', null, 'The node keeps running. It does not mine again after a restart until you start mining here.'),
          yes: 'Stop mining', tone: 'warn', done: () => { toast('Mining stops'); reload(); },
        });
        return [head, failed, h('div', { class: 'row' }, button('Stop mining', () => stop().catch(error => toast(error.message, 'bad')), { glyph: 'stop' })),
          h('p', { class: 'note' }, 'The node mines again after a restart until you stop it here.')];
      }
      const own = accounts.filter(item => !item.watch_only).concat(accounts.filter(item => item.watch_only));
      const make = button('Make an account', () => makeAccount(reload), { small: true, glyph: 'plus', tone: own.length ? 'ghost' : 'go' });
      if (!own.length) return [head, failed, empty('No account to pay', 'Mining rewards go to an account of this node. Make one first.', make)];
      const cores = Number(setup.cores);
      const chosen = own.find(item => item.account === (setup.payout ?? node.payout)) ?? own[0];
      return [
        head,
        failed,
        form({
          fields: [
            { name: 'payout', label: 'Payout account', value: chosen.account, options: own.map(item => [item.account, `${item.label || 'Account'} ${item.address.slice(0, 14)}…${item.watch_only ? ' (watched)' : ''}`]), hint: 'Mining rewards go here.' },
            { name: 'threads', label: 'Threads', kind: 'number', value: String(setup.threads ?? setup.default_threads), unit: `of ${count(cores)}`, hint: `Half the cores leave room for the rest of this computer. At most ${count(cores)}.` },
          ],
          yes: 'Start mining',
          submit: async ({ payout, threads }) => {
            const share = Number(threads);
            if (!Number.isInteger(share) || share < 1 || share > cores) throw new Error(`Threads: choose 1 to ${count(cores)}.`);
            await order(START_MINING, { payout, threads: share }, {
              title: 'Start mining?',
              body: [facts(kv('Pays', account(payout, network)), kv('Threads', `${count(share)} of ${count(cores)}`)),
                h('p', { class: 'note' }, 'The node mines now and again after each restart, until you stop it here.')],
              yes: 'Start mining', tone: 'go',
              done: () => { toast('Mining starts'); node.setPayout(payout); dispatchEvent(new HashChangeEvent('hashchange')); },
            });
          },
        }),
        h('div', { class: 'row' }, make),
      ];
    },
  });
}

function mine(scope) {
  const own = served(START_MINING) && control(scope);
  if (!node.payout) return [own, scope.panel({ title: 'Set up mining', render: () => choosePayout() })];
  const payout = node.payout;
  return [
    own,
    scope.panel({
      title: 'Miner',
      needs: ['work/mining-status'],
      wide: true,
      every: 5,
      live: true,
      tools: button('Change address', () => { node.setPayout(null); dispatchEvent(new HashChangeEvent('hashchange')); }, { small: true, tone: 'ghost' }),
      load: async () => {
        const status = settled(await call('work/mining-status', { payout }));
        // A miner this page starts is stopped on its card above, which also keeps it off after a restart.
        const paged = served(START_MINING) && await call('work/mining-setup').then(setup => setup.available, () => false);
        return { ...status, paged, speeds: speed(payout, status), start: follows(node.status).start && served('node/sync') };
      },
      render: (status, reload) => {
        const { state, problem, next, more } = miner(status);
        const [title, label, tone] = { on: ['Mining', status.next ? 'Preparing the next block' : MODES[status.mode], 'ok'], waiting: ['Waiting to mine', 'Waiting', 'warn'], off: ['Not mining', 'Off', 'off'] }[state];
        return [
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, title), h('small', null, 'Pays ', account(status.payout, node.network))), pill(label, tone)),
          problem && h('div', { class: 'notice' }, h('div', null, h('b', null, problem), h('p', null, next),
            more && h('div', { class: 'row' }, status.warning === 'not-following' && status.start ? startFollowing(reload) : h('a', { class: 'btn sec small', href: more[0] }, more[1])))),
          state !== 'off' && [
            stats(
              state === 'on' && lead(rate(status.hash_rate), 'Speed'),
              lead(count(status.blocks_won ?? 0), 'Blocks won', 'Since mining started'),
              lead(count(status.stale_work ?? 0), 'Tries that came too late', 'Another block was faster')),
            state === 'on' && status.speeds.length > 2 && trace({ label: 'Mining speed', unit: 'hashes per second', points: status.speeds, show: count })],
          stats(
            lead(count(status.at.height), 'Checked block'),
            lead(money(status.bond), 'Stake in this block', big(status.required) > 0n && `${amount(status.required)} needed`),
            lead(status.return_height === null ? 'None' : `Block ${count(status.return_height)}`, 'Stake returns', status.return_height !== null && until(status.return_height, status.at.height))),
          big(status.limit) > 0n ? staked(status) : h('p', { class: 'note' }, 'No stake. Every improvement in a mined block is checked in full.'),
          ((state === 'off' && !served(START_MINING)) || status.grant !== status.configured) && setup(status, payout),
          h('div', { class: 'row' },
            state !== 'off' && !status.paged && served('node/stop') && button('Stop mining', stopNode, { glyph: 'stop' }),
            // Only the main key can fund or close a stake, so both end in the terminal.
            status.grant ? button('Close this stake', () => closeGrant(payout, status.grant)) : button('Set up a stake', () => fundGrant(payout))),
          state !== 'off' && !status.paged && h('p', { class: 'note' }, 'The node and the miner are one program, so both stop together.'),
        ];
      },
    }),
    work(scope, payout),
    miningPay(scope, payout, 'Mining rewards'),
    scope.panel({
      title: 'Stake keys',
      needs: ['work/mining-status', 'work/mining-exposure'],
      wide: true,
      live: true,
      // Both reads have to be about the same block.
      load: async () => (await call('work/mining-status', { payout })).at,
      render: at => paged({
        operation: 'work/mining-exposure', input: { payout, source: { at } },
        head: ['Stake', 'Funded', 'Lost', 'Returned', 'At risk if blocks are undone', 'State'],
        row: row => [id(row.grant), money(row.limit), money(row.lost), money(row.returned), money(row.rollback_risk),
          row.closed === null ? pill('Open', 'ok') : pill(row.pinned ? `Closed at block ${count(row.closed)}` : 'Closing, not final yet', row.pinned ? 'off' : 'warn')],
        none: empty('No stake keys', 'Mining works without one. A stake lets this miner include larger improvements.'),
      }),
    }),
  ];
}

function staked(status) {
  const terms = status.authority;
  return [
    h('h3', null, 'Mining stake'),
    segments({ label: 'Mining stake', parts: [
      { name: 'Free', value: big(status.free), color: 'var(--c3)', text: money(status.free) },
      { name: 'Locked', value: big(status.locked), color: 'var(--c2)', text: money(status.locked) },
      { name: 'Lost', value: big(status.lost), color: 'var(--c1)', text: money(status.lost) },
    ] }),
    h('p', { class: 'note' }, `At most ${money(status.remaining_risk)} can still be lost if a mined block is proven wrong.`),
    terms && facts(
      kv('Key', id(terms.key_fingerprint, 'Key fingerprint'), 'The terminal shows the same fingerprint'),
      kv('Locked for', `${blocks(terms.bond_lock_blocks)}`, 'After each block that uses it'),
      kv('Rewards unlock after', blocks(terms.award_maturity)),
      kv('Setup cost', money(terms.setup_fee), `And a deposit of ${money(terms.storage_deposit)} that comes back`)),
  ];
}

/** Mining starts with the program itself. The page shows the file it needs and the command. */
function setup(status, payout) {
  const { grant } = status;
  return h('div', { class: 'host' },
    h('h3', null, miner(status).state === 'off' ? 'Start mining' : grant ? 'Use this stake' : 'Mine without a stake'),
    h('ol', { class: 'steps' },
      h('li', null, h('span', null, 'Save this as mining.json in the .nacre folder of your home directory, readable only by you.')),
      h('li', null, h('span', null, 'Stop the node.')),
      h('li', null, h('span', null, `Run the command. It runs the node and mines.${grant ? ' It asks for the password of the stake key.' : ''}`)),
      h('li', null, h('span', null, 'Open the dashboard again with nacre dashboard.'))),
    command(JSON.stringify({ version: 1, payout, ...(grant && { grant }) })),
    command(RUN(payout, grant)));
}

const JOB = {
  selected: ['In the chain', 'ok'], reversed: ['Undone', 'bad'], unmined: ['No block yet', 'off'], superseded: ['Too late', 'off'], abandoned: ['Dropped', 'off'],
};

/** What the miner worked on lately and what came of it. */
function work(scope, payout) {
  return scope.panel({
    title: 'Latest work',
    needs: ['work/mining-templates'],
    wide: true,
    live: true,
    every: 15,
    load: () => call('work/mining-templates', { payout }),
    render: ({ items, truncated, at }) => {
      if (!items.length) return empty('No work yet', 'Every block the miner tries to make shows up here.');
      const won = items.filter(item => item.state === 'selected');
      const undone = items.filter(item => item.state === 'reversed');
      const share = (item, state) => (state.includes(item.state) ? Number(item.producer_award) / 1e8 : 0);
      return [
        stats(
          lead(`${count(won.length)} of ${count(items.length)}`, 'Made it into the chain', truncated && 'Older work is not kept'),
          lead(money(won.reduce((sum, item) => sum + big(item.producer_award), 0n)), 'Reward from these'),
          undone.length > 0 && lead(money(undone.reduce((sum, item) => sum + big(item.forfeited_producer_award), 0n)), 'Lost to a chain switch', undone.some(item => item.forfeited_author_pool !== '0') && 'Authors lost their part too')),
        columns({
          label: 'Reward each block would pay', unit: 'NACRE', foot: 'Try', series: ['In the chain', 'Undone', 'Not won'], colors: ['var(--c3)', 'var(--c1)', 'var(--quiet)'],
          rows: items.map(item => ({ from: Number(item.job), to: Number(item.job), parts: [share(item, ['selected']), share(item, ['reversed']), share(item, ['unmined', 'superseded', 'abandoned'])], notes: [[`Block ${count(big(item.parent.height) + 1n)}`, '']] })),
          show: n => compact(+n.toFixed(4)),
        }),
        pages(items.toReversed(), item => h('div', { class: 'line' },
          h('div', null, h('b', null, `Block ${count(big(item.parent.height) + 1n)}`), h('small', null, `${MODES[item.mode] ?? words(item.mode)}, ${money(item.producer_award)}`)),
          pill(...(JOB[item.state] ?? [words(item.state), 'off'])),
          button('Details', () => openWork(item, at.height), { small: true, tone: 'ghost' }))),
      ];
    },
  });
}

function openWork(item, head) {
  const reward = big(item.producer_award);
  const [text, tone] = JOB[item.state] ?? [words(item.state), 'off'];
  dialog({
    title: `Work on block ${count(big(item.parent.height) + 1n)}`,
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, money(reward)), h('small', null, 'Paid to ', account(item.payout, node.network))), pill(text, tone)),
      segments({ label: 'Reward', parts: [
        { name: 'Block pay', value: big(item.block_pay), color: 'var(--c1)', text: money(item.block_pay) },
        { name: 'Producer share', value: big(item.cut), color: 'var(--c3)', text: money(item.cut) },
        { name: 'Tips', value: big(item.tips), color: 'var(--c2)', text: money(item.tips) },
      ] }),
      facts(
        kv('Kind', MODES[item.mode] ?? words(item.mode), item.warning && minerSays(item.warning)),
        item.mined && kv('Block', id(item.mined, 'Block ID')),
        kv('Reward unlocks', `Block ${count(item.award_unlock)}`, until(item.award_unlock, head)),
        item.gross !== '0' && kv('Improvement reward', money(item.gross), `${money(item.authors)} of it to the authors`),
        item.state === 'reversed' && kv('Lost', money(item.forfeited_producer_award), item.forfeited_author_pool !== '0' && `The authors lost ${money(item.forfeited_author_pool)}`),
        item.required !== '0' && kv('Stake used', money(item.bond), `${money(item.required)} needed for ${money(item.exposure)} at risk`),
        item.parent_free !== null && kv('Free stake', money(item.parent_free), item.post_tx_free !== null && `${money(item.post_tx_free)} after its transactions`),
        item.bond_return !== null && kv('Stake returns', `Block ${count(item.bond_return)}`, until(item.bond_return, head)),
        kv('Built on', id(item.parent.block_id, 'Block ID'), `Block ${count(item.parent.height)}`),
        item.grant && kv('Stake key', id(item.grant)),
        kv('Work ID', id(item.template))),
    ],
  });
}

/** Chart groups. Three colors stay apart for every reader, so tips share one. */
const PAY = [
  ['Block pay and tips', 'var(--c1)', ['block-pay', 'tips']],
  ['Producer share', 'var(--c3)', ['producer-cut']],
  ['Author reward', 'var(--c2)', ['author']],
];

/** Income by block in at most 24 groups. Every kind keeps its color. */
export function earnings(scope, owner, title, { keep = () => true, operation = 'wallet/earnings', none = 'Mined blocks and landed edits show up here.' } = {}) {
  return scope.panel({
    title,
    needs: [operation],
    wide: true,
    live: true,
    load: () => collect(operation, { account: owner }, 400),
    render: all => {
      const rows = all.filter(entry => keep(entry) && /^0+$/.test(entry.asset));
      if (!rows.length) return empty('Nothing yet', none);
      const seen = [...new Set(rows.map(entry => entry.kind))];
      const groups = PAY.filter(([, , kinds]) => kinds.some(kind => seen.includes(kind)));
      const rest = seen.filter(kind => !PAY.some(([, , kinds]) => kinds.includes(kind)));
      if (rest.length) groups.push([rest.length === 1 ? kindName(rest[0]) : 'Other', groups.length ? 'var(--quiet)' : 'var(--c2)', rest]);
      const sum = rows.reduce((total, entry) => total + BigInt(entry.amount), 0n);
      const head = big(node.status.head.height);
      const locked = rows.filter(entry => entry.unlock !== null && big(entry.unlock) > head).reduce((total, entry) => total + BigInt(entry.amount), 0n);
      return [
        stats(lead(money(sum), 'Earned in this list'), rows.some(entry => entry.unlock !== null) && lead(money(locked), 'Not spendable yet', 'Unlocks as blocks arrive')),
        columns({
          label: title, unit: 'NACRE', series: groups.map(([name]) => name), colors: groups.map(([, color]) => color),
          rows: bins(rows, entry => groups.findIndex(([, , kinds]) => kinds.includes(entry.kind)), groups.length, entry => BigInt(entry.amount)).map(bin => ({ ...bin, parts: bin.sums.map(units => Number(units) / 1e8) })),
          show: n => compact(+n.toFixed(4)),
        }),
      ];
    },
  });
}

export const miningPay = (scope, owner, title) => earnings(scope, owner, title, { keep: entry => ['block-pay', 'producer-cut', 'tips'].includes(entry.kind), none: 'The first mined block shows up here.' });

// ---- training

/** Runs of agents, newest first. Asking about one also moves it on. */
export async function agents() {
  if (!served('work/agent-status') || !served('jobs/list')) return [];
  const runs = (await collect('jobs/list', {}, 100)).filter(job => job.operation === 'work/agent-start');
  return Promise.all(runs.map(job => (active(job) ? call('work/agent-status', { job_id: job.job_id }).catch(() => job) : job)));
}

/** Edits are private. The node shows them for an account it holds a key for or trains for, and this asks once which one that is. */
const shows = owner => call('work/my-edits', { account: owner, limit: 1 }).then(() => true, error => error.code !== 'permission-denied');

const toTraining = () => h('div', { class: 'row' }, h('a', { class: 'btn sec small', href: '#/contribute/training' }, 'Open Training'));

async function train(scope) {
  const owner = node.payout;
  if (owner && served('work/my-edits') && !await shows(owner)) {
    return [
      scope.panel({
        title: 'Your edits',
        wide: true,
        render: () => [
          empty('No edits of yours yet', 'Edits show up here for the account this node trains for. Start a training machine, or choose the account that signs your edits.'),
          h('div', { class: 'row' }, h('a', { class: 'btn sec small', href: '#/contribute/training' }, 'Open Training'),
            button('Choose another account', () => { node.setPayout(null); dispatchEvent(new HashChangeEvent('hashchange')); }, { small: true, tone: 'ghost' }))],
      }),
      agentPanel(scope), builds(scope), maps(scope, 'Loss by area', 'work/loss-map'), maps(scope, 'Behavior checks', 'work/behavior-map'), byHand(scope),
    ];
  }
  return [
    agentPanel(scope),
    owner ? scope.panel({
      title: 'Your edits',
      needs: ['work/my-edits'],
      wide: true,
      render: () => paged({
        scope, operation: 'work/my-edits', input: { account: owner }, head: ['Edit', 'State', 'Block', 'Fee burned', ''],
        row: entry => [id(entry.id, 'Edit ID'), pill(...(ATTEMPT[entry.kind] ?? [words(entry.kind), 'off'])), count(entry.at.height), money(entry.amount), button('Details', () => showEdit(entry.id), { small: true, tone: 'ghost' })],
        none: empty('No edits yet', 'Start an agent, or register an edit from the terminal.'),
      }),
    }) : served('work/my-edits') ? scope.panel({ title: 'Your edits', render: () => choosePayout({ label: 'Author account', hint: 'The account your edits are signed for.', yes: 'Show edits' }) }) : (scope.has('Your edits', 'work/my-edits'), null),
    owner && outcomes(scope, owner),
    builds(scope),
    owner && (built('wallet/safety') ? editRewards(scope, owner) : earnings(scope, owner, 'Author rewards', { keep: entry => entry.kind === 'author', none: 'Edits that land show up here.' })),
    owner && atRisk(scope, owner),
    maps(scope, 'Loss by area', 'work/loss-map'),
    maps(scope, 'Behavior checks', 'work/behavior-map'),
    byHand(scope),
  ];
}

function agentPanel(scope) {
  return scope.panel({
    title: 'Agent runs',
    needs: ['work/agent-start', 'work/agent-stop', 'work/agent-status', 'work/agent-profiles', 'node/principal', 'jobs/list'],
    wide: true,
    every: 6,
    load: async () => {
      const [runs, who, profiles] = await Promise.all([agents(), call('node/principal'), everything('work/agent-profiles')]);
      const left = who.work_approval && { requests: who.work_approval.requests_remaining, device: who.work_approval.device_millis_remaining, expiry: who.work_approval.expiry, over: big(who.work_approval.expiry) <= big(who.work_approval.height) };
      // Without the height, which changes with every block and would draw the form again under someone's hands.
      return { runs: runs.slice(0, 8), who: { principal: who.principal, account: who.work_account, left }, profiles, models: node.status.training_profiles ?? [] };
    },
    render: ({ runs, who, profiles, models }, reload) => [
      approval(who),
      runs.map(job => jobRow(job, reload)),
      who.left && (profiles.length ? [runs.length > 0 && h('h3', null, 'Start another'), agentForm(who, profiles, reload)]
        : empty('No profile is approved for you', `The operator lists the profiles ${who.principal} may use in training/profiles.json.`)),
      models.length > 0 && h('p', { class: 'note' }, `Models approved for the contributor agent on this node: ${models.join(', ')}.`),
    ],
  });
}

const time = ms => (big(ms) < 1000n ? `${count(ms)} ms` : big(ms) < 120000n ? `${count((big(ms) + 500n) / 1000n)} s` : `${count((big(ms) + 30000n) / 60000n)} min`);

/** What is left of the training approval of this page. */
function approval({ principal, left }) {
  if (!left) return [empty('No agent runs are set up', `A training machine needs none of this. To run your own agent here, add ${principal} to training/policy.json.`), toTraining()];
  return stats(
    lead(count(left.requests), 'Requests left', `Approved for ${principal}`),
    lead(time(left.device), 'Device time left'),
    lead(left.over ? 'Ended' : `Block ${count(left.expiry)}`, 'Approval ends'));
}

/** What one run of a profile may use. */
const allowance = profile => [
  `Up to ${time(profile.elapsed_ms)} for each run`, `${count(profile.jobs)} at a time`,
  `${count(profile.processes)} ${profile.processes === '1' ? 'process' : 'processes'} on ${count(profile.cpu_slots)} ${profile.cpu_slots === '1' ? 'core' : 'cores'}`, `${size(profile.rss)} memory`, `${size(profile.scratch)} disk`,
].join(', ');

function agentForm({ principal, account: owner, left }, profiles, done) {
  const limit = h('p', { class: 'note' });
  const show = () => { limit.textContent = `${allowance(profiles[Number(box.inputs.profile.value)])}.`; };
  const box = form({
    network: node.network,
    chain: true,
    fields: [
      { name: 'profile', label: 'Profile', half: true, options: profiles.map(({ label }, i) => [String(i), label === 'inert' ? 'inert, only tests the approval' : label]) },
      { name: 'window', label: 'Can start within', kind: 'number', half: true, value: '144', unit: 'blocks', hint: `About ${blocks(144).split('about ')[1]}.` },
    ],
    extra: limit,
    yes: 'Review',
    submit: async values => {
      // The block a run starts from and the end of its budget come from one reading of the chain.
      const at = await call('chain/head');
      const window = big(values.window);
      if (window === 0n) throw new Error('Can start within: use at least one block.');
      const agent = {
        source: { at }, profile: profiles[Number(values.profile)].label, signals: 0,
        // The approval limits how many runs there are. The page adds no limit of its own.
        budget: { account: owner, key_id: 0, fee_cap: '0', spend_cap: '0', expiry: String(big(at.height) + window), requests: 0xffffffff },
      };
      await ask({
        operation: 'work/agent-start', input: { agent }, title: 'Start this run?', yes: 'Start run', network: node.network, free: true,
        terms: sent => ({
          rows: [
            kv('Profile', sent.agent.profile, limit.textContent), kv('Runs for', principal, `${count(left.requests)} requests left`),
            kv('Starts from', `Block ${count(sent.agent.source.at.height)}`), kv('Can start until', `Block ${count(big(sent.agent.budget.expiry) - 1n)}`),
            kv('Can spend', 'Nothing', 'It has no money and no network')],
          note: 'It runs apart from the rest of this computer, in its own folder. It uses one run of your approval and its whole device time, even if it is stopped early.',
        }),
        run: ({ job_id: job }) => { nameJob({ job_id: job }, `Agent run of ${agent.profile}`); toast('Agent run started'); done(); },
      });
    },
  });
  box.inputs.profile.addEventListener('change', show);
  show();
  return box;
}

function maps(scope, title, operation) {
  return scope.panel({
    title,
    needs: [operation],
    load: () => collect(operation, { source: HEAD }, 100),
    render: rows => (rows.length ? columns({
      label: title, unit: rows[0].unit, foot: 'Area', series: [title],
      rows: rows.map((row, i) => ({ from: i, to: i, parts: [Math.max(0, Number(row.value))], notes: [[row.name, '']] })),
    }) : empty('No measurements', 'They appear once the node has scored this model.')),
  });
}

/** The manual path has one shape for agents and people. */
function byHand(scope) {
  const steps = [
    ['Prepare', 'work/commit-prepare', '--payload REFERENCE'], ['Register', 'work/commit', '--commit REFERENCE --budget JSON'],
    ['Test', 'work/check-trial', '--opening REFERENCE --source head'], ['Publish', 'work/reveal', '--opening REFERENCE --payload REFERENCE --budget JSON'],
  ];
  if (!scope.has('Submit an edit yourself', ...steps.map(([, operation]) => operation))) return null;
  return scope.panel({
    title: 'Submit an edit yourself',
    render: () => [h('p', null, 'Run these in the terminal or let your agent call them. Each step prints the reference the next one needs.'),
      h('ol', { class: 'steps' }, steps.map(([name, operation, rest]) => h('li', null, h('b', null, name), h('code', null, `nacre ${operation.replace('/', ' ')} ${rest}`)))),
      h('p', { class: 'note' }, 'Register before the trial closes. Publish after the exam draw and before the edit lands, or its fee is lost.')],
  });
}

// ---- checking

function check(scope) {
  return [
    scope.panel({
      title: 'Block checks',
      needs: ['compute/budget'],
      wide: true,
      live: true,
      load: async () => ({ metrics: await budget(), status: node.status }),
      render: ({ metrics, status }) => {
        const pairs = value(metrics, 'checks.pairs');
        const rows = value(metrics, 'checks.rows');
        const names = { 'short-loss': 'Short texts', 'long-loss': 'Long texts', graded: 'Graded answers', generation: 'Written answers' };
        const classes = Object.keys(names).map(kind => [names[kind], value(metrics, `checks.sampled.${kind}`), value(metrics, `checks.quotas.${kind}`)]).filter(([, , quota]) => quota);
        return [
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, status.check === 'all' ? 'Checks every item' : 'Checks a sample'), h('small', null, status.check === 'all' ? 'Nothing in a block is taken on trust.' : 'A few random comparisons in every block. To check every item, start a new data directory with --check all.')), pill('On', 'ok')),
          stats(
            lead(count(status.lag), 'Blocks left to check'),
            lead(pairs === null ? 'None in this block' : count(pairs), 'Comparisons checked'),
            lead(rows === null ? 'None in this block' : count(rows), 'Items checked')),
          classes.length > 0 && limits({ label: 'Items checked per comparison', show: n => compact(n), rows: classes.map(([name, used, limit]) => ({ name, used: used ?? 0n, limit })) }),
        ];
      },
    }),
    scope.panel({
      title: 'Check a block again',
      needs: ['verify/block'],
      render: () => form({
        fields: [
          { name: 'height', label: 'Block', kind: 'number', half: true, value: node.status.head.height },
          { name: 'check', label: 'How much', half: true, options: [['sample', 'A sample'], ['all', 'Every item']] },
        ],
        yes: 'Check block',
        submit: ({ height, check: mode }) => start('verify/block', { source: { height }, check: mode }, `Check of block ${count(height)}`),
      }),
    }),
    scope.panel({
      title: 'Check an edit',
      needs: ['verify/edit'],
      render: () => form({
        fields: [{ name: 'commit', label: 'Edit ID', kind: 'hash', example: '64 characters' }], yes: 'Check edit', tone: 'sec',
        submit: ({ commit }) => start('verify/edit', { commit, source: HEAD }, 'Edit check'),
      }),
    }),
    hardware(scope),
    disputes(scope),
  ];
}

/** Speed of each scorer. A measured one keeps its result until the key changes. */
function hardware(scope) {
  return scope.panel({
    title: 'Scoring hardware',
    needs: ['compute/scorer-backends', 'compute/benchmark', 'compute/budget'],
    every: 20,
    load: async () => ({ list: await collect('compute/scorer-backends', {}, 20), metrics: await budget() }),
    render: ({ list, metrics }) => {
      const speeds = list.map(backend => [backend, value(metrics, `scorer.${backend}.throughput`)]);
      const best = speeds.reduce((high, [, speed]) => (speed > high ? speed : high), 0n);
      return speeds.map(([backend, speed]) => h('div', { class: 'line' },
        h('div', null, h('b', null, DEVICES[backend] ?? backend), h('small', null, speed ? `${count(speed)} tokens per second` : 'Not measured yet'),
          speed && h('div', { class: 'track' }, h('i', { style: { width: `${Number((speed * 100n) / best)}%` } }))),
        button('Measure', () => start('compute/benchmark', { source: HEAD, backend }, `Speed of ${DEVICES[backend] ?? backend}`), { small: true })));
    },
  });
}

const DEVICES = { cpu: 'CPU', metal: 'Apple graphics (Metal)', cuda: 'NVIDIA graphics (CUDA)' };

function disputes(scope) {
  return scope.panel({
    title: 'Report a wrong score',
    needs: ['chain/item-proof', 'verify/dispute', 'chain/relay-dispute', 'jobs/status', 'jobs/read'],
    render: () => form({
      fields: [
        { name: 'height', label: 'Block', kind: 'number' },
        { name: 'comparison', label: 'Comparison', kind: 'number', half: true, value: '0', hint: 'Counted from 0.' },
        { name: 'position', label: 'Item', kind: 'number', half: true, value: '0', hint: 'Counted from 0.' },
      ],
      yes: 'Score it again', tone: 'sec',
      submit: async ({ height, comparison, position }) => judge(await call('chain/item-proof', { at: await collectAt(height), comparison, position }), scope,
        [kv('Block', count(height)), kv('Comparison and item', `${count(comparison)}, ${count(position)}`)]),
    }),
  });
}

/** Score the item of a proof again on this node. Only a proven mistake can be sent on. */
export async function judge(proof, scope, rows = []) {
  const state = h('div', { class: 'host', 'aria-live': 'polite' }, h('p', { class: 'note' }, 'This node scores the item again. That can take some minutes.'), h('div', { class: 'skeleton short' }));
  const send = button('Send to the network', async () => {
    send.disabled = true;
    const { id: sent } = await outcome(await finished(await start('chain/relay-dispute', { proof }, 'Score report'), scope), true);
    send.remove();
    fill(state, finding(true, 'The report is on the network', 'Other nodes check the proof themselves.'), facts(kv('Report ID', id(sent, 'Report ID'))),
      h('p', { class: 'note' }, 'A reward needs a filing signed with your main key. Your agent or the terminal prepares it with nacre chain dispute.'));
  }, { tone: 'go', chain: true });
  send.hidden = true;
  const box = dialog({ title: 'Score check', body: [facts(rows, kv('Proof', id(proof.id, 'Proof ID'), size(proof.bytes))), state], actions: [button('Close', () => box.close(), { tone: 'ghost' }), send] });
  try {
    const { valid } = await outcome(await finished(await start('verify/dispute', { proof }, 'Score check'), scope), true);
    send.hidden = !valid;
    fill(state, valid ? [finding(false, 'The score in the block is wrong', 'This node got another result.'), h('p', { class: 'note' }, 'Sending the proof is free. Everyone can see it.')]
      : finding(true, 'The score is right', 'This node got the same result. There is nothing to report.'));
  } catch (error) {
    fill(state, h('p', { class: 'form-error' }, error.message));
  }
}

async function collectAt(height) {
  const page = await call('chain/blocks', { source: { height }, limit: 1 });
  if (!page.items.length) throw new Error('This block is not on the chain.');
  return page.items[0];
}

// ---- capacity

const AXES = [['score', 'Scoring work', 'raw-work'], ['data', 'Edit data', 'bytes'], ['positions', 'Text length', 'positions'], ['registration', 'Registrations', 'registrations']];

function capacity(scope) {
  return scope.panel({
    title: 'Block limits',
    needs: ['compute/budget'],
    wide: true,
    live: true,
    load: budget,
    render: metrics => {
      const show = (n, unit) => (unit === 'bytes' ? size(n) : compact(n));
      const rows = AXES.map(([axis, name, unit]) => ({ name, unit, used: value(metrics, `delivery.${axis}`) ?? 0n, limit: scaled(metrics, `capacity.landing.${axis}`) ?? 0n })).filter(row => row.limit > 0n);
      const memory = value(metrics, 'process.startup.peak-rss');
      const work = value(metrics, 'process.startup.held-work-memory');
      const next = value(metrics, 'capacity.next-update');
      return [
        h('p', { class: 'caption' }, 'Used by the newest block, out of its limit'),
        limits({ label: 'Block limits', rows, show }),
        coming(metrics, show),
        stats(
          lead(count(value(metrics, 'block.slots') ?? 0n), 'Edit slots'),
          lead(next === null ? 'Not set' : `Block ${count(next)}`, 'Limits change', next !== null && until(next, node.status.head.height)),
          lead(memory === null ? 'Not measured' : size(memory), 'Memory at start', work !== null && `${size(work)} for block work`)),
      ];
    },
  });
}

/** The limits after the next change, once the node knows them. */
function coming(metrics, show) {
  const rows = AXES.map(([axis, name, unit]) => [name, scaled(metrics, `capacity.landing.${axis}`), scaled(metrics, `capacity.next.${axis}`), unit]).filter(([, now, then]) => now && then && now !== then);
  if (!rows.length) return null;
  return table(['Limit', 'Now', 'After the next change'], rows.map(([name, now, then, unit]) => [name, show(now, unit), show(then, unit)]));
}

// ---- exams

const EXAM = {
  signed: ['Signed, not sent', 'off'], 'seal-queued': ['Waiting for a block', 'off'], 'seal-expired': ['Expired before a block took it', 'warn'], 'seal-reverted': ['Seal refused', 'bad'],
  sealed: ['Sealed', 'ok'], assigned: ['Assigned to a trial', 'ok'], 'return-scheduled': ['Opened, deposit on its way back', 'ok'], returned: ['Deposit returned', 'ok'],
  'opening-reverted': ['Opening failed', 'bad'], 'mismatch-burn': ['Opened text did not match, deposit burned', 'bad'], forfeited: ['Not opened in time, deposit burned', 'bad'],
  reorganized: ['The chain switched. Check it again', 'warn'],
};

/** What happens to the deposit of a post, in one sentence. */
function disposition({ state, deposit, forfeit, return: back, opening: tried }) {
  const units = deposit === null ? 'The deposit' : money(deposit);
  return {
    signed: 'It was signed and never sent, or no block took it yet.', 'seal-queued': 'It goes on the chain with the next block that takes it.', 'seal-expired': 'No block took it in time. Nothing was charged.',
    reorganized: 'The chain switched after it was sealed. Look again after the next block.', 'seal-reverted': 'The chain refused the seal. Only the fee was paid.',
    'return-scheduled': back && `${units} comes back at block ${count(back)}.`, returned: `${units} came back.`,
    'mismatch-burn': `The answer did not match its seal. ${units} was burned.`, forfeited: `It was not opened in time. ${units} was burned.`,
    'opening-reverted': forfeit && `The opening in block ${count(tried?.height ?? 0)} failed. The post still waits. ${units} is burned at block ${count(forfeit)} unless an opening works before that.`,
  }[state] || (forfeit ? `${units} is burned at block ${count(forfeit)} unless you open it in time.` : '');
}

/** Opening publishes the question for good, so a person does it in the terminal. The command is good for the next block only while the window is open. */
async function opening({ id: seal, first_open: first, last_open: last, at }) {
  const next = big(at.height) + 1n;
  if (next > big(last)) return h('p', { class: 'note' }, 'The time to open it is over.');
  if (next < big(first)) return h('p', { class: 'note' }, `The command to open it shows here from block ${count(big(first) - 1n)} on.`);
  const owner = node.payout;
  return [
    h('h3', null, 'Open it now'),
    h('ol', { class: 'steps' }, h('li', null, h('span', null, STOP)), h('li', null, h('span', null, 'Run it. It shows the whole question and asks twice.'))),
    command(`nacre exam open-seal --seal ${seal} --submit ${owner ? quote(JSON.stringify(await humanSubmit(owner, { window: big(last) - big(at.height) }))) : 'JSON'} --disclose true`),
    h('p', { class: 'note' }, `Opening publishes the question, its answer and your rights to it for good. ${owner ? 'The account in the command has to be the one that sealed it.' : 'Choose the account that sealed it under Edits or Mine, and this command is filled in.'}`)];
}

/** What became of a trial, from the lists of live trials around its landing block. */
async function fate({ at, deadline: { start, last } }, live) {
  if (big(start) > big(at.height)) return ['Takes edits with the next block', 'ok'];
  const has = (list, block) => list.some(trial => trial.start === block);
  if (has(live, start)) return ['Live', 'ok'];
  if (big(last) > big(at.height)) return ['Cancelled', 'off'];
  const [before, after] = await Promise.all([big(last) - 1n, last].map(height => collect('chain/trials', { source: { height: String(height) } }, 40)));
  if (!has(before, start)) return ['Cancelled', 'off'];
  return has(after, last) ? ['Finished', 'ok'] : ['Ended by a rule change', 'warn'];
}

/** The exam of one trial. Without a choice it follows the next one to land. */
function exam(scope) {
  let chosen = null;
  const input = h('input', { id: 'exam-at', type: 'text', inputmode: 'numeric', placeholder: 'Next', autocomplete: 'off' });
  const panel = scope.panel({
    title: 'Exam of a trial',
    needs: ['exam/plan', 'chain/trials'],
    wide: true,
    live: true,
    tools: h('form', { class: 'jump', onsubmit: event => {
      event.preventDefault();
      const height = input.value.trim() && digits(input.value, 19);
      if (height === null) toast('Use a block number.', 'bad');
      else { chosen = height || null; panel.reload(); }
    } }, button('Next to start', () => { input.value = ''; chosen = 'next'; return panel.reload(); }, { small: true, tone: 'ghost' }),
    h('label', { for: 'exam-at' }, 'Trial from block'), input, button('Go', null, { small: true, type: 'submit' })),
    load: async () => {
      const source = { at: node.status.verified };
      const live = await collect('chain/trials', { source }, 40);
      const start = chosen === 'next' ? big(source.at.height) + 1n : chosen ?? live[0]?.start;
      if (start === undefined) return null;
      const found = await planOf(source, start);
      return { ...found, state: await fate(found.plan, live).catch(() => ['State not known', 'off']) };
    },
    render: found => {
      if (!found) return empty('No live trials', 'The plan appears with the next trial.');
      const { plan, state } = found;
      const { deadline, at } = plan;
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, `Trial from block ${count(deadline.start)}`), h('small', null, `Lands at block ${count(deadline.last)}, ${until(deadline.last, at.height)}`)), pill(...state)),
        big(deadline.last) > big(at.height) && state[0] !== 'Cancelled' && timeline({ trials: [deadline], head: at.height, row: 26 }),
        served('exam/view') && big(deadline.draw_height) <= big(at.height) && h('div', { class: 'row' }, button('Show posted questions', () => openView(plan))),
        planView(found),
      ];
    },
  });
  return panel;
}

/** The closed question list of a trial: the pool it starts from and the posts it took in. */
async function openView({ at, deadline }) {
  const reference = await call('exam/view', { source: { at }, draw_height: deadline.draw_height });
  const found = view(await read(reference.id, 0, Number(reference.bytes)));
  dialog({
    title: 'Posted questions',
    className: 'big',
    body: [
      facts(kv('Trial from', `Block ${count(deadline.start)}`), kv('List', id(reference.id, 'List ID'), `${count(reference.bytes)} bytes`), found && kv('Added to pool', id(found.base))),
      found ? pages(found.posts, (post, i) => h('div', { class: 'line' }, h('div', null, h('b', null, `Post ${count(i + 1)}`), h('small', null, 'Opened by ', id(post, 'Transaction ID'))),
        served('chain/tx') && button('Details', () => openTx(post), { small: true, tone: 'ghost' })), empty('No posted questions', 'This trial used the task pool only.'))
        : empty('Unknown format', 'This page cannot read the list. Update the node.'),
    ],
  });
}

const WAITS = ['sealed', 'assigned', 'opening-reverted'];

/** When a post has to be opened. The deposit is lost after that, so the time stands in the list. */
function turn({ state, first_open: first, last_open: last, at }) {
  if (!WAITS.includes(state)) return 'Nothing to do';
  if (first === null) return 'After its trial starts';
  const next = big(at.height) + 1n;
  if (next > big(last)) return 'Too late';
  return next >= big(first) ? h('b', null, `Now, until block ${count(last)}`) : [`From block ${count(first)}`, h('small', null, until(first, at.height))];
}

async function showPost(post) {
  const state = await call('exam/post-status', { id: post });
  const head = state.at.height;
  const [text, tone] = EXAM[state.state] ?? [words(state.state), 'off'];
  const at = (name, height, note) => height !== null && kv(name, `Block ${count(height)}`, note ?? until(height, head));
  const waits = WAITS.includes(state.state);
  dialog({ title: 'Exam post', className: 'big', body: [
    h('div', { class: 'line' }, id(state.id, 'Post ID'), pill(text, tone)),
    h('p', null, disposition(state)),
    facts(
      state.deposit !== null && kv('Deposit', money(state.deposit)),
      state.seal && kv('Sealed in', `Block ${count(state.seal.height)}`, id(state.seal.block_id, 'Block ID')),
      state.assigned !== null && kv('For the trial from', `Block ${count(state.assigned)}`),
      at('Can be opened from', state.first_open), at('Must be open by', state.last_open),
      state.opening && kv(state.state === 'opening-reverted' ? 'Last try to open it' : 'Opened in', `Block ${count(state.opening.height)}`, id(state.opening.block_id, 'Block ID')),
      waits && at('Deposit is lost at', state.forfeit), at('Deposit comes back at', state.return, waits ? 'If it is opened in time' : undefined),
      state.seal_attempts !== null && kv('Seal attempts in its block', count(state.seal_attempts))),
    waits && state.first_open !== null && await opening(state),
  ] });
}

function exams(scope) {
  return [
    exam(scope),
    scope.panel({
      title: 'Your exam posts',
      needs: ['exam/posts', 'exam/post-status'],
      wide: true,
      render: () => paged({
        scope, operation: 'exam/posts', head: ['Post', 'State', 'Open it', 'Deposit', ''],
        row: post => [id(post.id, 'Post ID'), pill(...(EXAM[post.state] ?? [words(post.state), 'off'])), turn(post), post.deposit === null ? 'None yet' : money(post.deposit),
          button('Details', () => showPost(post.id), { small: true, tone: 'ghost' })],
        none: empty('No posts yet', 'A question you seal shows up here with its dates, on the node that sealed it.'),
      }),
    }),
    scope.panel({
      title: 'Post an exam question',
      render: () => [
        h('p', null, 'Sealing and opening need your main key. The question stays on this computer until you open it.'),
        h('ol', { class: 'steps' }, [['Prepare', 'nacre exam prepare --candidate ID'], ['Seal', 'nacre exam post --submit JSON --action ACTION --disclose true'], ['Open', 'nacre exam open-seal --seal ID --submit JSON --disclose true']]
          .map(([name, text]) => h('li', null, h('b', null, name), h('code', null, text)))),
        h('p', { class: 'note' }, 'Opening publishes the question, its answer and your rights to it for good. Miss the window and the deposit is burned.'),
      ],
    }),
  ];
}

const VIEWS = { trials: ['Trials', trials], mine: ['Mine', mine], training: ['Training', training], attempts: ['Attempts', attempts], sources: ['Data sources', sources], train: ['Edits', train], check: ['Check', check], safety: ['Safety', safety], capacity: ['Capacity', capacity], exams: ['Exams', exams], bounties: ['Bounties', bounties] };

/** Where the manual speaks about a section. The others start at its top. */
export const HELP = {
  mine: 'runs the node and mines', training: 'Under Contribute, Training', attempts: 'Under Contribute, Training', sources: 'An agent may propose a data source',
  train: 'An agent run needs an entry', check: 'To check a proof', exams: 'lists the exam posts', bounties: 'Under Contribute, Bounties',
};

export default async (scope, section) => {
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  const open = VIEWS[section] ? section : 'trials';
  const body = h('div', { class: 'grid' });
  fill(body, await VIEWS[open][1](scope));
  return [h('div', { class: 'bar' }, sections('contribute', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), manual('Dashboard', 'Manual', { at: HELP[open], tone: 'ghost' })), body];
};
