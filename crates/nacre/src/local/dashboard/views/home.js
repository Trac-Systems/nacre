import { call, served, HEAD } from '/api.js';
import { fork, strip, timeline, trace } from '/charts.js';
import { h, fill, icon } from '/dom.js';
import { amount, clock, compact, count, money, size, until } from '/format.js';
import { quote } from '/human.js';
import { manual } from '/manual.js';
import { CONFLICT, chosenSplit, follows, miner, node, standstill, stopNode, trust, upgrade, warnings } from '/state.js';
import { trainer } from '/training.js';
import { active, button, command, empty, facts, id, jobRow, kv, lead, notice, pill, stats, table } from '/ui.js';
import { agents, rate } from '/views/contribute.js';

const KINDS = { full: 'Full node', archive: 'Archive node', serving: 'Serving node', light: 'Light node', sampler: 'Sampler' };
const CHECKS = { sample: 'Checks a sample of every block', all: 'Checks every item of every block', none: 'Trusts another node for checks', paths: 'Checks sampled paths' };

function hero(scope) {
  const box = h('section', { class: 'hero' });
  let shown;
  node.watch(scope, ({ status, error }) => {
    const next = JSON.stringify([status, error?.code]);
    if (next === shown) return;
    shown = next;
    if (!status) {
      fill(box, empty('No status yet', error ? error.message : 'Waiting for the node to answer.'));
      return;
    }
    const rules = upgrade(status);
    if (status.finality_conflict || rules?.state === 'stopped') {
      fill(box, status.finality_conflict ? stopped(status) : readOnly(status, rules));
      return;
    }
    const behind = BigInt(status.lag);
    const problems = warnings(status.warning);
    fill(box,
      h('div', { class: 'hero-top' },
        h('div', null,
          h('h2', null, behind > 0n ? `Checking ${count(behind)} more ${behind === 1n ? 'block' : 'blocks'}` : `Up to date at block ${count(status.head.height)}`),
          h('p', null, `${KINDS[status.kind] ?? status.kind}. ${CHECKS[status.check] ?? status.check}.`)),
        served('node/stop') && button('Stop node', stopNode, { glyph: 'stop' })),
      rules && accepted(rules, status),
      ownBranch(status),
      problems.map(({ title, next: step }) => notice(title, step)),
      strip({ finalized: status.finalized.height, verified: status.verified.height, head: status.head.height }),
      stats(
        lead(count(status.head.height), 'Block height'),
        lead(count(status.improvements), 'Improvements accepted'),
        lead(count(BigInt(status.verified.height) - BigInt(status.finalized.height)), 'Blocks not final yet'),
        lead(status.verified_work === null ? 'Not checked' : compact(status.verified_work), 'Work checked', status.verified_work !== status.claimed_work && `${compact(status.claimed_work)} claimed`),
        lead(status.work.prepared ? 'Ready' : 'Preparing', 'Block work check', status.work.key_height !== null && `Key from block ${count(status.work.key_height)}`)));
  });
  return box;
}

/** The full ID of the branch this node chose. It stays next to every other notice. */
function ownBranch(status) {
  const split = chosenSplit(status);
  return split && notice('This node is on its own branch', ['It refused an upgrade the others took. Branch ID: ', h('code', { class: 'full' }, split)]);
}

/** The terminal chooses between two histories, on the stopped node. */
const RECOVER = 'node/finality-recover';
const choose = (title, text, tip) => [h('h3', null, title), h('p', null, text), command(`nacre ${RECOVER.replace('/', ' ')} --history ${quote(JSON.stringify(tip))}`)];

const point = ({ height, block_id: block }) => [`Block ${count(height)}`, id(block, 'Block ID')];

/** Two final histories disagree. The page shows both and the command for each. A person at the node makes the choice. */
function stopped(status) {
  const rules = upgrade(status);
  const { kind, selected, alternative, common_ancestor: shared, fault } = status.finality_conflict;
  const wrong = kind === 'proven-error';
  const undone = BigInt(selected.height) - BigInt(shared.height);
  const back = `This node undoes its last ${count(undone)} ${undone === 1n ? 'block' : 'blocks'} for good, with their payments, edits and rewards.`;
  return [
    h('div', { class: 'hero-top' },
      h('div', null,
        h('h2', null, `Stopped at block ${count(selected.height)}`),
        h('p', null, wrong ? 'A block this node had recorded as final is proven wrong.' : 'Another checked history has more work, and it leaves out a block this node had recorded as final.')),
      served('node/stop') && button('Stop node', stopNode, { glyph: 'stop' })),
    fork({ shared: shared.height, ours: selected.height, theirs: alternative.height, pin: status.finalized.height, fault: fault?.height }),
    table(['', 'Block', 'ID'], [
      ['This node', ...point(selected)],
      [wrong ? 'Last block before the error' : 'The other history', ...point(alternative)],
      fault && ['Proven wrong', ...point(fault)],
      shared.block_id !== alternative.block_id && ['Last block they share', ...point(shared)],
      ['Recorded as final', ...point(status.finalized)],
    ].filter(Boolean)),
    h('div', { class: 'notice bad' }, icon('alert'), h('div', null, h('b', null, 'Someone has to choose a history on this computer'),
      h('p', null, `${wrong ? 'The node does not go back by itself, and this page cannot do it.' : 'The node follows neither one by itself, and this page cannot choose.'} Payments, mining and training stay off until then.`))),
    h('ol', { class: 'steps' },
      h('li', null, h('span', null, wrong ? 'Compare the block IDs with people who run their own node.' : 'Compare both block IDs with people who run their own node.')),
      h('li', null, h('span', null, wrong ? 'Copy the command below.' : 'Copy the command of the history you trust.', ' Then stop this node. Keep its data directory as it is.')),
      h('li', null, h('span', null, 'Run the command. The terminal shows what it changes and asks for the full block ID.')),
      h('li', null, h('span', null, 'Start the node again. It follows only that history from then on.'))),
    wrong ? choose('Go back to the last block before the error', back, alternative) : [
      choose('Keep the history of this node', 'The other history is left out for good, however long it gets.', selected),
      choose('Go over to the other history', back, alternative)],
    rules && accepted(rules, status),
    ownBranch(status),
    warnings(status.warning).filter(({ title }) => title !== CONFLICT).map(({ title, next: step }) => notice(title, step)),
  ];
}

const details = () => h('a', { class: 'btn sec small', href: '#/settings/upgrades' }, 'See the upgrade');

/** An upgrade the network accepted. One that stopped the node has a view of its own, unless a conflict takes it. */
function accepted({ state, at, missing }, { head }) {
  const [title, text, tone] = {
    coming: ['New network rules are accepted', `They apply from block ${count(at)}, ${until(at, head.height)}. This version knows them. There is nothing to do.`, 'info'],
    lacking: [`This version does not know the rules from block ${count(at)}`, `That is ${until(at, head.height)}. Update Nacre before then, or refuse the upgrade on this node. Otherwise the node stops there and only answers reads.`, 'bad'],
    stopped: [`This version does not know the rules from block ${count(at)}`, 'The node would stop there too. Update Nacre, or refuse the upgrade on this node, once a history is chosen.', 'bad'],
    refused: [`This node leaves the others at block ${count(at)}`, `That is ${until(at, head.height)}. You refused the upgrade here. From then on it follows the old rules on its own branch.`, ''],
  }[state];
  return h('div', { class: `notice ${tone}` }, icon(state === 'coming' ? 'check' : 'alert'), h('div', null, h('b', null, title), h('p', null, text),
    missing && h('small', null, `Missing: ${missing}`), h('div', { class: 'row' }, details())));
}

const domain = at => `Network ${at.network}, fork ${at.fork}`;

/** The next block needs rules this version does not have. Reading goes on, writing does not. */
function readOnly(status, { at, id: proposal, missing }) {
  const { head, verified } = status;
  return [
    h('div', { class: 'hero-top' },
      h('div', null, h('h2', null, `Read-only at block ${count(head.height)}`), h('p', null, `The network accepted new rules for block ${count(at)}, and this version of Nacre does not know them.`)),
      served('node/stop') && button('Stop node', stopNode, { glyph: 'stop' })),
    table(['', 'Block', 'ID', 'Chain'], [['Newest', ...point(head), domain(head)], ['Checked', ...point(verified), domain(verified)]]),
    facts(kv('Upgrade', h('code', { class: 'full' }, proposal)), kv('Missing here', missing)),
    notice('Payments, mining, training and following the network are off', 'Everything on the chain so far can still be read here.', 'bad'),
    h('h3', null, 'Go on with the network'),
    h('ol', { class: 'steps' },
      h('li', null, h('span', null, 'Stop the node.')),
      h('li', null, h('span', null, 'Install a version of Nacre that knows the new rules.')),
      h('li', null, h('span', null, 'Start it again. It goes on from this block.'))),
    h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Or refuse the upgrade on this node'), h('div', { class: 'host fold' },
      h('p', null, 'The node then keeps the old rules and leaves everyone who switched. This cannot be undone in this data directory. Stop the node, then run:'),
      command(`nacre upgrade reject ${proposal} --at ${quote(JSON.stringify(head))}`),
      h('p', { class: 'note' }, 'The terminal shows both chains and the full ID of the new one. Payments that wait for a block and training in progress are dropped, services not collected yet stay unpaid, and tabs need new signatures. After that the node asks for a fresh data directory and replays the chain into it.'))),
    ownBranch(status),
    warnings(status.warning).map(({ title, next: step }) => notice(title, step)),
  ];
}

/** Memory, disk and graphics memory the node uses right now. */
function computer(scope) {
  return scope.panel({
    title: 'This computer',
    every: 5,
    load: async () => (node.status?.resources ? { now: node.status.resources, seen: node.use } : null),
    render: found => {
      if (!found) return empty('Not known yet', 'It shows up with the next status of the node.');
      const { now, seen } = found;
      const show = bytes => (bytes === null ? 'Not measured' : size(bytes));
      const memory = seen.filter(item => item.resident_bytes !== null).map(item => ({ at: item.at, y: Number(item.resident_bytes) / 1e6 }));
      return [
        stats(
          lead(show(now.resident_bytes), 'Memory of the node'),
          lead(show(now.graphics_bytes), 'Graphics memory'),
          lead(show(now.disk_used_bytes), 'Used on its disk', 'By all programs')),
        memory.length > 2 && trace({ label: 'Memory of the node', unit: 'MB', points: memory }),
      ];
    },
  });
}

/** One thing to start with, as long as this node neither mines nor trains. A set up training program comes first. */
function first({ mining, training, runs }) {
  const mines = mining && !mining.failed && miner(mining).state !== 'off';
  if (mines || training?.on || runs || standstill()) return null;
  const [title, text, href, yes] = training
    ? ['First step: start training', 'The training program is set up. It improves the model and earns a share of the reward for each improvement that is accepted.', '#/contribute/training', 'Open Training']
    : ['First step: mine blocks', 'Your computer earns from the first block it wins. You need no coins to start.', '#/contribute/mine', 'Set up mining'];
  return h('div', { class: 'notice info' }, icon('play'), h('div', null, h('b', null, title), h('p', null, text), h('div', { class: 'row' }, h('a', { class: 'btn go small', href }, yes))));
}

/** One line per thing this node can do, with its state and its control. */
function roles(scope) {
  const line = (glyph, name, detail, state, control) =>
    h('li', null, h('span', { class: 'glyph' }, icon(glyph)), h('div', null, h('b', null, name), h('small', null, detail)), state, control);
  const go = (href, text) => h('a', { class: 'btn sec small', href }, text);
  const absent = () => pill('Not in this version');
  const load = async () => {
    const safe = async (operation, input) => {
      if (!served(operation)) return undefined;
      try {
        return await call(operation, input);
      } catch (error) {
        return error.code === 'not-found' ? { enabled: false, tabs: '0' } : { failed: error.message };
      }
    };
    const [mining, serving, trials, all, peers, training] = await Promise.all([
      node.payout ? safe('work/mining-status', { payout: node.payout }) : null,
      safe('serve/status', {}),
      safe('chain/trials', { source: HEAD, limit: 100 }),
      agents(),
      safe('node/peers', { limit: 100 }),
      safe('work/training-status', {}),
    ]);
    return { status: node.status, mining, serving, trials: trials?.items?.length, training: training?.control ? trainer(training) : null, runs: all.filter(active).length, peers: peers?.items?.filter(peer => peer.up).length };
  };
  return scope.panel({
    title: 'What this node does',
    wide: true,
    tools: manual('Dashboard', 'Manual', { tone: 'ghost' }),
    every: 15,
    live: true,
    load,
    render: ({ status, mining, serving, trials, training, runs, peers }) => {
      const still = () => standstill() && pill('Stopped', 'bad');
      const following = status && follows(status);
      const work = mining && !mining.failed ? miner(mining) : { state: 'off' };
      return [first({ mining, training, runs }), h('ul', { class: 'roles' },
      line('follow', 'Follow the network', status ? `Newest block ${count(status.head.height)}${peers === undefined ? '' : `, ${count(peers)} ${peers === 1 ? 'peer' : 'peers'} connected`}` : 'Waiting for status',
        !status ? pill('Loading') : still() || (status.following && BigInt(status.lag) > 0n ? pill('Catching up', 'warn') : pill(following.text, following.tone)), go(status?.follow_reason === 'waiting-for-peer' ? '#/network/peers' : '#/network/chain', 'Open')),
      line('check', 'Check blocks', status ? CHECKS[status.check] ?? status.check : '', still() || (status?.check === 'none' ? pill('Off') : pill('On', 'ok')), go('#/contribute/check', 'Open')),
      line('mine', 'Mine blocks',
        !node.payout ? 'Choose where rewards go to see its state' : mining?.failed ?? (work.state === 'waiting' ? work.problem : work.state === 'on' ? `${rate(mining.hash_rate)}, ${count(mining.blocks_won ?? 0)} ${mining.blocks_won === '1' ? 'block' : 'blocks'} won, ${mining.mode === 'backed' ? `${money(mining.bond)} at stake` : 'no stake'}` : 'The miner is not running'),
        still() || (!node.payout ? pill('Not set up') : mining?.failed ? pill('Unknown', 'warn') : work.state === 'waiting' ? pill('Waiting', 'warn') : work.state === 'on' ? pill('On', mining.warning ? 'warn' : 'ok') : pill('Off')), go('#/contribute/mine', node.payout ? 'Open' : 'Set up')),
      line('train', 'Improve the model', [training?.title, trials === undefined ? !training && 'Train and submit edits' : `${count(trials)} live ${trials === 1 ? 'trial' : 'trials'}`].filter(Boolean).join(', '),
        still() || (training && !(runs && !training.on) ? pill(training.on ? 'On' : training.label, training.tone) : served('work/agent-start') ? pill(runs ? 'On' : 'Off', runs ? 'ok' : 'off') : absent()), go('#/contribute/training', 'Open')),
      line('serve', 'Serve the model', serving === undefined ? 'Answer paid requests' : serving?.failed ?? (serving.enabled ? `${count(serving.tabs)} open ${serving.tabs === '1' ? 'tab' : 'tabs'}, ${amount(serving.price_out)} NACRE per million output tokens` : 'Not taking requests'),
        serving === undefined ? absent() : serving?.failed ? pill('Unknown', 'warn') : pill(serving.enabled ? 'On' : 'Off', serving.enabled ? 'ok' : 'off'), go('#/serve', 'Open')))];
    },
  });
}

/** The founding terms (spec 07). Only the live network pays them. */
function earn(scope) {
  return scope.panel({
    title: 'How you earn',
    wide: true,
    load: async () => node.network,
    render: network => [
      facts(
        kv('Mine blocks', '0.25 NACRE for each block', 'If the block carries an improvement, its producer also gets one eighth of that reward. You can spend mined pay after 100 blocks.'),
        kv('Improve the model', 'About 0.004 NACRE for the first improvement, 50 NACRE at the 12,960th', 'The reward grows with each improvement until then. After the producer\u2019s eighth and 1% for the safety fund, the contributors of a block share the rest by verified gain.'),
        kv('When contributors are paid', '25% after a two-week review', 'The rest follows in six monthly parts.')),
      network !== 1 && h('p', { class: 'note' }, 'These are the numbers of the live network. This node is on a test network, which can pay other amounts.'),
      h('div', { class: 'row' }, manual('Roles and pay', 'All roles and their pay')),
    ],
  });
}

/** What the numbers above rest on. */
function basis(scope) {
  return scope.panel({
    title: 'What you trust',
    live: true,
    load: async () => node.status,
    render: status => (status ? [
      facts(trust(status).map(([name, value, note]) => kv(name, value, note)), chosenSplit(status) && kv('Own branch', id(chosenSplit(status), 'Branch ID'), 'This node refused an upgrade the others took')),
      status.sources.length > 0 && h('a', { class: 'btn sec small', href: '#/network/chain' }, `${count(status.sources.length)} archive sources`),
    ] : empty('No status yet', 'Waiting for the node to answer.')),
  });
}

function next(scope) {
  return scope.panel({
    title: 'Live trials',
    needs: ['chain/trials'],
    live: true,
    tools: h('a', { class: 'btn ghost small', href: '#/contribute/trials' }, 'All trials'),
    load: async () => ({ page: await call('chain/trials', { source: HEAD, limit: 6 }), head: node.status?.verified.height }),
    render: ({ page, head }) => (page.items.length && head
      ? [timeline({ trials: page.items, head }), h('p', { class: 'note' }, `Next landing at block ${count(page.items[0].last)}, ${until(page.items[0].last, head)}.`)]
      : empty('No live trials', 'The first trial opens after the first block.')),
  });
}

function activity(scope) {
  const list = h('div', { class: 'feed' });
  let shown;
  node.watch(scope, ({ events }) => {
    if (events[0] === shown && shown) return;
    shown = events[0];
    fill(list, events.length
      ? h('ol', null, events.slice(0, 12).map(({ at, text, tone }) => h('li', { class: tone }, h('time', null, clock(at)), h('span', null, text))))
      : empty('Nothing new yet', 'New blocks, improvements and warnings show up here while this page is open.'));
  });
  return h('section', { class: 'card' }, h('header', null, h('h2', null, 'Activity since you opened this page')), h('div', { class: 'card-body' }, list));
}

function running(scope) {
  if (!scope.has('Jobs', 'jobs/list')) return null;
  const list = h('div', { class: 'job-list' });
  let shown;
  node.watch(scope, ({ jobs }) => {
    const live = jobs.filter(active);
    const key = JSON.stringify(live);
    if (key === shown) return;
    shown = key;
    fill(list, live.length ? live.slice(0, 5).map(job => jobRow(job, () => node.tell()))
      : empty('No running jobs', 'Start one from Contribute or Model.'));
  });
  return h('section', { class: 'card' }, h('header', null, h('h2', null, 'Running jobs')), h('div', { class: 'card-body' }, list));
}

export default scope => [hero(scope), h('div', { class: 'grid' }, roles(scope), earn(scope), h('div', { class: 'stack' }, next(scope), basis(scope)), h('div', { class: 'stack' }, computer(scope), running(scope), activity(scope)))];
