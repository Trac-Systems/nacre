// The work around the model that few people look at: rounds, improvements of
// this account, checks, limits and test questions. It belongs to Advanced.

import { built, call, collect, everything, read, served, HEAD } from '/api.js';
import { coin, columns, limits, phase, timeline } from '/charts.js';
import { ask } from '/consent.js';
import { h, fill } from '/dom.js';
import { ATTEMPT, builds, outcomes, showEdit } from '/edits.js';
import { blocks, compact, count, digits, money, size, until, words } from '/format.js';
import { view } from '/nbe.js';
import { editRewards } from '/payments.js';
import { big, budget, planOf, planView, scaled, value } from '/plan.js';
import { atRisk } from '/risk.js';
import { node } from '/state.js';
import { openTx } from '/tx.js';
import { active, button, dialog, empty, facts, finding, finished, form, id, jobRow, kv, lead, nameJob, outcome, paged, pages, pill, start, stats, table, toast } from '/ui.js';
import { choosePayout, earnings } from '/views/mining.js';

// ---- trials

export function trials(scope) {
  return [
    scope.panel({
      title: 'Rounds',
      why: 'The network tests improvements in rounds. Each round opens with a block, closes soon after and is decided about three hours later.',
      needs: ['chain/trials'],
      wide: true,
      live: true,
      load: async () => ({ rows: await collect('chain/trials', { source: HEAD }, 40), head: node.status.verified.height }),
      render: ({ rows, head }) => {
        if (!rows.length) return empty('No rounds yet', 'The first one opens after the first block.');
        const open = rows.filter(trial => phase(trial, head).name === 'Open');
        return [
          stats(lead(count(rows.length), 'Running'), open.length ? lead(until(open[0].seal, head).replace('at this block', 'Now'), 'Next one closes') : lead(until(rows.at(-1).start, head), 'Next one opens')),
          timeline({ trials: rows, head }),
        ];
      },
    }),
    scope.panel({
      title: 'Find an improvement',
      needs: ['work/parent-status'],
      render: () => form({
        fields: [{ name: 'commit', label: 'Improvement ID', kind: 'hash', example: '64 characters', hint: 'You get it when you enter an improvement.' }],
        yes: 'Show', tone: 'sec',
        submit: async ({ commit }) => showEdit(commit),
      }),
    }),
  ];
}

// ---- training

/** Runs of agents, newest first. Asking about one also moves it on. */
export async function agents() {
  if (!served('work/agent-status') || !served('jobs/list')) return [];
  const runs = (await collect('jobs/list', {}, 100)).filter(job => job.operation === 'work/agent-start');
  return Promise.all(runs.map(job => (active(job) ? call('work/agent-status', { job_id: job.job_id }).catch(() => job) : job)));
}

/** Edits are private. The node shows them for an account it holds a key for or trains for, and this asks once which one that is. */
const shows = owner => call('work/my-edits', { account: owner, limit: 1 }).then(() => true, error => error.code !== 'permission-denied');

export async function train(scope) {
  const owner = node.payout;
  if (owner && served('work/my-edits') && !await shows(owner)) {
    return [
      scope.panel({
        title: 'Your improvements', wide: true,
        render: () => empty('Nothing here for this account', 'Start training, or choose the account you train with.', h('div', { class: 'row' }, h('a', { class: 'btn sec small', href: '#/training' }, 'Open training'),
          button('Choose another account', () => { node.setPayout(null); dispatchEvent(new HashChangeEvent('hashchange')); }, { small: true, tone: 'ghost' }))),
      }),
      agentPanel(scope), builds(scope), maps(scope, 'Errors by area', 'work/loss-map'), maps(scope, 'Behavior checks', 'work/behavior-map'),
    ];
  }
  return [
    agentPanel(scope),
    owner ? scope.panel({
      title: 'Your improvements',
      needs: ['work/my-edits'],
      wide: true,
      render: () => paged({
        scope, operation: 'work/my-edits', input: { account: owner }, head: ['Improvement', 'State', 'Block', 'Entry fee', ''],
        row: entry => [id(entry.id, 'Improvement ID'), pill(...(ATTEMPT[entry.kind] ?? [words(entry.kind), 'off'])), count(entry.at.height), coin(entry.amount), button('Details', () => showEdit(entry.id), { small: true, tone: 'ghost' })],
        none: empty('Nothing yet', 'Start training to make one.'),
      }),
    }) : served('work/my-edits') ? scope.panel({ title: 'Your improvements', render: () => choosePayout({ hint: 'The account you train with.', yes: 'Show' }) }) : null,
    owner && outcomes(scope, owner),
    builds(scope),
    owner && (built('wallet/safety') ? editRewards(scope, owner) : earnings(scope, owner, 'Training rewards', { keep: entry => entry.kind === 'author', none: 'Accepted improvements show up here.' })),
    owner && atRisk(scope, owner),
    maps(scope, 'Errors by area', 'work/loss-map'),
    maps(scope, 'Behavior checks', 'work/behavior-map'),
  ];
}

function agentPanel(scope) {
  return scope.panel({
    title: 'Agent runs',
    why: 'An agent can train on this computer, apart from everything else and without money.',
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
        : empty('No profile is approved for you')),
      models.length > 0 && facts(kv('Approved models', models.join(', '))),
    ],
  });
}

const time = ms => (big(ms) < 1000n ? `${count(ms)} ms` : big(ms) < 120000n ? `${count((big(ms) + 500n) / 1000n)} s` : `${count((big(ms) + 30000n) / 60000n)} min`);

/** What is left of the training approval of this page. */
function approval({ principal, left }) {
  if (!left) return empty('Not set up', 'Training works without it.', h('a', { class: 'btn sec small', href: '#/training' }, 'Open training'));
  return stats(
    lead(count(left.requests), 'Runs left', `For ${principal}`),
    lead(time(left.device), 'Device time left'),
    lead(left.over ? 'Ended' : `Block ${count(left.expiry)}`, 'Ends'));
}

/** What one run of a profile may use. */
const allowance = profile => [`Up to ${time(profile.elapsed_ms)}`, `${count(profile.cpu_slots)} ${profile.cpu_slots === '1' ? 'core' : 'cores'}`, `${size(profile.rss)} memory`, `${size(profile.scratch)} disk`].join(', ');

function agentForm({ principal, account: owner, left }, profiles, done) {
  const limit = h('p', { class: 'wait' });
  const show = () => { limit.textContent = `${allowance(profiles[Number(box.inputs.profile.value)])}.`; };
  const box = form({
    network: node.network,
    chain: true,
    fields: [
      { name: 'profile', label: 'Profile', half: true, options: profiles.map(({ label }, i) => [String(i), label === 'inert' ? 'inert, only a test' : label]) },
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
            kv('Profile', sent.agent.profile, limit.textContent), kv('Runs for', principal, `${count(left.requests)} runs left`),
            kv('Starts from', `Block ${count(sent.agent.source.at.height)}`), kv('Can start until', `Block ${count(big(sent.agent.budget.expiry) - 1n)}`),
            kv('Can spend', 'Nothing')],
          note: 'It runs apart from the rest of this computer, without money and network. It uses up one run, even if it is stopped early.',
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
    }) : empty('No measurements yet')),
  });
}

// ---- checking

export function check(scope) {
  return [
    scope.panel({
      title: 'Block checks',
      why: 'This node checks every block itself. For the AI scores in a block it repeats a few random comparisons.',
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
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, status.check === 'all' ? 'Checks every item' : 'Checks a sample')), pill('On', 'ok')),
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
      title: 'Check an improvement',
      needs: ['verify/edit'],
      render: () => form({
        fields: [{ name: 'commit', label: 'Improvement ID', kind: 'hash', example: '64 characters' }], yes: 'Check it', tone: 'sec',
        submit: ({ commit }) => start('verify/edit', { commit, source: HEAD }, 'Improvement check'),
      }),
    }),
    hardware(scope),
    disputes(scope),
  ];
}

/** Speed of each scorer. A measured one keeps its result until the key changes. */
function hardware(scope) {
  return scope.panel({
    title: 'Speed of this computer',
    needs: ['compute/scorer-backends', 'compute/benchmark', 'compute/budget'],
    every: 20,
    load: async () => ({ list: await collect('compute/scorer-backends', {}, 20), metrics: await budget() }),
    render: ({ list, metrics }) => {
      const speeds = list.map(backend => [backend, value(metrics, `scorer.${backend}.throughput`)]);
      const best = speeds.reduce((high, [, speed]) => (speed > high ? speed : high), 0n);
      return speeds.map(([backend, speed]) => h('div', { class: 'line' },
        h('div', null, h('b', null, DEVICES[backend] ?? backend), h('small', null, speed ? `${count(speed)} word pieces per second` : 'Not measured yet'),
          speed && h('div', { class: 'track' }, h('i', { style: { width: `${Number((speed * 100n) / best)}%` } }))),
        button('Measure', () => start('compute/benchmark', { source: HEAD, backend }, `Speed of ${DEVICES[backend] ?? backend}`), { small: true })));
    },
  });
}

const DEVICES = { cpu: 'Processor', metal: 'Apple graphics card', cuda: 'NVIDIA graphics card' };

function disputes(scope) {
  return scope.panel({
    title: 'Report a wrong score',
    why: 'This computer scores one item again. If the block is wrong, you can send the proof to the network.',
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
  const state = h('div', { class: 'host', 'aria-live': 'polite' }, h('p', { class: 'wait' }, 'Scoring again. This can take some minutes.'), h('div', { class: 'skeleton short' }));
  const send = button('Send to the network', async () => {
    send.disabled = true;
    const { id: sent } = await outcome(await finished(await start('chain/relay-dispute', { proof }, 'Score report'), scope), true);
    send.remove();
    fill(state, finding(true, 'The report is sent'), facts(kv('Report ID', id(sent, 'Report ID'))));
  }, { tone: 'go', chain: true });
  send.hidden = true;
  const box = dialog({ title: 'Score check', body: [facts(rows, kv('Proof', id(proof.id, 'Proof ID'), size(proof.bytes))), state], actions: [button('Close', () => box.close(), { tone: 'ghost' }), send] });
  try {
    const { valid } = await outcome(await finished(await start('verify/dispute', { proof }, 'Score check'), scope), true);
    send.hidden = !valid;
    fill(state, valid ? finding(false, 'The score in the block is wrong', 'Sending the proof is free. Everyone can see it.')
      : finding(true, 'The score is right'));
  } catch (error) {
    fill(state, h('p', { class: 'form-error' }, error.message));
  }
}

async function collectAt(height) {
  const page = await call('chain/blocks', { source: { height }, limit: 1 });
  if (!page.items.length) throw new Error('This block does not exist.');
  return page.items[0];
}

// ---- capacity

const AXES = [['score', 'Scoring work', 'raw-work'], ['data', 'Data', 'bytes'], ['positions', 'Text length', 'positions'], ['registration', 'Entries', 'registrations']];

export function capacity(scope) {
  return scope.panel({
    title: 'Block limits',
    why: 'How full the newest block is.',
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
        limits({ label: 'Block limits', rows, show }),
        coming(metrics, show),
        stats(
          lead(count(value(metrics, 'block.slots') ?? 0n), 'Improvements per block'),
          lead(next === null ? 'Not set' : `Block ${count(next)}`, 'Limits change', next !== null && until(next, node.status.head.height)),
          lead(memory === null ? 'Not measured' : size(memory), 'Memory at start', work !== null && `${size(work)} for mining checks`)),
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
  signed: ['Not sent yet', 'off'], 'seal-queued': ['Waiting for a block', 'off'], 'seal-expired': ['Ran out', 'warn'], 'seal-reverted': ['Refused', 'bad'],
  sealed: ['Hidden', 'ok'], assigned: ['In a round', 'ok'], 'return-scheduled': ['Shown, deposit comes back', 'ok'], returned: ['Deposit came back', 'ok'],
  'opening-reverted': ['Showing it failed', 'bad'], 'mismatch-burn': ['Did not match, deposit lost', 'bad'], forfeited: ['Too late, deposit lost', 'bad'],
  reorganized: ['Newest blocks changed', 'warn'],
};

/** What became of a round, from the lists of live rounds around its last block. */
async function fate({ at, deadline: { start, last } }, live) {
  if (big(start) > big(at.height)) return ['Opens with the next block', 'ok'];
  const has = (list, block) => list.some(trial => trial.start === block);
  if (has(live, start)) return ['Running', 'ok'];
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
    title: 'Test of a round',
    why: 'Which questions decide a round and when.',
    needs: ['exam/plan', 'chain/trials'],
    wide: true,
    live: true,
    tools: h('form', { class: 'jump', onsubmit: event => {
      event.preventDefault();
      const height = input.value.trim() && digits(input.value, 19);
      if (height === null) toast('Use a block number.', 'bad');
      else { chosen = height || null; panel.reload(); }
    } }, button('Next one', () => { input.value = ''; chosen = 'next'; return panel.reload(); }, { small: true, tone: 'ghost' }),
    h('label', { for: 'exam-at' }, 'Round from block'), input, button('Go', null, { small: true, type: 'submit' })),
    load: async () => {
      const source = { at: node.status.verified };
      const live = await collect('chain/trials', { source }, 40);
      const start = chosen === 'next' ? big(source.at.height) + 1n : chosen ?? live[0]?.start;
      if (start === undefined) return null;
      const found = await planOf(source, start);
      return { ...found, state: await fate(found.plan, live).catch(() => ['State not known', 'off']) };
    },
    render: found => {
      if (!found) return empty('No rounds yet');
      const { plan, state } = found;
      const { deadline, at } = plan;
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, `Round from block ${count(deadline.start)}`), h('small', null, `Decided at block ${count(deadline.last)}, ${until(deadline.last, at.height)}`)), pill(...state)),
        big(deadline.last) > big(at.height) && state[0] !== 'Cancelled' && timeline({ trials: [deadline], head: at.height, row: 26 }),
        served('exam/view') && big(deadline.draw_height) <= big(at.height) && h('div', { class: 'row' }, button('Show questions of people', () => openView(plan))),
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
    title: 'Questions of people',
    className: 'big',
    body: [
      facts(kv('Round from', `Block ${count(deadline.start)}`), kv('List', id(reference.id, 'List ID'), `${count(reference.bytes)} bytes`), found && kv('Added to', id(found.base))),
      found ? pages(found.posts, (post, i) => h('div', { class: 'line' }, h('div', null, h('b', null, `Question ${count(i + 1)}`), h('small', null, 'Shown in ', id(post, 'Transaction ID'))),
        served('chain/tx') && button('Details', () => openTx(post), { small: true, tone: 'ghost' })), empty('No questions of people'))
        : empty('Cannot show this', 'It needs a newer version of Nacre.'),
    ],
  });
}

const WAITS = ['sealed', 'assigned', 'opening-reverted'];

/** When a post has to be opened. The deposit is lost after that, so the time stands in the list. */
function turn({ state, first_open: first, last_open: last, at }) {
  if (!WAITS.includes(state)) return 'Nothing to do';
  if (first === null) return 'Once its round starts';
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
  dialog({ title: 'Your question', className: 'big', body: [
    h('div', { class: 'line' }, id(state.id, 'Question ID'), pill(text, tone)),
    facts(
      state.deposit !== null && kv('Deposit', money(state.deposit)),
      state.seal && kv('Sent in', `Block ${count(state.seal.height)}`, id(state.seal.block_id, 'Block ID')),
      state.assigned !== null && kv('For the round from', `Block ${count(state.assigned)}`),
      at('Can be shown from', state.first_open), at('Must be shown by', state.last_open),
      state.opening && kv(state.state === 'opening-reverted' ? 'Last try to show it' : 'Shown in', `Block ${count(state.opening.height)}`, id(state.opening.block_id, 'Block ID')),
      waits && at('Deposit is lost at', state.forfeit), at('Deposit comes back at', state.return, waits ? 'If it is shown in time' : undefined),
    ),
  ] });
}

export function exams(scope) {
  return [
    exam(scope),
    scope.panel({
      title: 'Your questions',
      why: 'You can add test questions of your own. They stay hidden until their round starts.',
      needs: ['exam/posts', 'exam/post-status'],
      wide: true,
      render: () => paged({
        scope, operation: 'exam/posts', head: ['Question', 'State', 'Show it', 'Deposit', ''],
        row: post => [id(post.id, 'Question ID'), pill(...(EXAM[post.state] ?? [words(post.state), 'off'])), turn(post), post.deposit === null ? 'None yet' : money(post.deposit),
          button('Details', () => showPost(post.id), { small: true, tone: 'ghost' })],
        none: empty('No questions yet'),
      }),
    }),
  ];
}
