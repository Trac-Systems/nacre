// Edits of an account: what became of them, one edit in full, and the check of
// a finished build before anyone registers it.

import { call, collect, everything, served, HEAD } from '/api.js';
import { bins, columns, limits, segments, timeline } from '/charts.js';
import { ask } from '/consent.js';
import { h, fill, icon } from '/dom.js';
import { compact, count, money, size, until, words } from '/format.js';
import { quote } from '/human.js';
import { big, budget, observed, planOf, planView } from '/plan.js';
import { minerSays, node } from '/state.js';
import { safetyOf, withOne } from '/risk.js';
import { account, button, command, dialog, empty, facts, finding, finished, form, id, kv, lead, madeBy, nameJob, named, notice, outcome, pages, pill, problem, stats, table } from '/ui.js';

export const ATTEMPT = { live: ['Live', 'ok'], landed: ['Landed', 'ok'], forfeited: ['Missed its deadline', 'bad'], cancelled: ['Cancelled', 'off'] };
export const LINK = { independent: 'Stands alone', waiting: 'Waiting for its expected model', matched: 'Expected model matched', 'parent-result': 'Another model won, so it cannot land', cancelled: 'Cancelled' };
const PHASE = {
  'waiting-for-burial': 'Waiting until the exam draw is safe', 'release-window': 'Can be published now', 'awaiting-parent': 'Waiting for the model it builds on',
  'landing-parent': 'Lands with the next block', 'opening-missing': 'The private part of this edit is missing on this node', 'parent-result': 'Another model won, so it cannot land. Do not publish it',
  'draw-changed': 'The exam draw changed. Review the edit before you publish', 'stale-signals': 'Your upgrade vote changed. Review it before you publish',
  blocked: 'It no longer fits the newest model', landed: 'Landed', forfeited: 'Missed its deadline', cancelled: 'Cancelled',
};
/** The kind of exam row that holds a safety check (16, Rows and evidence). */
export const SAFETY = 26;
const REFUSED = {
  safety: 'A safety check failed', guard: 'A guard test got worse', 'negative-gain': 'The model got worse', 'no-gain': 'No gain', 'below-required-gain': 'The gain was not clear enough',
};

// ---- one edit

/** Run `task` with every new block after `at` while a dialog is open. */
function follow(box, task, at = node.status.head.block_id) {
  node.watch({ get ended() { return !box.isConnected; } }, () => {
    const now = node.status.head.block_id;
    if (now === at) return;
    at = now;
    task();
  });
}

const offChain = commit => h('div', { class: 'line' }, id(commit, 'Edit ID'), pill('Not on the chain', 'warn'));

/**
 * One edit in full. A new block can land it or take its landing away, so what
 * was said about an earlier block goes at once, and a late answer about one is dropped.
 */
export async function showEdit(commit) {
  const asked = node.status.head.block_id;
  const first = await drawEdit(commit);
  if (!first) throw new Error('This edit is not on the checked chain. Check the ID.');
  const box = dialog({ title: 'Edit', className: 'big', body: first });
  const body = box.querySelector('.dialog-body');
  let turn = 0;
  let open = false;
  const again = async () => {
    const mine = (turn += 1);
    open = body.querySelector('details')?.open ?? open;
    fill(body, h('div', { class: 'line' }, id(commit, 'Edit ID'), pill('Reading the newest block')), h('div', { class: 'skeleton' }), h('div', { class: 'skeleton short' }));
    const parts = await drawEdit(commit).catch(error => problem(error, again));
    if (mine !== turn) return;
    fill(body, parts ?? [offChain(commit), notice('This edit is no longer on the chain', 'The chain switched to another branch. Its landing and its reward count again only if a new block includes it.')]);
    if (open) body.querySelector('details')?.setAttribute('open', '');
  };
  follow(box, again, asked);
}

/** Null if neither the chain nor this node knows the edit. */
async function drawEdit(commit) {
  const [status, release, rows, findings] = await Promise.all([
    call('work/parent-status', { commit, source: HEAD }).catch(error => { if (error.code !== 'not-found') throw error; return null; }),
    served('work/release-status') ? call('work/release-status', { commit, source: HEAD }).catch(() => null) : null,
    // Results belong to the author. Others see the public facts only.
    served('work/results') ? collect('work/results', { commit }, 400).catch(() => null) : null,
    served('safety/findings') ? collect('safety/findings', { commit }, 100).catch(() => null) : null,
  ]);
  if (!status && !rows) return null;
  const results = named(rows ?? []);
  if (!status) return [offChain(commit), scores(release?.measured, results, node.status.head.height)];
  const [text, tone] = ATTEMPT[status.attempt] ?? [words(status.attempt), 'off'];
  const head = status.at.height;
  // The exam stays the one this edit was registered for, whatever the chain did since.
  const plan = status.attempt === 'live' && served('exam/plan') ? await planOf({ at: status.at }, status.deadline.start).catch(() => null) : null;
  const ended = status.attempt !== 'live' && [['landed', 'Landed'], ['omitted', 'Missed its landing'], ['cancelled', 'Cancelled']].map(([name, label]) => [rows?.find(row => row.name === name && row.value === '1'), label]).find(([row]) => row);
  return [
    h('div', { class: 'line' }, id(status.commit, 'Edit ID'), pill(text, tone)),
    timeline({ trials: [status.deadline], head, row: 26 }),
    facts(
      ended ? kv(ended[1], `Block ${count(ended[0].at.height)}`, id(ended[0].at.block_id, 'Block ID')) : kv('Lands', `Block ${count(status.deadline.last)}`, until(status.deadline.last, head)),
      kv('Author', account(status.author, node.network), 'Gets the whole reward'),
      kv('Paid by', account(status.payer, node.network)),
      kv('Registered', `Block ${count(status.registered)}`),
      kv('Fee burned', money(status.burn), 'Not returned'),
      kv('Builds on', LINK[status.link] ?? words(status.link)),
      status.expected && kv('Expected model', id(status.expected), status.due && `Known at block ${count(status.due)}`),
      status.actual && kv('Actual model', id(status.actual)),
      release && (status.attempt === 'live' || release.disclosures !== '0') && kv('Published from here', release.disclosures === '0' ? 'Not yet' : `${count(release.disclosures)} ${release.disclosures === '1' ? 'time' : 'times'}`, PHASE[release.phase] ?? words(release.phase))),
    scores(release?.measured, results, head),
    served('safety/findings') && safetyOf(status, release?.measured, findings),
    plan && h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Exam of this trial'), h('div', { class: 'host fold' }, planView(plan))),
  ];
}

/** A reward beyond 127 bits comes in two halves. */
function reward(results) {
  if (results['public.payment'] !== undefined) return big(results['public.payment']);
  const [high, low] = ['high64', 'low64'].map(half => results[`public.payment.${half}`]);
  return high === undefined || low === undefined ? null : (big(high) << 64n) | big(low);
}

/** What this node measured, apart from what the chain accepted and paid. */
function scores(measured, results, head) {
  const rows = [];
  const seen = measured ?? (results['measured.available'] === '1' && {
    wins: results['measured.wins'], losses: results['measured.losses'], ties: results['measured.ties'], gain: results['measured.gain'],
    standard_error: results['measured.standard-error'], required_gain: results['measured.required-gain'], accepted: results['measured.accepted'] === undefined ? null : results['measured.accepted'] === '1', refusal: null, guards: [],
  });
  if (seen) {
    rows.push(
      h('h3', null, 'Measured on this node'),
      segments({ label: 'Test questions', parts: [
        { name: 'Better', value: big(seen.wins), color: 'var(--c3)', text: count(seen.wins) },
        { name: 'Same', value: big(seen.ties), color: 'var(--quiet)', text: count(seen.ties) },
        { name: 'Worse', value: big(seen.losses), color: 'var(--c1)', text: count(seen.losses) },
      ] }),
      facts(
        kv('Gain', `${count(seen.gain)} ticks`, seen.standard_error && `Give or take ${count(seen.standard_error)}`),
        seen.required_gain && kv('Needed', `${count(seen.required_gain)} ticks`),
        // Without the producer's own decision there is nothing to say.
        seen.accepted !== null && kv('Enough to land', seen.accepted ? pill('Yes', 'ok') : pill('No', 'bad'), seen.refusal && (REFUSED[seen.refusal] ?? words(seen.refusal)))),
      seen.guards.some(guard => guard.kind !== SAFETY) && table(['Guard test', 'Change', 'Allowed loss', 'Result'], seen.guards.filter(guard => guard.kind !== SAFETY).map(guard => [words(guard.guard), count(guard.change), count(guard.allowance), guard.pass ? pill('Held', 'ok') : pill('Got worse', 'bad')])));
  }
  if (results['public.gain'] !== undefined) {
    const [paid, unlock] = [reward(results), results['public.payment-unlock']];
    rows.push(h('h3', null, 'On the chain'), facts(
      kv('Accepted gain', `${count(results['public.gain'])} ticks`),
      paid !== null && kv('Reward', money(paid), served('wallet/safety') ? 'Paid in parts. Edit rewards shows each one' : unlock && (big(unlock) <= big(head) ? `Unlocked at block ${count(unlock)}` : `Unlocks at block ${count(unlock)}, ${until(unlock, head)}`))));
  }
  if (results.omitted === '1') rows.push(h('div', { class: 'notice' }, h('div', null, h('b', null, 'This edit missed its landing block'), h('p', null, 'Its fee is burned. Start a new edit from the newest model.'))));
  if (results.reversed === '1') rows.push(h('div', { class: 'notice' }, h('div', null, h('b', null, 'The chain switched and this edit fell out'), h('p', null, 'It counts again only if a new block includes it.'))));
  return rows;
}

// ---- all edits of one account

const MOST = 400;
const ENDS = [['Landed', 'var(--c3)', 'landed'], ['Missed', 'var(--c1)', 'forfeited'], ['Cancelled', 'var(--quiet)', 'cancelled']];

/** Edits this tab has seen, by account. One that leaves the list was undone by a branch switch. */
const seen = new Map();

function fallen(owner, rows) {
  if (!seen.has(owner)) seen.set(owner, new Map());
  const known = seen.get(owner);
  rows.forEach(row => known.set(row.id, row));
  const here = new Set(rows.map(row => row.id));
  return rows.length < MOST ? [...known.values()].filter(row => !here.has(row.id)) : [];
}

/** How the edits of one account ended, by the block they were registered in. Open ones are not counted yet. */
export function outcomes(scope, owner) {
  return scope.panel({
    title: 'What became of your edits',
    needs: ['work/my-edits'],
    wide: true,
    live: true,
    load: async () => {
      const rows = await collect('work/my-edits', { account: owner }, MOST);
      return { rows, gone: fallen(owner, rows) };
    },
    render: ({ rows, gone }) => {
      const done = rows.filter(row => row.kind !== 'live');
      const kinds = ENDS.filter(([, , kind]) => done.some(row => row.kind === kind));
      return [
        rows.length === 0 && !gone.length && empty('No edits yet', 'Every edit you register shows up here with how it ended.'),
        rows.length > 0 && stats(
          done.length > 0 && lead(`${count(done.filter(row => row.kind === 'landed').length)} of ${count(done.length)}`, 'Landed', rows.length >= MOST && `Counts ${count(MOST)} edits`),
          lead(count(rows.length - done.length), 'Still open'),
          lead(money(rows.reduce((sum, row) => sum + big(row.amount), 0n)), 'Fees you burned')),
        done.length > 0 && columns({
          label: 'Edits by the block they were registered in', unit: 'edits', whole: true, series: kinds.map(([name]) => name), colors: kinds.map(([, color]) => color), show: count,
          rows: bins(done, row => kinds.findIndex(([, , kind]) => kind === row.kind), kinds.length, () => 1n).map(bin => ({ ...bin, parts: bin.sums.map(Number) })),
        }),
        gone.length > 0 && [h('h3', null, 'No longer on the chain'), pages(gone, row => h('div', { class: 'line' },
          h('div', null, id(row.id, 'Edit ID'), h('small', null, `Was in block ${count(row.at.height)}`)), pill('Undone', 'warn'), button('Details', () => showEdit(row.id), { small: true, tone: 'ghost' })))],
      ];
    },
  });
}

// ---- before registering

/** Finished builds of this approval. Only one built on the newest block can still be registered. */
export function builds(scope) {
  return scope.panel({
    title: 'Check an edit before you register it',
    needs: ['work/check-local', 'jobs/list', 'jobs/status', 'jobs/read'],
    wide: true,
    every: 6,
    live: true,
    load: async () => (await madeBy('EditPayload', await allJobs())).map(({ job, made }) => ({ at: job.at, payload: { id: made.digest, bytes: made.bytes, type: 'EditPayload' }, current: job.at.block_id === node.status.head.block_id }))
      .sort((a, b) => Number(big(b.at.height) - big(a.at.height))),
    render: list => pages(list, build => h('div', { class: 'line' },
      h('div', null, id(build.payload.id, 'Edit build ID'), h('small', null, `Built on block ${count(build.at.height)}, ${size(build.payload.bytes)}`)),
      pill(build.current ? 'Built on the newest block' : 'The chain moved on', build.current ? 'ok' : 'warn'),
      button('Check', () => examine(build), { small: true })),
    empty('No finished build', 'A training agent makes one, or nacre work build in the terminal.')),
  });
}

/** The first page of jobs is known. They come in the order of their IDs, so a new build can be on any page. */
const allJobs = async () => (node.jobs.length < 100 ? node.jobs : everything('jobs/list'));

/**
 * Check one build with the tips someone plans for. A check is about one block
 * and one tip. When either changes, its report goes and a late one is dropped.
 */
function examine(build) {
  const { payload } = build;
  const out = h('div', { class: 'host wide', 'aria-live': 'polite' });
  // Goes up with every change and every check, so an answer knows whether it is still wanted.
  let turn = 0;
  let why = '';
  // Something about an earlier check is on the screen.
  let shown = false;
  let point = null;
  const told = () => {
    shown = false;
    fill(out, h('div', { class: 'notice' }, h('div', null, h('b', null, why), h('p', null, 'Check the edit again before you register it.'))));
  };
  const drop = reason => {
    turn += 1;
    why = reason;
    if (shown) told();
  };
  const check = ({ tips }, planned = turn) => ask({
    operation: 'work/check-local', input: { source: { at: build.at }, payload, proposed_tips: String(tips) }, title: 'Check this edit?', yes: 'Check it', network: node.network,
    before: () => { if (planned !== turn) throw new Error(why); },
    terms: sent => ({
      rows: [kv('Edit build', id(sent.payload.id, 'Edit build ID'), size(sent.payload.bytes)), kv('Built on', `Block ${count(sent.source.at.height)}`), kv('Tips to plan with', money(sent.proposed_tips))],
      note: 'It runs on this node and costs nothing. It uses one request of your training approval.',
    }),
    run: async ({ job_id: job }) => {
      nameJob({ job_id: job }, 'Edit check');
      if (planned !== turn) {
        told();
        return;
      }
      const mine = (turn += 1);
      shown = true;
      point = null;
      fill(out, h('p', { class: 'note' }, 'Checking the edit.'), h('div', { class: 'skeleton short' }));
      try {
        const head = await call('chain/head');
        if (mine !== turn) return;
        point = head;
        const verdict = await outcome(await finished(job, { get ended() { return !box.isConnected || mine !== turn; } }), true);
        const parts = await report(verdict, build, head);
        // The page hears of a new block a little later than the node, so the node is asked once more.
        const now = await call('chain/head');
        if (mine !== turn) return;
        if ([now, verdict.growth?.at ?? now].some(at => at.block_id !== head.block_id)) drop(ARRIVED);
        else fill(out, parts);
      } catch (error) {
        if (mine === turn) fill(out, h('p', { class: 'form-error' }, error.message));
      }
    },
  });
  const plan = form({
    fields: [{ name: 'tips', label: 'Tips in the block it lands in', kind: 'amount', value: '0', unit: 'NACRE', hint: 'All tips of that block together. They raise the stake a block needs.' }],
    yes: 'Check it', tone: 'sec', submit: check,
  });
  plan.inputs.tips.addEventListener('input', () => drop('The tips changed.'));
  const box = dialog({
    title: 'Check an edit', className: 'big',
    body: [facts(kv('Edit build', id(payload.id, 'Edit build ID'), size(payload.bytes)), kv('Built on', `Block ${count(build.at.height)}`)), plan, out],
  });
  follow(box, () => node.status.head.block_id !== point?.block_id && drop(ARRIVED));
}

const ARRIVED = 'A new block arrived.';

/** The verdict, what the edit grows, the exam it would face and how to register it. */
async function report(verdict, build, at) {
  const { growth } = verdict;
  const next = big(at.height) + 1n;
  const terms = verdict.valid && declared(verdict.detail, growth);
  const [metrics, mining, plan, risk] = await Promise.all([
    growth && served('compute/budget') ? budget().catch(() => null) : null,
    growth && node.payout && served('work/mining-status') ? call('work/mining-status', { payout: node.payout }).catch(() => null) : null,
    verdict.valid && served('exam/plan') ? planOf({ at }, next).catch(() => null) : null,
    terms && served('work/predicted-risk') ? withOne(node.payout, at, { start: String(next), ...terms }).catch(() => null) : null,
  ]);
  const current = build.at.block_id === at.block_id;
  return [
    finding(verdict.valid, verdict.valid ? 'This edit fits the rules' : 'The chain would refuse this edit', !verdict.valid && words(verdict.detail)),
    verdict.valid && uses(verdict.detail),
    growth && [grown(growth), funding(growth, mining), measuredHere(metrics)],
    plan && [h('h3', null, `Exam of the trial from block ${count(next)}`), planView(plan)],
    risk?.proposed && [h('h3', null, 'What registering it costs'), facts(
      kv('Fee', money(risk.proposed.burn_if_registered), 'Burned at once, even if it does not win. The command below prints the exact one'),
      kv('Open edits before it', count(risk.known_live), !risk.coverage_complete && 'Not all of your group are known here'),
      kv('Already burned for them', money(risk.registered_burn)),
      kv('Can still be lost', money(big(risk.possible_burn) + big(risk.mismatched_burn)), big(risk.mismatched_burn) > 0n && `${money(risk.mismatched_burn)} of it for certain`))],
    verdict.valid && h('h3', null, 'Register it'),
    verdict.valid && (current ? [
      h('p', null, 'Prepare it in the terminal. The command prints the bytes your own signer signs, the fee and the last block that takes them.'),
      command(`nacre work commit-prepare --payload ${quote(JSON.stringify(build.payload))}`),
      h('p', { class: 'note' }, 'Then file the signed record with nacre work commit. Your agent does both by itself.')]
      : h('p', { class: 'note' }, `Only an edit built on the newest block can be registered. This one was built on block ${count(build.at.height)}. Build it again.`)),
  ];
}

/** The node lists what an edit uses as sentences of a name and a value. */
const sentences = detail => detail.split('.').map(line => /^\s*(.+) (\d+|true|false)$/.exec(line)).filter(Boolean);

/** The two numbers that set the fee of a registration. */
function declared(detail, growth) {
  const all = Object.fromEntries(sentences(detail).map(([, name, value]) => [name, value]));
  return all.Uses === undefined ? null : { uses: all.Uses, structural: Boolean(growth) || big(all['Structural cells']) > 0n };
}

function uses(detail) {
  const rows = sentences(detail);
  if (!rows.length) return null;
  return h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'What it uses'),
    h('div', { class: 'fold' }, facts(rows.map(([, name, value]) => kv(name, /^\d/.test(value) ? count(value) : value === 'true' ? 'Yes' : 'No')))));
}

/** Everything here follows from the rules. Nothing was run. */
function grown(g) {
  const pair = (name, before, after) => [name, count(before), count(after)];
  return [
    h('h3', null, 'What it grows'),
    h('p', { class: 'note' }, `Calculated from the rules at block ${count(g.at.height)}, not measured.`),
    facts(kv('Model after it', id(g.model, 'Model ID'))),
    table(['Raw work', 'Now', 'After'], [pair('Model load', g.load_before, g.load_after), pair('Smallest exam', g.panel_before, g.panel_after)]),
    h('h3', null, 'After the limits shrink'),
    limits({ label: 'Work after the limits shrink', show: compact, goal: true, rows: [{ name: 'One edit', used: big(g.post_decay_work), limit: big(g.post_decay_budget) }] }),
    facts(kv('Comparing one position', `${count(g.post_decay_pair_work)} raw work`), kv('Kept for serving', `${count(g.service_after)} raw work`)),
    h('h3', null, 'Mining it without a stake'),
    limits({ label: 'Work without a stake', show: compact, rows: [
      { name: 'This edit', used: big(g.candidate_work), limit: big(g.unbonded_work_limit) },
      { name: 'One position, later', used: big(g.post_decay_pair_work), limit: big(g.unbonded_work_limit) }] }),
    facts(
      kv('Without a stake now', g.small_panel_keyless ? pill('Possible', 'ok') : pill('Needs a stake', 'warn'), 'With the smallest exam'),
      kv('Without a stake later', g.post_decay_small_panel_keyless ? pill('Possible', 'ok') : pill('Needs a stake', 'warn'), 'One position, after the limits shrink')),
    h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Replacing the whole model later'), h('div', { class: 'host fold' },
      h('p', { class: 'note' }, 'What one edit that rewrites everything would need, and how often each limit has to double for it.'),
      table(['Limit', 'Needed', 'Doublings'], [
        ['Scoring work', `${count(g.dense_work)} raw work`, count(g.dense_score_exponent)],
        ['Edit data', [`${count(g.dense_payload_bytes)} bytes`, h('small', null, `${count(g.dense_cells)} values`)], count(g.dense_data_exponent)],
        ['Text length', [`${count(g.dense_positions)} positions`, h('small', null, `${count(g.dense_position_bytes)} bytes`)], count(g.dense_position_exponent)],
        ['Registrations', [`${count(g.dense_operations)} operations`, h('small', null, `${count(g.dense_declaration_bytes)} bytes declared`)], count(g.dense_registration_exponent)]]))),
  ];
}

function funding(g, mining) {
  return [
    h('h3', null, 'Stake a block with it needs'),
    facts(
      kv('Improvement', count(g.next_ordinal), `Pays ${money(g.next_subsidy)}`),
      kv('Without tips', money(g.grant_zero_tips)),
      big(g.proposed_tips) > 0n && kv(`With ${money(g.proposed_tips)} in tips`, money(g.grant_proposed_tips)),
      kv('Your mining stake', !mining ? node.payout ? 'Not available' : 'No payout address chosen' : mining.grant ? `${money(mining.free)} free` : 'None',
        mining?.grant && [`${money(mining.locked)} locked, ${money(mining.usable_bond)} usable at block ${count(mining.at.height)}`, mining.warning && `. ${minerSays(mining.warning)}`])),
  ];
}

const measuredHere = metrics => [
  h('h3', null, 'Measured on this node'),
  facts(
    kv('Data of the newest block', observed(metrics, 'block.package.parts.available', count), ['Parts here, ', observed(metrics, 'block.package.parts.checked', count), ' checked']),
    kv('Items checked in it', observed(metrics, 'checks.rows', count)),
    kv('Checks behind the chain', observed(metrics, 'audit.lag', lag => `${count(lag)} blocks`)),
    kv('Scoring speed', observed(metrics, 'scorer.hardware-throughput', speed => `${count(speed)} tokens per second`))),
];
