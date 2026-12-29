// Edits of an account: what became of them, one edit in full, and the check of
// a finished build before anyone registers it.

import { call, collect, everything, served, HEAD } from '/api.js';
import { bins, coin, columns, limits, segments, timeline } from '/charts.js';
import { ask } from '/consent.js';
import { h, fill, icon } from '/dom.js';
import { compact, count, money, size, until, words } from '/format.js';
import { big, budget, observed, planOf, planView } from '/plan.js';
import { minerSays, node } from '/state.js';
import { safetyOf, withOne } from '/risk.js';
import { account, button, byName, dialog, empty, facts, finding, finished, form, id, kv, lead, madeBy, nameJob, notice, outcome, pages, pill, problem, stats, table } from '/ui.js';

export const ATTEMPT = { live: ['Open', 'ok'], landed: ['Accepted', 'ok'], forfeited: ['Too late', 'bad'], cancelled: ['Cancelled', 'off'] };
export const LINK = { independent: 'The model it started from', waiting: 'A model that is not decided yet', matched: 'The model it expected', 'parent-result': 'A model that did not win', cancelled: 'Cancelled' };
const PHASE = {
  'waiting-for-burial': 'Waiting for the questions', 'release-window': 'Can be shown now', 'awaiting-parent': 'Waiting for the model it builds on',
  'landing-parent': 'Decided with the next block', 'opening-missing': 'Its private part is missing on this node', 'parent-result': 'Another model won, so it cannot be accepted',
  'draw-changed': 'The questions changed', 'stale-signals': 'Your vote changed',
  blocked: 'It no longer fits the newest model', landed: 'Accepted', forfeited: 'Too late', cancelled: 'Cancelled',
};
/** The kind of exam row that holds a safety check (16, Rows and evidence). */
export const SAFETY = 26;
const REFUSED = {
  safety: 'A safety check failed', guard: 'Another test got worse', 'negative-gain': 'The model got worse', 'no-gain': 'No gain', 'below-required-gain': 'Not clearly better',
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

const offChain = commit => h('div', { class: 'line' }, id(commit, 'Improvement ID'), pill('Not in the chain', 'warn'));

/**
 * One edit in full. A new block can land it or take its landing away, so what
 * was said about an earlier block goes at once, and a late answer about one is dropped.
 */
export async function showEdit(commit) {
  const asked = node.status.head.block_id;
  const first = await drawEdit(commit);
  if (!first) throw new Error('This improvement is not known here. Check the ID.');
  const box = dialog({ title: 'Improvement', className: 'big', body: first });
  const body = box.querySelector('.dialog-body');
  let turn = 0;
  let open = false;
  const again = async () => {
    const mine = (turn += 1);
    open = body.querySelector('details')?.open ?? open;
    fill(body, h('div', { class: 'line' }, id(commit, 'Improvement ID'), pill('Reading the newest block')), h('div', { class: 'skeleton' }), h('div', { class: 'skeleton short' }));
    const parts = await drawEdit(commit).catch(error => problem(error, again));
    if (mine !== turn) return;
    fill(body, parts ?? [offChain(commit), notice('No longer in the chain', 'The newest blocks changed. It counts again only if a new block includes it.')]);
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
  const results = byName(rows ?? []);
  if (!status) return [offChain(commit), scores(release?.measured, results, node.status.head.height)];
  const [text, tone] = ATTEMPT[status.attempt] ?? [words(status.attempt), 'off'];
  const head = status.at.height;
  // The exam stays the one this edit was registered for, whatever the chain did since.
  const plan = status.attempt === 'live' && served('exam/plan') ? await planOf({ at: status.at }, status.deadline.start).catch(() => null) : null;
  const ended = status.attempt !== 'live' && [['landed', 'Accepted'], ['omitted', 'Too late'], ['cancelled', 'Cancelled']].map(([name, label]) => [rows?.find(row => row.name === name && row.value === '1'), label]).find(([row]) => row);
  return [
    h('div', { class: 'line' }, id(status.commit, 'Improvement ID'), pill(text, tone)),
    timeline({ trials: [status.deadline], head, row: 26 }),
    facts(
      ended ? kv(ended[1], `Block ${count(ended[0].at.height)}`, id(ended[0].at.block_id, 'Block ID')) : kv('Decided', `Block ${count(status.deadline.last)}`, until(status.deadline.last, head)),
      kv('Made by', account(status.author, node.network), undefined, 'Gets the whole reward.'),
      kv('Paid by', account(status.payer, node.network)),
      kv('Entered', `Block ${count(status.registered)}`),
      kv('Entry fee', money(status.burn), undefined, 'It does not come back.'),
      kv('Builds on', LINK[status.link] ?? words(status.link)),
      status.expected && kv('Expected model', id(status.expected), status.due && `Known at block ${count(status.due)}`),
      status.actual && kv('Actual model', id(status.actual)),
      release && (status.attempt === 'live' || release.disclosures !== '0') && kv('Shown from here', release.disclosures === '0' ? 'Not yet' : `${count(release.disclosures)} ${release.disclosures === '1' ? 'time' : 'times'}`, PHASE[release.phase] ?? words(release.phase))),
    scores(release?.measured, results, head),
    served('safety/findings') && safetyOf(status, release?.measured, findings),
    plan && h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Test of this round'), h('div', { class: 'host fold' }, planView(plan))),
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
      h('h3', null, 'Tested on this computer'),
      segments({ label: 'Test questions', parts: [
        { name: 'Better', value: big(seen.wins), color: 'var(--c3)', text: count(seen.wins) },
        { name: 'Same', value: big(seen.ties), color: 'var(--quiet)', text: count(seen.ties) },
        { name: 'Worse', value: big(seen.losses), color: 'var(--c1)', text: count(seen.losses) },
      ] }),
      facts(
        kv('Better by', `${count(seen.gain)} points`, seen.standard_error && `Give or take ${count(seen.standard_error)}`),
        seen.required_gain && kv('Needed', `${count(seen.required_gain)} points`),
        // Without the producer's own decision there is nothing to say.
        seen.accepted !== null && kv('Good enough', seen.accepted ? pill('Yes', 'ok') : pill('No', 'bad'), seen.refusal && (REFUSED[seen.refusal] ?? words(seen.refusal)))),
      seen.guards.some(guard => guard.kind !== SAFETY) && table(['Other test', 'Change', 'Allowed loss', 'Result'], seen.guards.filter(guard => guard.kind !== SAFETY).map(guard => [words(guard.guard), count(guard.change), count(guard.allowance), guard.pass ? pill('Held', 'ok') : pill('Got worse', 'bad')])));
  }
  if (results['public.gain'] !== undefined) {
    const [paid, unlock] = [reward(results), results['public.payment-unlock']];
    rows.push(h('h3', null, 'Result'), facts(
      kv('Better by', `${count(results['public.gain'])} points`),
      paid !== null && kv('Reward', money(paid), served('wallet/safety') ? 'Paid in parts' : unlock && (big(unlock) <= big(head) ? 'Ready to spend' : `Ready ${until(unlock, head)}`))));
  }
  if (results.omitted === '1') rows.push(h('div', { class: 'notice' }, h('div', null, h('b', null, 'It was too late'), h('p', null, 'Start a new one from the newest model.'))));
  if (results.reversed === '1') rows.push(h('div', { class: 'notice' }, h('div', null, h('b', null, 'The newest blocks changed'), h('p', null, 'It counts again only if a new block includes it.'))));
  return rows;
}

// ---- all edits of one account

const MOST = 400;
const ENDS = [['Accepted', 'var(--c3)', 'landed'], ['Too late', 'var(--c1)', 'forfeited'], ['Cancelled', 'var(--quiet)', 'cancelled']];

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
    title: 'How they ended',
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
        rows.length === 0 && !gone.length && empty('Nothing yet', 'Each improvement you enter shows up here.'),
        rows.length > 0 && stats(
          done.length > 0 && lead(`${count(done.filter(row => row.kind === 'landed').length)} of ${count(done.length)}`, 'Accepted', rows.length >= MOST && `The newest ${count(MOST)}`),
          lead(count(rows.length - done.length), 'Still open'),
          lead(coin(rows.reduce((sum, row) => sum + big(row.amount), 0n)), 'Entry fees')),
        done.length > 0 && columns({
          label: 'Improvements by the block they were entered in', unit: 'improvements', whole: true, series: kinds.map(([name]) => name), colors: kinds.map(([, color]) => color), show: count,
          rows: bins(done, row => kinds.findIndex(([, , kind]) => kind === row.kind), kinds.length, () => 1n).map(bin => ({ ...bin, parts: bin.sums.map(Number) })),
        }),
        gone.length > 0 && [h('h3', null, 'No longer in the chain'), pages(gone, row => h('div', { class: 'line' },
          h('div', null, id(row.id, 'Improvement ID'), h('small', null, `Was in block ${count(row.at.height)}`)), pill('Undone', 'warn'), button('Details', () => showEdit(row.id), { small: true, tone: 'ghost' })))],
      ];
    },
  });
}

// ---- before registering

/** Finished builds of this approval. Only one built on the newest block can still be registered. */
export function builds(scope) {
  return scope.panel({
    title: 'Check before you enter',
    why: 'Your agent builds an improvement. Here you see whether the network would take it.',
    needs: ['work/check-local', 'jobs/list', 'jobs/status', 'jobs/read'],
    wide: true,
    every: 6,
    live: true,
    load: async () => (await madeBy('EditPayload', await allJobs())).map(({ job, made }) => ({ at: job.at, payload: { id: made.digest, bytes: made.bytes, type: 'EditPayload' }, current: job.at.block_id === node.status.head.block_id }))
      .sort((a, b) => Number(big(b.at.height) - big(a.at.height))),
    render: list => pages(list, build => h('div', { class: 'line' },
      h('div', null, id(build.payload.id, 'Build ID'), h('small', null, `Built on block ${count(build.at.height)}, ${size(build.payload.bytes)}`)),
      pill(build.current ? 'Up to date' : 'Out of date', build.current ? 'ok' : 'warn'),
      button('Check', () => examine(build), { small: true })),
    empty('No finished build', 'Your training agent makes one.')),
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
    fill(out, h('div', { class: 'notice' }, h('div', null, h('b', null, why), h('p', null, 'Check it again before you enter.'))));
  };
  const drop = reason => {
    turn += 1;
    why = reason;
    if (shown) told();
  };
  const check = ({ tips }, planned = turn) => ask({
    operation: 'work/check-local', input: { source: { at: build.at }, payload, proposed_tips: String(tips) }, title: 'Check this?', yes: 'Check it', network: node.network,
    before: () => { if (planned !== turn) throw new Error(why); },
    terms: sent => ({
      rows: [kv('Build', id(sent.payload.id, 'Build ID'), size(sent.payload.bytes)), kv('Built on', `Block ${count(sent.source.at.height)}`), kv('Tips to plan with', money(sent.proposed_tips))],
      note: 'It runs on this computer and costs nothing.',
    }),
    run: async ({ job_id: job }) => {
      nameJob({ job_id: job }, 'Improvement check');
      if (planned !== turn) {
        told();
        return;
      }
      const mine = (turn += 1);
      shown = true;
      point = null;
      fill(out, h('p', { class: 'wait' }, 'Checking…'), h('div', { class: 'skeleton short' }));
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
    fields: [{ name: 'tips', label: 'Tips in its block', kind: 'amount', value: '0', unit: 'NACRE', hint: 'All tips of that block together.' }],
    yes: 'Check it', tone: 'sec', submit: check,
  });
  plan.inputs.tips.addEventListener('input', () => drop('The tips changed.'));
  const box = dialog({
    title: 'Check', className: 'big',
    body: [facts(kv('Build', id(payload.id, 'Build ID'), size(payload.bytes)), kv('Built on', `Block ${count(build.at.height)}`)), plan, out],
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
    finding(verdict.valid, verdict.valid ? 'The network would take it' : 'The network would refuse it', !verdict.valid && words(verdict.detail)),
    verdict.valid && uses(verdict.detail),
    growth && [grown(growth), funding(growth, mining), measuredHere(metrics)],
    plan && [h('h3', null, `Test of the round from block ${count(next)}`), planView(plan)],
    risk?.proposed && [h('h3', null, 'What it costs'), facts(
      kv('Entry fee', money(risk.proposed.burn_if_registered), undefined, 'Paid at once, even if it does not win.'),
      kv('Others still open', count(risk.known_live), !risk.coverage_complete && 'There may be more'),
      kv('Paid for them', money(risk.registered_burn)),
      kv('Can still be lost', money(big(risk.possible_burn) + big(risk.mismatched_burn)), big(risk.mismatched_burn) > 0n && `${money(risk.mismatched_burn)} of it for certain`))],
    verdict.valid && facts(kv('Next', current ? 'Your agent can enter it now' : 'Build it again on the newest block')),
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
    h('h3', null, 'How the model grows'),
    facts(kv('Model after it', id(g.model, 'Model ID'))),
    table(['Work', 'Now', 'After'], [pair('Model', g.load_before, g.load_after), pair('Smallest test', g.panel_before, g.panel_after)]),
    h('h3', null, 'After the limits shrink'),
    limits({ label: 'Work after the limits shrink', show: compact, goal: true, rows: [{ name: 'One improvement', used: big(g.post_decay_work), limit: big(g.post_decay_budget) }] }),
    facts(kv('Comparing one position', count(g.post_decay_pair_work)), kv('Kept for answers', count(g.service_after))),
    h('h3', null, 'Mining it without a stake'),
    limits({ label: 'Work without a stake', show: compact, rows: [
      { name: 'This one', used: big(g.candidate_work), limit: big(g.unbonded_work_limit) },
      { name: 'One position, later', used: big(g.post_decay_pair_work), limit: big(g.unbonded_work_limit) }] }),
    facts(
      kv('Without a stake now', g.small_panel_keyless ? pill('Possible', 'ok') : pill('Needs a stake', 'warn'), 'With the smallest test'),
      kv('Without a stake later', g.post_decay_small_panel_keyless ? pill('Possible', 'ok') : pill('Needs a stake', 'warn'), 'One position, after the limits shrink')),
    h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Replacing the whole model later'), h('div', { class: 'host fold' },
      table(['Limit', 'Needed', 'Doublings'], [
        ['Scoring work', count(g.dense_work), count(g.dense_score_exponent)],
        ['Data', [`${count(g.dense_payload_bytes)} bytes`, h('small', null, `${count(g.dense_cells)} values`)], count(g.dense_data_exponent)],
        ['Text length', [`${count(g.dense_positions)} positions`, h('small', null, `${count(g.dense_position_bytes)} bytes`)], count(g.dense_position_exponent)],
        ['Entries', [`${count(g.dense_operations)} operations`, h('small', null, `${count(g.dense_declaration_bytes)} bytes declared`)], count(g.dense_registration_exponent)]]))),
  ];
}

function funding(g, mining) {
  return [
    h('h3', null, 'Stake a block with it needs'),
    facts(
      kv('Improvement', count(g.next_ordinal), `Pays ${money(g.next_subsidy)}`),
      kv('Without tips', money(g.grant_zero_tips)),
      big(g.proposed_tips) > 0n && kv(`With ${money(g.proposed_tips)} in tips`, money(g.grant_proposed_tips)),
      kv('Your mining stake', !mining ? node.payout ? 'Not available' : 'No account chosen' : mining.grant ? `${money(mining.free)} free` : 'None',
        mining?.grant && [`${money(mining.locked)} locked, ${money(mining.usable_bond)} usable`, mining.warning && `. ${minerSays(mining.warning)}`])),
  ];
}

const measuredHere = metrics => [
  h('h3', null, 'On this computer'),
  facts(
    kv('Data of the newest block', observed(metrics, 'block.package.parts.available', count), ['Parts here, ', observed(metrics, 'block.package.parts.checked', count), ' checked']),
    kv('Items checked in it', observed(metrics, 'checks.rows', count)),
    kv('Checks behind the chain', observed(metrics, 'audit.lag', lag => `${count(lag)} blocks`)),
    kv('Scoring speed', observed(metrics, 'scorer.hardware-throughput', speed => `${count(speed)} word pieces per second`))),
];
