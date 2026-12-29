// Training on this machine: what the training program does, what became of its
// attempts, and the data it may learn from. That program is another process.
// It writes files the node reads, and it follows what a person decides here.

import { call, everything, served } from '/api.js';
import { columns, limits, segments } from '/charts.js';
import { ask } from '/consent.js';
import { h } from '/dom.js';
import { showEdit } from '/edits.js';
import { big, compact, count, date, money, size, until, words } from '/format.js';
import { manual } from '/manual.js';
import { node } from '/state.js';
import { button, dialog, empty, facts, form, id, kv, lead, notice, paged, pages, pill, stats, toast } from '/ui.js';

const CONTROL = 'work/training-control';
const DECIDE = 'work/source-decide';

/** Another program writes these addresses, so only a web address becomes a link. */
const out = (url, text) => (/^https:\/\//.test(url ?? '') ? h('a', { class: 'btn ghost small', href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : null);

const gain = value => (value === null ? 'Not measured' : `${big(value) > 0n ? '+' : ''}${compact(value)} ticks`);
const usd = millionths => `$${(Number(millionths) / 1e6).toFixed(2)}`;
/** The loss on text the training never saw, from millionths. */
const loss = millionths => (Number(millionths) / 1e6).toFixed(3);
/** A change of that loss in words, because less is better. */
const changed = millionths => (big(millionths) === 0n ? 'No change' : `${big(millionths) < 0n ? 'Lower' : 'Higher'} by ${loss(String(millionths).replace('-', ''))}`);
const sum = (rows, name) => rows.reduce((total, row) => total + big(row[name]), 0n);

/** How long ago the training program wrote its state, in minutes. */
const silence = written => Math.floor((Date.now() - Number(written)) / 60000);
const QUIET = 15;

const STATES = {
  training: ['Training', 'Running', 'ok'],
  evaluating: ['Testing the result', 'Running', 'ok'],
  'waiting-window': ['Waiting for the next trial', 'Running', 'ok'],
  submitted: ['Submitted, waiting for the network', 'Running', 'ok'],
  paused: ['Paused', 'Paused', 'warn'],
  stopped: ['Stopped', 'Off', 'off'],
  error: ['Stopped by an error', 'Error', 'bad'],
};
const METHODS = { gradient: 'Gradient training', grow: 'Growing the model', 'weight-space': 'Combining and adjusting weights' };
const method = name => (name ? METHODS[name] ?? words(name) : 'Not known');
/** Who plans the next attempt, by the name the training program uses. */
const STEERING = { auto: 'Automatic', deepseek: 'DeepSeek', 'flash-next': 'Flash Next', off: 'Nobody, built-in plans only' };
const planner = model => model ?? 'Built-in plan';

/** What the training program says about itself: its title, its pill and whether it works. */
export function trainer({ loop, control }) {
  if (!loop) return null;
  const quiet = silence(loop.written) >= QUIET;
  const [title, label, tone] = STATES[loop.state] ?? [loop.state ? words(loop.state) : 'Not known', 'Not known', 'off'];
  if (quiet && tone !== 'off') return { title: 'No answer from the training program', label: 'No answer', tone: 'warn', quiet, on: false };
  return { title, label, tone, quiet, on: tone === 'ok', turning: control.run === (loop.state === 'stopped') };
}

const memory = control => (control.max_memory === null ? 'Limit of the program' : size(control.max_memory));

/** Every change sends all three values, so the review shows exactly what holds afterwards. */
function change(control, next, { title, yes, note }, reload) {
  const { run, max_memory: most, steering } = { ...control, ...next };
  return ask({
    operation: CONTROL, input: { run, steering, ...(most !== null && { max_memory: most }) }, title, yes, network: node.network, free: true,
    terms: sent => ({
      rows: [kv('Training', sent.run ? 'Runs' : 'Stops'), kv('Memory limit', memory({ max_memory: sent.max_memory ?? null })), kv('Plans come from', STEERING[sent.steering])],
      note,
    }),
    run: () => { toast('Saved. The training program follows it with its next step'); reload(); },
  });
}

const START = { title: 'Start training?', yes: 'Start training', note: 'It trains on approved data sources only, and it submits a result only when it passes the local exam.' };
const STOP = { title: 'Stop training?', yes: 'Stop training', note: 'The attempt it works on is dropped. Improvements that are already submitted stay on the chain.' };

const status = () => call('work/training-status');

const ABSENT = () => empty('No training program on this node yet', 'It is set up in the terminal. What it does shows up here as soon as it runs.', manual('Dashboard', 'Open the manual'));

function machine(scope) {
  return scope.panel({
    title: 'Training on this machine',
    needs: ['work/training-status'],
    wide: true,
    every: 10,
    live: true,
    load: async () => ({ ...await status(), head: node.status.verified.height }),
    render: (found, reload) => {
      const { loop, control, head } = found;
      const now = trainer(found);
      if (!now) return ABSENT();
      const { trial } = loop;
      return [
        h('div', { class: 'line' },
          h('div', null, h('b', { class: 'big' }, now.title), h('small', null, [loop.machine, loop.since && `since ${date(loop.since)}`].filter(Boolean).join(', '))),
          pill(now.label, now.tone)),
        now.quiet && loop.state !== 'stopped' && notice(`It said nothing for ${count(silence(loop.written))} minutes`, `Check that the training program still runs${loop.machine ? ` on ${loop.machine}` : ''}.`),
        loop.paused_reason && loop.state !== 'stopped' && h('p', null, words(loop.paused_reason), '.'),
        now.turning && h('p', { class: 'note' }, control.run ? 'It starts with its next step.' : 'It stops with its next step.'),
        trial?.start && facts(
          kv('Submitted to the trial', `From block ${count(trial.start)}`),
          trial.last && kv('The network decides at', `Block ${count(trial.last)}`, until(trial.last, head))),
        served(CONTROL) && h('div', { class: 'row' }, control.run
          ? button('Stop training', () => change(control, { run: false }, STOP, reload), { glyph: 'stop' })
          : button('Start training', () => change(control, { run: true }, START, reload), { tone: 'go', glyph: 'play' })),
      ];
    },
  });
}

/** The name of a source, if the list has it. A plan names only its ID. */
async function names() {
  if (!served('work/data-sources')) return {};
  const rows = await everything('work/data-sources').catch(() => []);
  return Object.fromEntries(rows.map(row => [row.id, row.name ?? row.id]));
}

const COLORS = ['var(--c3)', 'var(--c2)', 'var(--c1)', 'var(--quiet)'];

/** Shares of a mix. The chart has three colors, so the rest of a long list is one part. */
function mix(data, name) {
  const rows = data.map(row => ({ name: name[row.source] ?? row.source, weight: big(row.weight) })).sort((a, b) => Number(b.weight - a.weight));
  const total = rows.reduce((all, row) => all + row.weight, 0n);
  if (total === 0n) return h('p', null, rows.map(row => row.name).join(', ') || 'No data named');
  const shown = rows.length > 4 ? [...rows.slice(0, 3), { name: `${count(rows.length - 3)} others`, weight: rows.slice(3).reduce((all, row) => all + row.weight, 0n) }] : rows;
  return segments({ label: 'Data', parts: shown.map((row, i) => ({ name: row.name, value: row.weight, color: COLORS[i], text: `${Number((row.weight * 1000n) / total) / 10}%` })) });
}

function plan(scope) {
  return scope.panel({
    title: 'Current plan',
    needs: ['work/training-status'],
    wide: true,
    every: 10,
    load: async () => {
      const { loop } = await status();
      return { plan: loop?.plan ?? null, names: loop?.plan?.data.length ? await names() : {} };
    },
    render: ({ plan: now, names: name }) => {
      if (!now) return empty('No plan yet', 'The next plan shows up here before its training starts.');
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, method(now.method)), h('small', null, `Planned by ${planner(now.steering)}`))),
        now.rationale && h('p', null, now.rationale),
        h('h3', null, 'Data'),
        mix(now.data, name),
        now.regions.length > 0 && facts(kv('Parts it changes', now.regions.join(', '))),
      ];
    },
  });
}

function results(scope) {
  return scope.panel({
    title: 'Results on this machine',
    needs: ['work/training-status'],
    every: 10,
    load: async () => (await status()).loop?.local ?? null,
    render: local => {
      if (!local || Object.values(local).every(item => item === null)) return empty('Not tested yet', 'Each attempt is tested here before anything is submitted.');
      const { exam_gain: exam, floor, heldout_before: before, heldout_after: after } = local;
      return [
        exam !== null && [
          stats(lead(gain(exam), 'Gain in the local exam'), floor !== null && lead(`${compact(floor)} ticks`, 'The network needs')),
          floor !== null && h('div', { class: 'row' }, big(exam) >= big(floor) ? pill('Enough to submit', 'ok') : pill('Not enough yet', 'warn'))],
        after !== null && [
          stats(before !== null && lead(loss(before), 'Held-out loss before'), lead(loss(after), 'Held-out loss after', before !== null && changed(big(after) - big(before)))),
          h('p', { class: 'note' }, 'Measured on text the training never saw. Lower is better.')],
      ];
    },
  });
}

function use(scope) {
  return scope.panel({
    title: 'What it uses today',
    needs: ['work/training-status'],
    every: 10,
    load: async () => { const { loop } = await status(); return loop && { ...loop.resources, ...loop.spend }; },
    render: now => {
      if (!now) return empty('Nothing yet', 'Memory and spending show up here while it runs.');
      const pays = [['Planning', now.contributor, now.contributor_cap], ['Teacher answers', now.teacher, now.teacher_cap]].filter(([, used, limit]) => used !== null && limit !== null);
      return [
        now.memory !== null && now.memory_cap !== null && limits({ label: 'Memory', rows: [{ name: 'Memory', used: big(now.memory), limit: big(now.memory_cap) }], show: size }),
        pays.length > 0 && limits({ label: 'Spending today', rows: pays.map(([name, used, limit]) => ({ name, used: big(used), limit: big(limit) })), show: usd }),
        h('p', { class: 'note' }, `${now.gpu ? `Graphics: ${now.gpu}. ` : ''}Spending is for outside models, per day. Training stays inside both limits.`),
      ];
    },
  });
}

function choices(scope) {
  return scope.panel({
    title: 'Memory and planning',
    needs: ['work/training-status', CONTROL],
    load: async () => { const { loop, control } = await status(); return loop && control; },
    render: (control, reload) => (control ? form({
      fields: [
        { name: 'memory', label: 'Memory limit', kind: 'number', half: true, unit: 'GB', optional: true, value: control.max_memory === null ? '' : String(Math.max(1, Math.round(Number(control.max_memory) / 1e9))), hint: 'Leave it empty for the limit of the program.' },
        { name: 'steering', label: 'Plans come from', half: true, value: control.steering, options: Object.entries(STEERING) },
      ],
      yes: 'Review', tone: 'sec',
      submit: ({ memory: most, steering }) => {
        if (most !== undefined && big(most) === 0n) throw new Error('Memory limit: use at least 1 GB.');
        return change(control, { max_memory: most === undefined ? null : String(big(most) * 1000000000n), steering },
          { title: 'Change how it trains?', yes: 'Save', note: 'It holds from the next step on.' }, reload);
      },
    }) : empty('Nothing to set yet', 'The settings show up here once the training program runs.')),
  });
}

export const training = scope => [machine(scope), plan(scope), results(scope), use(scope), choices(scope)];

// ---- attempts

const VERDICT = { accepted: 'Accepted', rejected: 'Rejected', 'missed-window': 'Missed the window' };
const verdict = ({ verdict: said, submitted }) => (said ? VERDICT[said] ?? words(said) : submitted ? 'No answer' : 'Not asked');
/** How an attempt ended, whether or not the network ever saw it. */
const OUTCOME = {
  landed: ['Landed', 'ok'], missed: ['Did not land', 'bad'], 'not-registered': ['Not registered', 'warn'], 'gate-failed': ['Failed the local exam', 'off'], 'no-gain': ['No gain', 'off'],
  refused: ['Refused by the trainer', 'off'], 'out-of-budget': ['Ran out of time', 'off'], interrupted: ['Interrupted', 'off'], 'stale-base': ['The model moved on', 'off'], failed: ['Failed', 'bad'],
};
const outcome = row => OUTCOME[row.outcome] ?? [row.outcome ? words(row.outcome) : 'Not known', 'off'];
const won = row => row.verdict === 'accepted';
/** The network's number once there is one, and the local exam before that. */
const reached = row => row.gain ?? row.exam_gain;

function record(scope) {
  return scope.panel({
    title: 'Gain of each attempt',
    needs: ['work/training-history'],
    wide: true,
    every: 30,
    load: () => everything('work/training-history'),
    render: rows => {
      if (!rows.length) return empty('No attempts yet', 'Every attempt shows up here, with what the network said about it.');
      const sent = rows.filter(row => row.submitted);
      const cost = sum(rows, 'burn') + sum(rows, 'fees');
      return [
        stats(
          lead(count(rows.length), 'Attempts', rows.length === 200 && 'The newest 200'),
          lead(`${count(rows.filter(won).length)} of ${count(sent.length)}`, 'Accepted by the network'),
          lead(money(sum(rows, 'award')), 'Awards'),
          lead(money(cost), 'Burned and paid in fees')),
        columns({
          label: 'Gain of each attempt', unit: 'ticks', foot: 'Attempt', series: ['Accepted', 'Not accepted', 'Not submitted'], colors: ['var(--c3)', 'var(--c1)', 'var(--quiet)'],
          rows: rows.toReversed().map((row, i) => {
            const height = Math.max(0, Number(reached(row) ?? 0));
            const place = won(row) ? 0 : row.submitted ? 1 : 2;
            return { from: i + 1, to: i + 1, parts: [0, 1, 2].map(at => (at === place ? height : 0)), notes: [[row.time ? date(row.time) : 'No date', ''], [method(row.method), '']] };
          }),
        }),
      ];
    },
  });
}

function showAttempt(row) {
    names().then(name => dialog({
    title: 'Attempt',
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, method(row.method)), h('small', null, [row.time && date(row.time), `planned by ${planner(row.steering)}`].filter(Boolean).join(', '))), pill(...outcome(row))),
      row.rationale && h('p', null, row.rationale),
      row.data.length > 0 && [h('h3', null, 'Data'), mix(row.data, name)],
      h('h3', null, 'On this machine'),
      facts(
        kv('Gain in the local exam', gain(row.exam_gain), row.floor !== null && `${compact(row.floor)} ticks needed`),
        row.heldout_change !== null && kv('Held-out loss', changed(row.heldout_change), 'On text the training never saw. Lower is better'),
        kv('Submitted', row.submitted ? 'Yes' : 'No', row.why)),
      row.submitted && [h('h3', null, 'On the network'), facts(
        row.trial?.start && kv('Trial', `From block ${count(row.trial.start)}`),
        kv('Verdict', verdict(row)),
        kv('Gain', row.gain === null ? 'Not measured' : gain(row.gain)),
        kv('Award', row.award === null ? 'None yet' : money(row.award)),
        kv('Registration fee burned', row.burn === null ? 'Not known' : money(row.burn)),
        kv('Other fees', row.fees === null ? 'Not known' : money(row.fees)),
        row.commit && kv('Edit', id(row.commit, 'Edit ID')))],
    ],
    actions: row.commit && served('work/parent-status') ? [button('See the edit', () => showEdit(row.commit))] : undefined,
  }));
}

function history(scope) {
  return scope.panel({
    title: 'All attempts',
    needs: ['work/training-history'],
    wide: true,
    render: () => paged({
      scope, operation: 'work/training-history', head: ['When', 'Method', 'Result', 'Network', 'Gain', 'Award', 'Burned and fees', ''],
      row: row => [row.time ? date(row.time) : 'No date', method(row.method), pill(...outcome(row)), verdict(row), reached(row) === null ? 'Not measured' : [gain(reached(row)), row.gain === null && h('small', null, 'Local exam')],
        row.award === null ? 'None' : money(row.award), row.burn === null && row.fees === null ? 'Nothing' : money(big(row.burn) + big(row.fees)),
        button('Details', () => showAttempt(row), { small: true, tone: 'ghost' })],
      none: empty('No attempts yet', 'Every attempt shows up here, with what the network said about it.'),
    }),
  });
}

export const attempts = scope => [record(scope), history(scope)];

// ---- data sources

const ORIGIN = { 'proposed-by-agent': 'Proposed by the agent', 'added-by-human': 'Added by you', starter: 'Part of the starter set' };
const DECIDED = { approved: ['Approved', 'ok'], rejected: ['Rejected', 'bad'], pending: ['Waiting for you', 'warn'] };
const origin = row => ORIGIN[row.origin] ?? 'Origin not known';
const license = row => (row.license === 'teacher-output' ? 'Answers of a teacher model' : row.license ?? 'No license named');
const bytes = row => (row.size === null ? 'Size not known' : size(row.size));
const plain = url => (!url ? null : url.startsWith('local:') ? 'Kept on this computer' : h('code', { class: 'full' }, url));

/** Everything the entry says, in full, because the decision is about exactly this. */
const about = row => [
  kv('Source', row.name ?? row.id, plain(row.url)),
  kv('Version', row.revision ? h('code', { class: 'full' }, row.revision) : 'Not named'),
  kv('License', license(row), plain(row.license_evidence_url)),
  kv('Size', bytes(row)),
  kv('Origin', origin(row), row.note),
];

function decide(row, approve, reload) {
  return ask({
    operation: DECIDE, input: { id: row.id, digest: row.digest, approve }, title: approve ? 'Approve this source?' : 'Reject this source?', yes: approve ? 'Approve source' : 'Reject source', network: node.network, free: true,
    terms: () => ({
      warn: approve && !row.license ? ['This source names no license', 'Approve it only if you know that you may train on it and share the result.'] : undefined,
      rows: about(row),
      note: approve ? 'Training may use it from the next plan on. You can reject it later.' : 'Training does not use it. You can approve it later.',
    }),
    run: () => { toast(approve ? 'Source approved' : 'Source rejected', approve ? 'ok' : ''); reload(); },
  });
}

/** The buttons for the decisions that change something. */
const verdicts = (row, reload) => served(DECIDE) && [
  row.status !== 'rejected' && button('Reject', () => decide(row, false, reload), { small: true, tone: 'ghost' }),
  row.status !== 'approved' && button('Approve', () => decide(row, true, reload), { small: true })];

const entry = (row, reload) => h('div', { class: 'line tab' },
  h('div', null, h('b', null, row.name ?? row.id), h('small', null, `${license(row)}, ${bytes(row)}`), h('small', null, origin(row))),
  row.status !== 'pending' && pill(...DECIDED[row.status]),
  out(row.license_evidence_url, 'License'),
  button('Details', () => dialog({ title: row.name ?? 'Data source', className: 'big', body: [
    h('div', { class: 'line' }, h('div', null, h('b', null, origin(row)), row.decided_at && h('small', null, `Decided ${date(row.decided_at)}`)), pill(...DECIDED[row.status])),
    facts(about(row)),
    h('div', { class: 'row' }, out(row.url, 'Open the source'), out(row.license_evidence_url, 'Open the license'))] }), { small: true, tone: 'ghost' }),
  verdicts(row, reload));

function sourceList(scope) {
  return scope.panel({
    title: 'Data the training may use',
    needs: ['work/data-sources'],
    wide: true,
    every: 15,
    load: () => everything('work/data-sources'),
    render: (rows, reload) => {
      const open = rows.filter(row => row.status === 'pending');
      const done = rows.filter(row => row.status !== 'pending');
      return [
        h('p', { class: 'caption' }, 'The agent may propose sources. You decide. Training uses approved sources only.'),
        rows.length > 0 && stats(
          lead(count(open.length), 'Waiting for you'), lead(count(done.filter(row => row.status === 'approved').length), 'Approved'), lead(count(done.filter(row => row.status === 'rejected').length), 'Rejected')),
        h('h3', null, 'Waiting for you'),
        pages(open, row => entry(row, reload), empty('Nothing waits for you', 'What the agent proposes shows up here. You can also add a source yourself.')),
        done.length > 0 && [h('h3', null, 'Your decisions'), pages(done, row => entry(row, reload), null)],
      ];
    },
  });
}

function addSource(scope, reload) {
  const ADD = 'work/source-add';
  return scope.panel({
    title: 'Add a source',
    needs: [ADD],
    wide: true,
    render: () => {
      const box = form({
        fields: [
          { name: 'name', label: 'Name', half: true },
          { name: 'license', label: 'License', half: true, example: 'cc-by-4.0' },
          { name: 'url', label: 'Link', half: true, example: 'Web address' },
          { name: 'license_evidence_url', label: 'Link that shows the license', half: true, example: 'Web address' },
          { name: 'revision', label: 'Version', half: true, hint: 'The commit or date that pins the exact data.' },
          { name: 'size', label: 'Size', kind: 'number', half: true, unit: 'MB', optional: true },
          { name: 'note', label: 'Note', optional: true },
        ],
        yes: 'Review', tone: 'sec',
        submit: async ({ size: large, ...values }) => {
          for (const [name, label] of [['url', 'Link'], ['license_evidence_url', 'Link that shows the license']]) if (!/^https:\/\/[^\s@/]+(\/\S*)?$/.test(values[name])) throw new Error(`${label}: use a web address that starts with https.`);
          const rows = await everything('work/data-sources');
          if (rows.some(row => row.url === values.url && row.revision === values.revision)) throw new Error('This version of the source is in the list already.');
          const input = { ...values, ...(large !== undefined && { size: String(big(large) * 1000000n) }) };
          await ask({
            operation: ADD, input, title: 'Add this source?', yes: 'Add source', network: node.network, free: true,
            terms: sent => ({ rows: about({ size: null, ...sent, origin: 'added-by-human' }), note: 'It joins the list and waits there. Training uses it once you approve it.' }),
            run: () => { toast('Added. Approve it to let training use it', 'ok'); for (const input of Object.values(box.inputs)) input.value = ''; reload(); },
          });
        },
      });
      return box;
    },
  });
}

export function sources(scope) {
  const list = sourceList(scope);
  return [list, addSource(scope, () => list?.reload?.())];
}
