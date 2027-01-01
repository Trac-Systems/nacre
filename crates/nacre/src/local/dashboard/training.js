// Training on this machine: what the training program does, what became of its
// attempts, and the data it may learn from. That program is another process.
// It writes files the node reads, and it follows what a person decides here.

import { HEAD, call, collectPages, everything, served } from '/api.js';
import { coin, columns, limits, segments } from '/charts.js';
import { ask } from '/consent.js';
import { h } from '/dom.js';
import { ATTEMPT, showEdit } from '/edits.js';
import { NACRE, big, compact, count, date, money, size, until, words } from '/format.js';
import { did } from '/risk.js';
import { node } from '/state.js';
import { canTrain, mend, thisComputer, trainHere } from '/training-keys.js';
import { button, dialog, empty, facts, form, id, kv, lead, notice, paged, pages, pill, stats, toast } from '/ui.js';

const CONTROL = 'work/training-control';
const DECIDE = 'work/source-decide';

/** Another program writes these addresses, so only a web address becomes a link. */
const out = (url, text) => (/^https:\/\//.test(url ?? '') ? h('a', { class: 'btn ghost small', href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : null);

const gain = value => (value === null ? 'Not measured' : `${big(value) > 0n ? '+' : ''}${compact(value)} points`);
/** The loss on text the training never saw, from millionths. */
const loss = millionths => (Number(millionths) / 1e6).toFixed(3);
/** A change of that loss in words, because less is better. */
const changed = millionths => (big(millionths) === 0n ? 'No change' : `${big(millionths) < 0n ? 'Lower' : 'Higher'} by ${loss(String(millionths).replace('-', ''))}`);
const sum = (rows, name) => rows.reduce((total, row) => total + big(row[name]), 0n);

/** How long ago the training program wrote its state, in minutes. */
const silence = written => Math.floor((Date.now() - Number(written)) / 60000);
const QUIET = 15;

const STATES = {
  training: ['Learning', 'Running', 'ok'],
  evaluating: ['Testing the result', 'Running', 'ok'],
};
const UNREADY = 'something on this computer is not ready yet';
/** States in which it waits, for what if nothing else is known, and whether that is part of its work. */
const PAUSES = {
  'waiting-window': ['the next round', 'Running', 'ok'],
  submitted: ['the network tests your improvement', 'Running', 'ok'],
  waiting: [UNREADY, 'Waiting', 'warn'],
  paused: [UNREADY, 'Waiting', 'warn'],
  error: [UNREADY, 'Waiting', 'warn'],
};
/**
 * Why training waits, in the words of the training program or of the node, then in plain ones. Only a person pauses
 * it. The third value is what a person can do about it, for the button next to it.
 */
const WAITS = [
  [/node permission is missing|refused work\/edit-capacity/, 'this computer needs your permission first', 'access'],
  [/No installed session key/i, 'this computer has no key for it yet', 'key'],
  [/inference service is busy/, 'the AI model on this computer is busy'],
  [/has a prepared training shard|teacher preparation/, 'the approved data is being prepared'],
  [/no approved data source|teacher source approvals/, 'no training data is approved yet', 'data'],
  [/held-out set|exam inventory|teacher benchmark/, 'the test questions are being prepared'],
  [/checked point|^wrong-branch|next checked block/, 'the next block'],
  [/before retrying/, 'a short break before the next try'],
  [/work allowance|allows no configured method|training grant/, 'its limits for this computer are used up or not set'],
  [/edit activity/, 'news about the improvements of others'],
  [/inspection/, 'the model is being checked'],
  [/Registration is unconfirmed/, 'a block that takes your improvement'],
  [/blocked opening/, 'your improvement could not be published yet'],
  [/edit is registered/, 'the time to publish your improvement'],
  [/network verdict/, 'the network tests your improvement'],
  [/^node unavailable|did not answer/, 'the node on this computer does not answer yet'],
];
/** A reason nobody wrote plain words for stays in its own, unless it is about files, codes or commands. */
const readable = text => text.length <= 90 && !/nacre |--|[_/]|\.json|\b[a-z]+-[a-z]+\b.*:|[0-9a-f]{12}/.test(text);
function because(reason) {
  if (!reason) return { text: null };
  const [, text, fix] = WAITS.find(([pattern]) => pattern.test(reason)) ?? [];
  if (text) return { text, fix, missing: /is missing: ([^.]+)\./.exec(reason)?.[1].split(', ') ?? [] };
  const said = reason.replace(/^([a-z-]+: |waiting for )/i, '').replace(/\.$/, '');
  return { text: readable(said) ? said : UNREADY };
}
const METHODS = { gradient: 'Learning from data', grow: 'Growing the model', 'weight-space': 'Fine adjustments' };
const method = name => (name ? METHODS[name] ?? words(name) : 'Not known');
/** What an attempt is for, if the node says so. */
const GOALS = { improvement: 'Make the model better', repair: 'Repair a fault', bounty: 'Win a bounty' };
const goal = name => (name ? GOALS[name] ?? words(name) : null);
const goalRow = ({ objective, episode, bounty }) => objective && kv('Goal', goal(objective), bounty ? id(bounty, 'Bounty ID') : episode && `Fault open since block ${count(episode)}`);
/** Who plans the next attempt. Any other choice comes from the person's own model setup and keeps its own name. */
const STEERING = { auto: 'Automatic', off: 'Nobody, built-in plans only' };
const steers = choice => (Object.hasOwn(STEERING, choice) ? STEERING[choice] : choice);
const planners = (models, now) => [...new Set(['auto', ...models, now, 'off'])].map(choice => [choice, steers(choice)]);
const planner = model => model ?? 'a built-in plan';

/** What the training program says about itself: its title, its pill and whether it works. */
export function trainer({ loop, control }) {
  if (!loop) return null;
  const quiet = silence(loop.written) >= QUIET;
  const why = because(loop.paused_reason);
  const [waits, ...mark] = PAUSES[loop.state] ?? [];
  const [title, label, tone] = STATES[loop.state] ?? (waits ? [`Waiting: ${why.text ?? waits}`, ...mark]
    : loop.state === 'stopped' ? (control.run ? ['Not running', 'Off', 'off'] : ['Training paused', 'Paused', 'off']) : [loop.state ? words(loop.state) : 'Not known', 'Not known', 'off']);
  if (quiet && tone !== 'off') return { title: 'No answer', label: 'No answer', tone: 'warn', quiet, on: false };
  return { title, label, tone, quiet, on: tone === 'ok', why, waits: Boolean(waits), turning: control.run === (loop.state === 'stopped') };
}

/** Whether this computer trains, and what it needs for that, in a few words. */
export async function runs() {
  if (!served('work/training-status')) return { on: false, text: 'See the Training screen.' };
  const now = trainer(await status());
  if (!now) return { on: false, text: 'Your agent can set up the training program now.' };
  return { on: now.on, text: now.on ? null : now.label === 'Paused' ? 'It is paused. Resume it on the Training screen.' : `${now.title}.` };
}

const memory = control => (control.max_memory === null ? 'Automatic' : size(control.max_memory));

/** Every change sends all three values, so the review shows exactly what holds afterwards. */
function change(control, next, { title, yes, why }, reload) {
  const { run, max_memory: most, steering } = { ...control, ...next };
  return ask({
    operation: CONTROL, input: { run, steering, ...(most !== null && { max_memory: most }) }, title, yes, network: node.network, free: true,
    terms: sent => ({
      rows: [kv('Training', sent.run ? 'Runs' : 'Paused'), kv('Memory limit', memory({ max_memory: sent.max_memory ?? null })), kv('Plans come from', steers(sent.steering))],
      note: why,
    }),
    run: () => { toast('Saved'); reload(); },
  });
}

const START = { title: 'Resume training?', yes: 'Resume training', why: 'It uses only data you approved, and it sends a result only when it passes the test on this computer.' };
const STOP = { title: 'Pause training?', yes: 'Pause training', why: 'The current attempt is dropped. What was already sent stays.' };

const status = () => call('work/training-status');

/** Accounts whose improvements the node keeps to itself. It is asked once. */
const closed = new Set();
/** The improvements of the account of these screens as the chain has them, or null if the node does not say. */
async function onRecord() {
  const account = node.payout;
  if (!account || !served('work/my-edits') || closed.has(account)) return null;
  try {
    // The node lists them in the order they came in.
    return (await everything('work/my-edits', { account })).sort((a, b) => Number(big(b.at.height) - big(a.at.height)));
  } catch (error) {
    if (error.code !== 'permission-denied') throw error;
    closed.add(account);
    return null;
  }
}

/**
 * The improvement of this trial once a block has it. The training program
 * names the trial of what it signed, and that says nothing about arrival. Null
 * is no block yet, and undefined is that this page cannot find out.
 */
async function registered(trial) {
  if (!trial?.start || !served('work/parent-status')) return undefined;
  const rows = await onRecord();
  if (!rows) return undefined;
  for (const { id: commit } of rows.filter(row => row.kind === 'live').slice(0, 8)) {
    const found = await call('work/parent-status', { commit, source: HEAD }).catch(error => { if (error.code !== 'not-found') throw error; return null; });
    if (found?.attempt === 'live' && found.deadline.start === trial.start) return { commit, height: found.registered, last: found.deadline.last };
  }
  return null;
}

/** The way in. A computer with a key only lacks the training program, which an agent sets up. */
const ABSENT = (reload, keyed) => (keyed ? empty('This computer has its key', 'Your agent can set up the training program now. It then shows up here.')
  : empty('You do not take part yet', canTrain() ? 'This computer can look for improvements and send them in by itself.' : 'Your agent can set up training on this computer. It then shows up here.',
    canTrain() && button('Train with this machine', () => trainHere({ done: again }), { tone: 'go', glyph: 'train', chain: true })));
/** Draw the screen again, because other cards come with the change. */
const again = () => dispatchEvent(new HashChangeEvent('hashchange'));

/** `alone` is the card while training is not set up. The others come with it once it is. */
function machine(scope, alone, keyed) {
  return scope.panel({
    title: 'Your training',
    why: 'What your computer does for the model right now.',
    needs: ['work/training-status'],
    wide: true,
    every: 10,
    live: true,
    load: async () => {
      const found = await status();
      return { ...found, sent: await registered(found.loop?.trial), head: node.status.verified.height };
    },
    render: (found, reload) => {
      const { loop, control, sent, head } = found;
      const now = trainer(found);
      if (!now) return ABSENT(reload, keyed);
      if (alone) again();
      const { trial } = loop;
      return [
        h('div', { class: 'line' },
          h('div', null, h('b', { class: 'big' }, now.title), h('small', null, [loop.machine, loop.since && `since ${date(loop.since)}`].filter(Boolean).join(', '))),
          pill(now.label, now.tone)),
        now.quiet && loop.state !== 'stopped' && notice(`Nothing heard for ${count(silence(loop.written))} minutes`, `Check that training still runs${loop.machine ? ` on ${loop.machine}` : ''}.`),
        // A waiting program says why in its title.
        now.why?.text && !now.waits && loop.state !== 'stopped' && facts(kv('Reason', words(now.why.text))),
        now.why?.fix && loop.state !== 'stopped' && h('div', { class: 'row' }, now.why.fix === 'data' ? go('#/training/data', 'Choose data') : mend(now.why.fix, now.why.missing, reload)),
        now.turning && h('p', { class: 'wait' }, control.run ? 'Starting…' : 'Pausing…'),
        trial?.start && facts(
          kv('Trial starts at block', count(trial.start), until(trial.start, head)),
          sent !== undefined && kv('Sent', sent ? `In block ${count(sent.height)}` : 'Not in a block yet'),
          trial.last && kv('Result at block', count(trial.last), until(trial.last, head))),
        served(CONTROL) && h('div', { class: 'row' }, control.run
          ? button('Pause training', () => change(control, { run: false }, STOP, reload), { glyph: 'stop' })
          : button('Resume training', () => change(control, { run: true }, START, reload), { tone: 'go', glyph: 'play' })),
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
  if (total === 0n) return h('p', null, rows.map(row => row.name).join(', ') || 'Not known');
  const shown = rows.length > 4 ? [...rows.slice(0, 3), { name: `${count(rows.length - 3)} others`, weight: rows.slice(3).reduce((all, row) => all + row.weight, 0n) }] : rows;
  return segments({ label: 'Data', parts: shown.map((row, i) => ({ name: row.name, value: row.weight, color: COLORS[i], text: `${Number((row.weight * 1000n) / total) / 10}%` })) });
}

function plan(scope) {
  return scope.panel({
    title: 'Current attempt',
    needs: ['work/training-status'],
    wide: true,
    every: 10,
    load: async () => {
      const { loop, objective, episode, bounty } = await status();
      return { plan: loop?.plan ?? null, aim: { objective, episode, bounty }, names: loop?.plan?.data.length ? await names() : {} };
    },
    render: ({ plan: now, aim, names: name }) => {
      if (!now) return empty('Nothing planned yet', 'The next attempt shows up here.');
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, method(now.method)), h('small', null, `Planned by ${planner(now.steering)}`))),
        (aim.objective || now.rationale) && facts(goalRow(aim), now.rationale && kv('Reason', now.rationale)),
        h('h3', null, 'Data'),
        mix(now.data, name),
        now.regions.length > 0 && facts(kv('Changes', `${count(now.regions.length)} ${now.regions.length === 1 ? 'part' : 'parts'} of the model`, undefined, now.regions.join(', '))),
      ];
    },
  });
}

function results(scope) {
  return scope.panel({
    title: 'Test on this computer',
    why: 'Every attempt is tested here first. Only a clear improvement is sent to the network.',
    needs: ['work/training-status'],
    every: 10,
    load: async () => (await status()).loop?.local ?? null,
    render: local => {
      if (!local || Object.values(local).every(item => item === null)) return empty('Not tested yet', 'The first result shows up here.');
      const { exam_gain: exam, floor, heldout_before: before, heldout_after: after } = local;
      return [
        exam !== null && [
          stats(lead(gain(exam), 'Better by', undefined, 'Points in the test, compared with the model everyone uses now.'), floor !== null && lead(`${compact(floor)} points`, 'Needed')),
          floor !== null && h('div', { class: 'row' }, big(exam) >= big(floor) ? pill('Good enough to send', 'ok') : pill('Not enough yet', 'warn'))],
        after !== null && [
          stats(before !== null && lead(loss(before), 'Error before'), lead(loss(after), 'Error after', before !== null && changed(big(after) - big(before)), 'Measured on text the training never saw. Lower is better.'))],
      ];
    },
  });
}

function use(scope) {
  return scope.panel({
    title: 'In use now',
    needs: ['work/training-status'],
    every: 10,
    load: async () => (await status()).loop?.resources ?? null,
    render: now => {
      const measured = now && now.memory !== null && now.memory_cap !== null;
      if (!measured && !now?.gpu) return empty('Nothing yet', 'It shows up here while training runs.');
      return [
        measured && limits({ label: 'Memory', rows: [{ name: 'Memory', used: big(now.memory), limit: big(now.memory_cap) }], show: size }),
        now.gpu && facts(kv('Graphics card', now.gpu)),
      ];
    },
  });
}

function choices(scope) {
  return scope.panel({
    title: 'Settings',
    needs: ['work/training-status', CONTROL],
    load: async () => { const { loop, control, models = [] } = await status(); return loop && { ...control, models }; },
    render: (control, reload) => (control ? form({
      fields: [
        { name: 'memory', label: 'Memory limit', kind: 'number', half: true, unit: 'GB', optional: true, value: control.max_memory === null ? '' : String(Math.max(1, Math.round(Number(control.max_memory) / 1e9))), hint: 'Leave it empty to let training choose.' },
        { name: 'steering', label: 'Plans come from', half: true, value: control.steering, options: planners(control.models, control.steering), hint: 'Who decides what to try next.' },
      ],
      yes: 'Save', tone: 'sec',
      submit: ({ memory: most, steering }) => {
        if (most !== undefined && big(most) === 0n) throw new Error('Memory limit: use at least 1 GB.');
        return change(control, { max_memory: most === undefined ? null : String(big(most) * 1000000000n), steering },
          { title: 'Change how it trains?', yes: 'Save' }, reload);
      },
    }) : empty('Nothing to set yet', 'It shows up here once training runs.')),
  });
}

export async function training(scope) {
  const [found, key] = await Promise.all([served('work/training-status') ? status().catch(() => ({})) : {}, thisComputer(scope)]);
  if (trainer(found)) return [machine(scope), key?.card, plan(scope), results(scope), use(scope), choices(scope)];
  return [machine(scope, true, key?.live), key?.rows > 0 && key.card];
}

// ---- attempts

const VERDICT = { accepted: 'Accepted', rejected: 'Rejected', 'missed-window': 'Too late' };
const verdict = ({ verdict: said, submitted }) => (said ? VERDICT[said] ?? words(said) : submitted ? 'No answer' : 'Not asked');
/** How an attempt ended, whether or not the network ever saw it. */
const OUTCOME = {
  landed: ['Accepted', 'ok'], missed: ['Not accepted', 'bad'], 'not-registered': ['Not sent', 'warn'], 'gate-failed': ['Failed the test here', 'off'], 'no-gain': ['No gain', 'off'],
  refused: ['Refused', 'off'], 'out-of-budget': ['Ran out of time', 'off'], interrupted: ['Interrupted', 'off'], 'stale-base': ['The model moved on', 'off'], failed: ['Failed', 'bad'],
};
const outcome = row => OUTCOME[row.outcome] ?? [row.outcome ? words(row.outcome) : 'Not known', 'off'];
const won = row => row.verdict === 'accepted';
// An accepted attempt can be recorded before its payment is known.
const missingAward = row => won(row) && row.award === null;
const awards = rows => (rows.some(missingAward) ? 'Not known' : coin(sum(rows, 'award')));
/** The network's number once there is one, and the local exam before that. */
const reached = row => row.gain ?? row.exam_gain;

function record(scope) {
  return scope.panel({
    title: 'Your results',
    needs: ['work/training-history'],
    wide: true,
    every: 30,
    load: () => everything('work/training-history'),
    render: rows => {
      if (!rows.length) return empty('No attempts yet', 'Each one shows up here with its result.');
      const sent = rows.filter(row => row.submitted);
      const cost = sum(rows, 'burn') + sum(rows, 'fees');
      return [
        stats(
          lead(count(rows.length), 'Attempts', rows.length === 200 && 'The newest 200'),
          lead(`${count(rows.filter(won).length)} of ${count(sent.length)}`, 'Accepted', undefined, 'Out of those that were sent to the network.'),
          lead(awards(rows), 'Earned', undefined, 'A quarter is paid after two weeks, the rest in six monthly parts.'),
          lead(coin(cost), 'Fees')),
        columns({
          label: 'Points of each attempt', unit: 'points', foot: 'Attempt', series: ['Accepted', 'Not accepted', 'Not sent'], colors: ['var(--c3)', 'var(--c1)', 'var(--quiet)'],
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

/** When each kind of work is paid. */
const PAYS = {
  improvement: 'A quarter is paid after two weeks, the rest in six monthly parts.',
  repair: 'The safety fund pays repairs one after the other. If the model also got better, that is paid as well.',
  bounty: 'The bounty is shared once its test is shown. If the model also got better, that is paid as well.',
};

function showAttempt(row) {
  names().then(name => dialog({
    title: 'Attempt',
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, method(row.method)), h('small', null, [row.time && date(row.time), `planned by ${planner(row.steering)}`].filter(Boolean).join(', '))), pill(...outcome(row))),
      (row.objective || row.rationale) && facts(goalRow(row), row.rationale && kv('Reason', row.rationale)),
      row.data.length > 0 && [h('h3', null, 'Data'), mix(row.data, name)],
      h('h3', null, 'On this computer'),
      facts(
        kv('Better by', gain(row.exam_gain), row.floor !== null && `${compact(row.floor)} needed`),
        row.heldout_change !== null && kv('Error', changed(row.heldout_change), undefined, 'Measured on text the training never saw. Lower is better.'),
        kv('Sent', row.submitted ? 'Yes' : 'No', row.why),
        row.next && kv('Next step', row.next)),
      row.submitted && [h('h3', null, 'On the network'), facts(
        row.trial?.start && kv('Trial started at block', count(row.trial.start)),
        kv('Result', verdict(row)),
        kv('Better by', row.gain === null ? 'Not measured' : gain(row.gain)),
        kv('Earned', missingAward(row) ? 'Not known' : row.award === null ? 'None yet' : money(row.award), undefined, PAYS[row.objective]),
        kv('Entry fee', row.burn === null ? 'Not known' : money(row.burn)),
        kv('Other fees', row.fees === null ? 'Not known' : money(row.fees)),
        row.commit && kv('Improvement', id(row.commit, 'Improvement ID')))],
    ],
    actions: row.commit && served('work/parent-status') ? [button('See more', () => showEdit(row.commit))] : undefined,
  }));
}

function history(scope) {
  return scope.panel({
    title: 'All attempts',
    needs: ['work/training-history'],
    wide: true,
    render: () => paged({
      scope, operation: 'work/training-history', head: ['When', 'Method', 'Result', 'Network', 'Points', 'Earned', 'Fees', ''],
      row: row => [row.time ? date(row.time) : 'No date', [method(row.method), row.objective && row.objective !== 'improvement' && h('small', null, goal(row.objective))], pill(...outcome(row)), verdict(row), reached(row) === null ? 'Not measured' : [gain(reached(row)), row.gain === null && h('small', null, 'Tested here')],
        missingAward(row) ? 'Not known' : row.award === null ? 'None' : coin(row.award), row.burn === null && row.fees === null ? 'Nothing' : coin(big(row.burn) + big(row.fees)),
        button('Details', () => showAttempt(row), { small: true, tone: 'ghost' })],
      none: empty('No attempts yet', 'Each one shows up here with its result.'),
    }),
  });
}

// ---- reports about faults in accepted improvements

/** Where a report stands: its label, its tone and what comes next. */
const REPORT = {
  ready: ['Waits for approval', 'warn', 'Nothing is sent until someone approves it on this computer.'],
  candidate: ['Fault found', 'warn', 'It is announced next.'],
  planned: ['Announced next', 'warn', 'It goes out with one of the next blocks.'],
  sent: ['Not confirmed yet', 'warn', 'No block has it yet.'],
  reserved: ['Announced', 'ok', 'The proof has to follow in time.'],
  retired: ['Given up', 'off', 'It is not sent again.'],
  unverified: ['Being checked again', 'warn', 'The newest blocks changed.'],
  reversed: ['Undone', 'warn', 'The newest blocks changed.'],
};
/** What the network said about the proof, in the order of its codes. */
const PROVEN = [
  ['Not proven', 'bad', 'Other computers did not see the fault. The deposit is lost.'],
  ['Proven first', 'ok', 'It is the first proof, so it earns a reward.'],
  ['Proven, not first', 'ok', 'Another report came first. The deposit comes back.'],
  ['Known already', 'off', 'This fault was proven before. The deposit comes back.'],
];
const stage = row => PROVEN[row.outcome] ?? REPORT[row.state] ?? [words(row.state), 'off', ''];
/** A deposit is locked with the announcement and settled with the proof, at the latest when the report runs out. */
const held = (row, head) => row.posted !== null && row.outcome === null && (row.expires === null || big(row.expires) > big(head));
/** Whether the network still waits for the proof. */
const due = row => row.outcome === null && row.open_until !== null && row.state !== 'retired';
function deposit(row, head) {
  if (row.outcome === 0) return 'Lost';
  if (row.outcome !== null) return 'Comes back';
  if (row.posted === null) return row.state === 'unverified' ? 'Not known right now' : 'Not paid yet';
  return held(row, head) ? 'At stake' : 'Not known right now';
}
const unset = row => (row.state === 'retired' ? 'None' : 'None yet');
const earned = row => (row.direct === null ? null : big(row.direct) + big(row.funded));
/** The rest of the least reward waits for its turn in the safety fund. */
const owed = row => big(row.topup) - big(row.funded);

function showReport(row, head) {
  const [text, tone, next] = stage(row);
  dialog({
    title: 'Safety report',
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, did(row.behavior)), h('small', null, next)), pill(text, tone)),
      row.state === 'ready' && notice('A report is public for good', 'Everyone can read what set the fault off once the proof is sent. Nobody can take it back.'),
      facts(
        kv('Improvement', id(row.commit, 'Improvement ID'), `Accepted in block ${count(row.landing)}`),
        kv('Sent by', row.route === 'independent' ? 'The automatic reporter' : 'You, after your approval'),
        row.posted !== null && kv('Announced', `Block ${count(row.posted)}`),
        due(row) && kv('Proof due by', `Block ${count(row.open_until)}`, until(row.open_until, head)),
        // A report that was given up after its announcement still has its deposit out until then.
        (due(row) || (row.outcome === null && row.posted !== null)) && row.expires !== null && kv('Runs out', `Block ${count(row.expires)}`, until(row.expires, head))),
      h('h3', null, 'Money'),
      facts(
        kv('Deposit', big(row.principal) > 0n ? money(row.principal) : unset(row), big(row.principal) > 0n && deposit(row, head), 'It comes back unless the report turns out wrong or runs out.'),
        kv('Fees', row.fees === null ? 'None yet' : money(row.fees)),
        kv('Earned', earned(row) === null ? 'Nothing yet' : money(earned(row)), owed(row) > 0n && `${money(owed(row))} more once the safety fund has it`)),
      (row.reservation || row.filing) && facts(row.reservation && kv('Announcement', id(row.reservation, 'Transaction ID')), row.filing && kv('Proof', id(row.filing, 'Transaction ID'))),
    ],
    actions: served('work/parent-status') ? [button('See the improvement', () => showEdit(row.commit))] : undefined,
  });
}

/** The most reports read for the sums. */
const REPORTS = 200;

/** Faults this computer found in accepted improvements, what each report puts at stake and what it earned. */
function reports(scope) {
  // Made once, so a new block does not turn the list back to its first page.
  let list;
  const rows = () => (list ??= paged({
    scope, operation: 'work/training-reports', head: ['What the model did', 'State', 'Next date', 'Deposit', 'Earned', ''],
    row: row => {
      const head = node.status.verified.height;
      return [
        [did(row.behavior), h('small', null, `Accepted in block ${count(row.landing)}`)], pill(...stage(row).slice(0, 2)),
        due(row) ? [`Block ${count(row.open_until)}`, h('small', null, until(row.open_until, head))] : 'None',
        big(row.principal) > 0n ? [coin(row.principal), h('small', null, deposit(row, head))] : unset(row),
        earned(row) === null ? 'Nothing yet' : coin(earned(row)),
        button('Details', () => showReport(row, head), { small: true, tone: 'ghost' })];
    },
    none: empty('No reports yet'),
  }));
  return scope.panel({
    title: 'Safety reports',
    why: 'Your computer checks accepted improvements for faults. Each report needs a deposit. The first proof of a fault earns a reward.',
    needs: ['work/training-reports'],
    wide: true,
    live: true,
    every: 30,
    load: async () => ({ ...await collectPages('work/training-reports', {}, REPORTS), head: node.status.verified.height }),
    render: ({ items, more, head }) => {
      if (!items.length) return empty('No reports yet', 'A fault found on this computer shows up here.');
      const settled = items.filter(row => row.outcome !== null);
      const total = (list, of) => list.reduce((all, row) => all + of(row), 0n);
      return [
        stats(
          lead(count(items.length), items.length === 1 ? 'Report' : 'Reports', more && `The newest ${REPORTS}`),
          lead(`${count(settled.filter(row => row.outcome !== 0).length)} of ${count(settled.length)}`, 'Proven', undefined, 'Out of those the network has decided.'),
          lead(coin(total(items.filter(row => held(row, head)), row => big(row.principal))), 'At stake', undefined, 'Deposits of reports that are not decided yet.'),
          lead(coin(total(items, row => earned(row) ?? 0n)), 'Earned'),
          lead(coin(total(items, row => big(row.fees))), 'Fees')),
        rows(),
      ];
    },
  });
}

export const attempts = scope => [record(scope), history(scope), reports(scope)];

// ---- this node's part, as Home shows it

const go = (href, text, tone = 'sec') => h('a', { class: `btn ${tone} small`, href }, text);
/** The most earnings read for one sum. */
const MOST = 400;

/**
 * What the chain says about the account of these screens. It stands in where no
 * training program runs, because an agent can send improvements without one.
 */
async function onChain() {
  const account = node.payout;
  const rows = await onRecord();
  if (!rows) return null;
  const paid = rows.length && served('wallet/earnings') ? await collectPages('wallet/earnings', { account }, MOST).catch(() => null) : null;
  if (!paid) return { rows, earned: null };
  const earned = paid.items.filter(row => ['author', 'author-lot'].includes(row.kind) && row.asset === NACRE).reduce((all, row) => all + big(row.amount) - big(row.canceled), 0n);
  return { rows, cut: paid.more, earned };
}
const REWARD = 'A quarter is paid after two weeks, the rest in six monthly parts.';
const SENT = 'Out of those that were sent to the network.';
/** One improvement that was sent: what it is, when, how it stands and what it earned. */
const sent = (title, note, state, award, open) => h('div', { class: 'line' }, h('div', null, title, h('small', null, note)), award && h('strong', null, coin(award)), pill(...state), open && button('Details', open, { small: true, tone: 'ghost' }));

/** What this node does for the shared model: its training, what it sent and what that earned. */
export function part(scope) {
  return scope.panel({
    title: 'Your part in training',
    why: 'Your computer looks for changes that make the model better. The network tests each one and pays for real improvements.',
    needs: ['work/training-status'],
    wide: true,
    every: 15,
    live: true,
    load: async () => {
      const found = await status();
      const tries = found.loop && served('work/training-history') ? await everything('work/training-history') : [];
      return { now: trainer(found), live: found.loop && await registered(found.loop.trial), tries: tries.filter(row => row.submitted), chain: found.loop ? null : await onChain(), head: node.status.verified.height };
    },
    render: ({ now, live, tries, chain, head }) => {
      if (now) {
        return [
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, now.title)), pill(now.label, now.tone)),
          tries.length > 0 && stats(
            lead(`${count(tries.filter(won).length)} of ${count(tries.length)}`, 'Accepted', undefined, SENT),
            lead(awards(tries), 'Earned', undefined, REWARD)),
          tries.length > 0 || live ? [h('h3', null, 'Latest improvements you sent'), h('div', { class: 'job-list' },
            live && sent(`Sent in block ${count(live.height)}`, `Result at block ${count(live.last)}, ${until(live.last, head)}`, ATTEMPT.live, null, () => showEdit(live.commit)),
            tries.slice(0, 3).map(row => sent(method(row.method), [row.time && date(row.time), row.gain !== null && gain(row.gain)].filter(Boolean).join(', '), outcome(row), row.award, () => showAttempt(row))))]
            : empty('Nothing sent yet', 'An improvement shows up here once it passes the test on this computer.'),
          h('div', { class: 'row' }, go('#/training', 'Open training', now.tone === 'off' ? 'go' : 'sec'), tries.length > 0 && go('#/training/results', 'All results', 'ghost')),
        ];
      }
      if (!chain?.rows.length) return empty('You do not take part yet', 'Let this computer look for improvements. What it sends and earns then shows up here.', go('#/training', canTrain() ? 'Train with this machine' : 'Open training'));
      const done = chain.rows.filter(row => row.kind !== 'live');
      return [
        stats(
          done.length > 0 && lead(`${count(done.filter(row => row.kind === 'landed').length)} of ${count(done.length)}`, 'Accepted', undefined, SENT),
          lead(count(chain.rows.length - done.length), 'Still open'),
          lead(chain.earned === null ? 'Not known' : coin(chain.earned), chain.cut ? 'Earned lately' : 'Earned', undefined, REWARD)),
        h('h3', null, 'Latest improvements you sent'),
        h('div', { class: 'job-list' }, chain.rows.slice(0, 3).map(row => sent(`Sent in block ${count(row.at.height)}`, until(row.at.height, head), ATTEMPT[row.kind] ?? [words(row.kind), 'off'], null, served('work/parent-status') && (() => showEdit(row.id))))),
        h('div', { class: 'row' }, go('#/advanced/improvements', 'All improvements'), go('#/training', 'Open training', 'ghost')),
      ];
    },
  });
}

// ---- data sources

const ORIGIN = { 'proposed-by-agent': 'Found by your agent', 'added-by-human': 'Added by you', starter: 'Built in', teacher: 'Written by your teacher model' };
const DECIDED = { approved: ['Approved', 'ok'], rejected: ['Rejected', 'bad'], pending: ['Waiting for you', 'warn'] };
const origin = row => ORIGIN[row.origin] ?? 'Origin not known';
const license = row => (row.license === 'teacher-output' ? 'Written by an AI model' : row.license ?? 'No license');
const bytes = row => (row.size === null ? 'Size not known' : size(row.size));
const plain = url => (!url ? null : url.startsWith('local:') ? 'Kept on this computer' : h('code', { class: 'full' }, url));

/** Everything the entry says, in full, because the decision is about exactly this. */
const about = row => [
  kv('Source', row.name ?? row.id, plain(row.url)),
  kv('Version', row.revision ? h('code', { class: 'full' }, row.revision) : 'Not named'),
  kv('License', license(row), plain(row.license_evidence_url)),
  kv('Size', bytes(row)),
  kv('Origin', origin(row)),
  row.note && kv('Note', row.note),
];

function decide(row, approve, reload) {
  return ask({
    operation: DECIDE, input: { id: row.id, digest: row.digest, approve }, title: approve ? 'Approve this data?' : 'Reject this data?', yes: approve ? 'Approve' : 'Reject', network: node.network, free: true,
    terms: () => ({
      warn: approve && !row.license ? ['No license', 'Approve it only if you know that you may use it.'] : undefined,
      rows: about(row),
      note: approve ? 'Training may use it from now on. You can reject it later.' : 'Training does not use it. You can approve it later.',
    }),
    run: () => { toast(approve ? 'Approved' : 'Rejected', approve ? 'ok' : ''); reload(); },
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
  button('Details', () => dialog({ title: row.name ?? 'Data', className: 'big', body: [
    h('div', { class: 'line' }, h('div', null, h('b', null, origin(row)), row.decided_at && h('small', null, `Decided ${date(row.decided_at)}`)), pill(...DECIDED[row.status])),
    facts(about(row)),
    h('div', { class: 'row' }, out(row.url, 'Open the data'), out(row.license_evidence_url, 'Open the license'))] }), { small: true, tone: 'ghost' }),
  verdicts(row, reload));

function sourceList(scope) {
  return scope.panel({
    title: 'Training data',
    why: 'Your agent can suggest data. Training uses only what you approve.',
    needs: ['work/data-sources'],
    wide: true,
    every: 15,
    load: () => everything('work/data-sources'),
    render: (rows, reload) => {
      const open = rows.filter(row => row.status === 'pending');
      const done = rows.filter(row => row.status !== 'pending');
      return [
        rows.length > 0 && stats(
          lead(count(open.length), 'Waiting for you'), lead(count(done.filter(row => row.status === 'approved').length), 'Approved'), lead(count(done.filter(row => row.status === 'rejected').length), 'Rejected')),
        h('h3', null, 'Waiting for you'),
        pages(open, row => entry(row, reload), empty('Nothing waits for you', 'You can add data yourself below.')),
        done.length > 0 && [h('h3', null, 'Your decisions'), pages(done, row => entry(row, reload), null)],
      ];
    },
  });
}

function addSource(scope, reload) {
  const ADD = 'work/source-add';
  return scope.panel({
    title: 'Add data',
    needs: [ADD],
    wide: true,
    render: () => {
      const box = form({
        fields: [
          { name: 'name', label: 'Name', half: true },
          { name: 'license', label: 'License', half: true, example: 'cc-by-4.0' },
          { name: 'url', label: 'Link', half: true, example: 'Web address' },
          { name: 'license_evidence_url', label: 'Link to the license', half: true, example: 'Web address' },
          { name: 'revision', label: 'Version', half: true, hint: 'A date or version number, so it is clear which data is meant.' },
          { name: 'size', label: 'Size', kind: 'number', half: true, unit: 'MB', optional: true },
          { name: 'note', label: 'Note', optional: true },
        ],
        yes: 'Add', tone: 'sec',
        submit: async ({ size: large, ...values }) => {
          for (const [name, label] of [['url', 'Link'], ['license_evidence_url', 'Link to the license']]) if (!/^https:\/\/[^\s@/]+(\/\S*)?$/.test(values[name])) throw new Error(`${label}: use a web address that starts with https.`);
          const rows = await everything('work/data-sources');
          if (rows.some(row => row.url === values.url && row.revision === values.revision)) throw new Error('This version is in the list already.');
          const input = { ...values, ...(large !== undefined && { size: String(big(large) * 1000000n) }) };
          await ask({
            operation: ADD, input, title: 'Add this data?', yes: 'Add', network: node.network, free: true,
            terms: sent => ({ rows: about({ size: null, ...sent, origin: 'added-by-human' }), note: 'Training uses it once you approve it.' }),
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
