import { call, collect, served, HEAD } from '/api.js';
import { columns, line, releases } from '/charts.js';
import { h, fill } from '/dom.js';
import { blocks, count, date, size, until, words } from '/format.js';
import { showEdit } from '/edits.js';
import { FULL_SLICE, GREEDY, base64, releaseOf } from '/nbe.js';
import { canReadHeaders, headers, node, release, selection, selects } from '/state.js';
import { button, command, confirm, dialog, empty, failed, finished, form, id, jobName, jobRow, kv, facts, lead, notice, outcome, paged, pill, runningJob, sections, start, stats, toast } from '/ui.js';

function now(scope) {
  return scope.panel({
    title: 'Newest model',
    needs: ['chain/block', 'jobs/read'],
    wide: true,
    live: true,
    load: async () => (await headers([node.status.verified]))[0] ?? null,
    render: head => (head ? [
      stats(
        lead(count(head.improvements), 'Improvements'),
        lead(`Block ${count(head.height)}`, 'Checked at', date(head.time)),
        lead(id(head.model, 'Model ID'), 'Model')),
      served('model/verify') && h('div', { class: 'row' }, button('Check my copy', () => start('model/verify', { source: HEAD }, 'Model check'))),
    ] : empty('Starting model', 'No block has changed the model yet.')),
  });
}

// ---- the release that answers

/** `2,016 blocks, about 14 days` without the blocks. */
const days = value => words(blocks(value).split(', ')[1]);
const redraw = () => dispatchEvent(new HashChangeEvent('hashchange'));
const LEAST = 2016n;
const MOST = 4032n;

/** Why there is no stable release, with what comes next. Nothing else is used in its place. */
export function without({ reason, earliest, checked }) {
  const next = earliest === null ? 'It is not known yet when there will be one.' : `The ${reason === 'too-young' ? 'first' : 'next'} one can be used from block ${count(earliest)}, ${until(earliest, checked.height)}.`;
  return {
    'too-young': ['No stable release yet', next],
    'none-eligible': ['No stable release right now', `Every release that is old enough has a proven fault. ${next}`],
    'missing-data': ['The stable release is not on this node', 'Download it first. No other release is used in its place.'],
    'finality-stop': ['Release selection has stopped', 'New releases can be selected when fork choice resumes.'],
  }[reason] ?? ['No stable release right now', next];
}

const RISK = 'It has not had its two weeks of review, so a fault in it may not be known yet.';

/** Only a person makes this choice, for this page, until it is loaded again. */
function useLatest(now) {
  confirm({
    title: 'Use the newest release?',
    body: [
      notice('Not reviewed long enough', RISK),
      now.selection.warning && h('p', null, now.selection.warning),
      h('p', { class: 'note' }, 'Chat and serving on this page use it until you go back to the stable one or load the page again.'),
    ],
    yes: 'Use newest',
    run: async () => { release.latest = true; redraw(); },
  });
}

function setWait(wait, reload) {
  const box = dialog({
    title: 'Wait before a release is used',
    body: form({
      fields: [{ name: 'wait', label: 'Wait', kind: 'number', unit: 'blocks', value: wait, hint: `From ${count(LEAST)}, about two weeks, to ${count(MOST)}, about four weeks.` }],
      yes: 'Save',
      submit: async ({ wait: chosen }) => {
        if (BigInt(chosen) < LEAST || BigInt(chosen) > MOST) throw new Error(`Use ${count(LEAST)} to ${count(MOST)} blocks.`);
        await call('model/set-wait', { wait: chosen });
        box.close();
        toast(`Releases are used after ${count(chosen)} blocks`);
        reload();
      },
    }),
  });
}

/** Which release chat and serving use, how old it is, and the one way to another. */
export function answering(scope) {
  return scope.panel({
    title: 'Release for chat and serving',
    needs: ['model/selection', 'model/skipped'],
    wide: true,
    live: true,
    load: async () => {
      const [stable, newest] = await Promise.all([selection(false), selection(true)]);
      const skipped = stable.reason === 'finality-stop' ? [] : await collect('model/skipped', {}, 200);
      return { stable, newest, skipped, latest: release.latest };
    },
    render: ({ stable, newest, skipped, latest }, reload) => {
      const { selection: used } = latest ? newest : stable;
      const point = used && releaseOf(used.release);
      const back = button('Back to stable', () => { release.latest = false; redraw(); }, { small: true });
      // Without a stable release the newest one is the way on. A person still chooses it.
      const only = !latest && !stable.selection && stable.reason !== 'finality-stop' && newest.selection;
      const other = newest.selection && button('Use newest', () => useLatest(newest), only ? { tone: 'go' } : { small: true, tone: 'ghost' });
      const missing = stable.reason === 'missing-data' && stable.missing && releaseOf(stable.missing);
      return [
        latest && notice('You chose the newest release', [RISK, used?.warning].filter(Boolean).join(' ')),
        point ? [
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, `Block ${count(point.height)}`), h('small', null, latest ? 'Newest release' : 'Stable release')), latest ? pill('Newest', 'warn') : pill('Stable', 'ok')),
          stats(
            lead(used.age === '0' ? 'New' : days(used.age), 'Age', `${count(used.age)} blocks`),
            lead(days(stable.wait), 'Wait before use', `${count(stable.wait)} blocks`),
            lead(id(used.fingerprint, 'Model ID'), 'Model'))]
          : empty(...without(stable)),
        only && [h('p', null, 'You can use the newest model until then. It is checked, but its review is not over yet.'), h('div', { class: 'row' }, other)],
        stable.reason !== 'finality-stop' && stable.checked.height !== '0' && releases({ head: stable.checked.height, wait: stable.wait, used: point?.height ?? null, skipped }),
        h('div', { class: 'row' },
          missing && served('model/pull') && button('Download the stable release', () => start('model/pull', { source: { height: missing.height } }, `Download of block ${count(missing.height)}`), { small: true }),
          served('model/set-wait') && button('Change the wait', () => setWait(stable.wait, reload), { small: true }),
          latest ? back : !only && other),
        h('p', { class: 'note' }, 'Training always uses the newest model.'),
      ];
    },
  });
}

/** Releases nobody gets by default, because a fault was proven in them. */
function skippedReleases(scope) {
  return scope.panel({
    title: 'Skipped releases',
    needs: ['model/skipped'],
    wide: true,
    render: () => paged({
      scope, operation: 'model/skipped', head: ['Blocks', 'Releases', 'Fault proven', 'Edit', ''],
      row: row => [
        `${count(row.from)} to ${count(row.to)}`, count(BigInt(row.to) - BigInt(row.from) + 1n), [`Block ${count(row.found)}`, h('small', null, row.open ? 'Not repaired yet, so it goes on' : 'Range ended')], id(row.commit, 'Edit ID'),
        served('work/parent-status') && button('Details', () => showEdit(row.commit), { small: true, tone: 'ghost' })],
      none: empty('No release was skipped', 'A release with a proven fault shows up here. Chat and serving never go back to it.'),
    }),
  });
}

/** Sampled evenly over the chain, so the cost stays the same as it grows. */
function progress(scope) {
  if (!canReadHeaders()) return null;
  return scope.panel({
    title: 'Improvements over the chain',
    wide: true,
    every: 60,
    load: () => {
      const top = Number(node.status.head.height);
      const points = Math.min(32, top);
      return headers(Array.from({ length: points }, (_, i) => Math.max(1, Math.round(top - (i * (top - 1)) / Math.max(1, points - 1)))));
    },
    render: rows => (rows.length > 1
      ? line({ label: 'Accepted improvements by block', unit: 'improvements', points: rows.map(row => ({ x: Number(row.height), y: Number(row.improvements), notes: [[date(row.time), '']] })) })
      : empty('Not enough blocks yet', 'The chart starts with the second block.')),
  });
}

function gains(scope) {
  if (!canReadHeaders()) return null;
  return scope.panel({
    title: 'Gain of recent blocks',
    wide: true,
    live: true,
    load: () => {
      const top = Number(node.status.verified.height);
      return headers(Array.from({ length: Math.min(48, top) }, (_, i) => top - i));
    },
    render: rows => (rows.some(row => row.gain !== '0') ? gainChart(rows.map(row => ({ height: row.height, gain: row.gain, note: date(row.time) })))
      : empty('No gains in these blocks', 'A bar shows up for each accepted improvement.')),
  });
}

/** Blocks without a gain keep their place, so distance on the axis is time. */
const gainChart = rows => columns({
  label: 'Gain by block', unit: 'ticks', series: ['Gain'],
  rows: rows.map(({ height, gain, note }) => ({ from: Number(height), to: Number(height), parts: [Number(gain)], notes: note ? [[note, '']] : [] })),
});

function shape(scope) {
  return scope.panel({
    title: 'Shape',
    needs: ['compute/budget'],
    wide: true,
    load: async () => (await collect('compute/budget', { source: HEAD }, 1200)).filter(row => row.name.startsWith('model.')),
    render: rows => {
      const all = Object.fromEntries(rows.map(row => [row.name, row.value]));
      const layers = Number(all['model.layers'] ?? 0);
      const of = (i, name) => all[`model.layer.${i}.${name}`];
      return [
        stats(lead(count(layers), 'Layers'), lead(count(all['model.H'] ?? 0), 'Width'), lead(count(Array.from({ length: layers }, (_, i) => BigInt(of(i, 'experts.enabled') ?? 0)).reduce((a, b) => a + b, 0n)), 'Experts in use')),
        layers > 0 && [h('p', { class: 'caption' }, 'Feed-forward width of each layer'), columns({
          label: 'Feed-forward width by layer', unit: 'channels', foot: 'Layer', series: ['Width'],
          rows: Array.from({ length: layers }, (_, i) => ({
            from: i, to: i, parts: [Number(of(i, 'feed-forward.width') ?? 0)],
            notes: [
              [of(i, 'attention.sparse') ? 'Sparse attention' : 'Linear attention', ''],
              of(i, 'experts.allocated') !== '0' && [`${count(of(i, 'experts.enabled') ?? 0)} of ${count(of(i, 'experts.allocated') ?? 0)} experts in use`, ''],
              of(i, 'bypass') === '1' && ['Layer is bypassed', ''],
            ].filter(Boolean),
          })),
        })],
      ];
    },
  });
}

function versions(scope) {
  const table = h('div');
  const show = source => fill(table, paged({
    operation: 'chain/blocks', input: { source }, head: ['Block', 'Time', 'Model', 'Change', ''],
    expand: async items => (await headers(items)).reverse(),
    row: row => [count(row.height), date(row.time), id(row.model, 'Model ID'), row.gain === '0' ? 'None' : `${count(row.gain)} ticks better`,
      h('div', { class: 'row tight' },
        served('model/update') && button('Install', () => start('model/update', { to: { height: row.height } }, `Install of block ${count(row.height)}`), { small: true, tone: 'ghost' }),
        served('model/diff') && row.height !== node.status.verified.height && button('Compare with newest', () => compare(row.height, node.status.verified.height), { small: true, tone: 'ghost' }))],
    none: empty('No versions yet', 'The first one appears with the first block.'),
  }));
  return [
    gains(scope),
    scope.panel({
      title: 'Compare two versions',
      needs: ['model/diff', 'jobs/page'],
      wide: true,
      render: () => form({
        fields: [
          { name: 'from', label: 'From block', kind: 'number', half: true, value: String(Math.max(0, Number(node.status.verified.height) - 100)) },
          { name: 'to', label: 'To block', kind: 'number', half: true, value: node.status.verified.height },
        ],
        yes: 'Compare', tone: 'sec',
        submit: ({ from, to }) => compare(from, to),
      }),
    }),
    scope.has('Versions', 'chain/blocks', 'chain/block', 'jobs/read') && scope.panel({
      title: 'Versions',
      wide: true,
      render: () => { show({ height: node.status.verified.height }); return table; },
    }),
  ];
}

/** The rows of a comparison: every block between, then what changed overall. */
async function compare(from, to) {
  if (BigInt(from) >= BigInt(to)) throw new Error('Choose an older block to compare from.');
  if (BigInt(to) - BigInt(from) > 1024n) throw new Error('Compare at most 1,024 blocks at a time.');
  const { job_id: job } = await call('model/diff', { from: { height: from }, to: { height: to }, limit: 100 });
  const rows = await collect('jobs/page', { job_id: job }, 1100);
  const blocks = rows.filter(row => row.kind === 'block');
  const changed = rows.find(row => row.kind === 'fields');
  const better = blocks.filter(row => row.amount !== '0');
  dialog({
    title: `Block ${count(from)} to ${count(to)}`,
    className: 'big',
    body: [
      stats(
        lead(count(better.length), 'Improvements'),
        lead(count(better.reduce((sum, row) => sum + BigInt(row.amount), 0n)), 'Ticks gained', 'As accepted, block by block'),
        changed && lead(count(changed.amount), 'Parts that differ')),
      better.length ? gainChart(grouped(blocks)) : empty('Same model', 'No block between these two changed the model.'),
      h('p', { class: 'note' }, 'Each gain was measured on the tests of its own block. They were not measured again on one common test.'),
    ],
  });
}

/** At most 60 bars. Neighboring blocks share one and add up. */
function grouped(rows) {
  const span = Math.ceil(rows.length / 60);
  return Array.from({ length: Math.ceil(rows.length / span) }, (_, i) => {
    const part = rows.slice(i * span, (i + 1) * span);
    return { height: part[0].at.height, gain: part.reduce((sum, row) => sum + BigInt(row.amount), 0n), note: span > 1 ? `${span} blocks together` : '' };
  });
}

const UPDATES = 'Model updates';

/** The model this node has installed, against the newest checked one. */
function installed(scope) {
  return scope.panel({
    title: 'Installed on this node',
    needs: ['chain/block', 'jobs/read'],
    wide: true,
    live: true,
    every: 15,
    load: async () => {
      const { installed_model: model, installed_at: at, verified } = node.status;
      if (!model || !at) return null;
      const [newest] = await headers([verified]);
      const [before] = await headers([at]).catch(() => []);
      return { model, at, newest: newest ?? null, before: before ?? null, checked: verified };
    },
    render: found => {
      const update = served('model/update') && button('Install the newest', () => start('model/update', { to: HEAD }, 'Install of the newest model'), { small: true });
      if (!found) return empty('No model installed', 'Chat, serving and export need one. Install the newest, or keep a copy up to date.', update);
      const { model, at, newest, before, checked } = found;
      const current = (newest?.model ?? model) === model;
      const missing = newest && before ? BigInt(newest.improvements) - BigInt(before.improvements) : null;
      return [
        stats(
          lead(`Block ${count(at.height)}`, 'Installed version', until(at.height, checked.height)),
          lead(id(model, 'Model ID'), 'Model'),
          lead(current ? pill('Up to date', 'ok') : pill('A newer one exists', 'warn'), 'State', !current && missing !== null && missing > 0n && `${count(missing)} ${missing === 1n ? 'improvement' : 'improvements'} behind`)),
        !current && h('div', { class: 'row' }, update),
      ];
    },
  });
}

function copy(scope) {
  const height = (value = node.status.verified.height) => ({ name: 'height', label: 'Block', kind: 'number', value });
  return [
    installed(scope),
    scope.panel({
      title: 'Keep a copy up to date',
      needs: ['model/follow', 'jobs/list'],
      every: 6,
      load: async () => runningJob(await collect('jobs/list', {}, 100), 'model/follow'),
      render: (job, reload) => (job ? jobRow(job, reload) : form({
        fields: [
          { name: 'mode', label: 'Update', options: [['head', 'With every new model'], ['every', 'Every number of blocks'], ['gain', 'After a total gain']] },
          { name: 'size', kind: 'number', when: inputs => ({ every: 'Blocks between updates', gain: 'Gain in ticks' })[inputs.mode.value] },
        ],
        yes: 'Follow',
        submit: async ({ mode, size: every }) => { await start('model/follow', mode === 'head' ? { head: true } : { [mode]: every }, UPDATES); reload(); },
      })),
    }),
    scope.panel({
      title: 'Get a model',
      needs: ['model/pull'],
      render: () => form({
        fields: [height()], yes: 'Download', tone: 'sec',
        submit: values => start('model/pull', { source: { height: values.height } }, `Download of block ${count(values.height)}`),
      }),
    }),
    scope.panel({
      title: 'Check a copy',
      needs: ['model/verify'],
      render: () => form({
        fields: [height()], yes: 'Check files', tone: 'sec',
        submit: values => start('model/verify', { source: { height: values.height } }, `File check of block ${count(values.height)}`),
      }),
    }),
    scope.panel({
      title: 'Check the model against the chain',
      needs: ['verify/model-hash'],
      render: () => form({
        fields: [height()], yes: 'Check model', tone: 'sec',
        submit: values => start('verify/model-hash', { source: { height: values.height } }, `Model check of block ${count(values.height)}`),
      }),
    }),
    scope.panel({
      title: 'Export to files',
      needs: ['model/export'],
      wide: true,
      render: () => exportForm(scope),
    }),
    scope.panel({
      title: 'Check exported files',
      needs: ['verify/export-file', 'jobs/list', 'jobs/read'],
      load: exports,
      render: found => (found.length ? form({
        fields: [
          { name: 'index', label: 'Export', options: found.map((item, i) => [String(i), `Block ${count(item.at.height)}, ${item.name}`]) },
          { name: 'path', label: 'File', example: 'nacre-model/model-00001.safetensors', hint: 'Inside the approved export folder.' },
        ],
        yes: 'Check file', tone: 'sec',
        submit: ({ index, path }) => start('verify/export-file', { index: found[Number(index)].reference, path }, 'Exported file check'),
      }) : empty('No finished exports', 'Export the model first. Its file list shows up here.')),
    }),
  ];
}

const PUBLISH = { name: 'publish', label: 'Publish', kind: 'flag', hint: 'Also saves it to the model-publications folder. Only publishers named on this node may do that.' };

function publish(scope) {
  return [
    scope.panel({
      title: 'Release a version',
      needs: ['model/release', 'jobs/status', 'jobs/read'],
      render: () => form({
        fields: [
          { name: 'height', label: 'Block', kind: 'number', half: true, value: node.status.finalized.height, hint: 'The newest final block.' },
          { name: 'previous', label: 'Release before it', kind: 'number', half: true, optional: true, example: 'Block', hint: 'Leave empty for the first one.' }, PUBLISH],
        yes: 'Build release', tone: 'sec',
        submit: ({ height: block, previous, publish }) => made('model/release', { source: { height: block }, ...(previous && { previous: { height: previous } }), publish }, `Release of block ${count(block)}`, scope),
      }),
    }),
    scope.panel({
      title: 'Patch between two versions',
      needs: ['model/patch', 'jobs/status', 'jobs/read'],
      render: () => form({
        fields: [
          { name: 'from', label: 'From block', kind: 'number', half: true },
          { name: 'to', label: 'To block', kind: 'number', half: true, value: node.status.finalized.height }, PUBLISH],
        yes: 'Build patch', tone: 'sec',
        submit: ({ from, to, publish }) => made('model/patch', { from: { height: from }, to: { height: to }, publish }, `Patch from block ${count(from)} to ${count(to)}`, scope),
      }),
    }),
  ];
}

/** Build a release or a patch and say where it is. */
async function made(operation, input, name, scope) {
  const { digest, bytes } = await outcome(await finished(await start(operation, input, name), scope));
  dialog({ title: name, body: [
    facts(kv('ID', id(digest)), kv('Size', size(bytes)), input.publish && kv('File', h('code', { class: 'full' }, `model-publications/${digest}`), 'In the data folder of this node')),
    !input.publish && h('p', { class: 'note' }, 'It is not published. Agents of this node can read it by its ID.')] });
}

/** Finished exports of this principal, newest first. */
async function exports() {
  const jobs = (await collect('jobs/list', {}, 200)).filter(job => job.state === 'complete' && job.result);
  const found = await Promise.all(jobs.map(async job => ({ ...(await outcome(job)), name: jobName(job) })));
  return found.filter(item => item.kind === 'ExportIndex').map(item => ({ at: item.at, name: item.name, reference: { id: item.digest, bytes: item.bytes, type: 'ExportIndex' } }));
}

function exportForm(scope) {
  const plan = h('div', { class: 'host', 'aria-live': 'polite' });
  const request = values => ({ export: { source: { height: values.height }, codec: 'safetensors', settings: NO_SETTINGS, slice: slice(values), score: values.score, path: values.path } });
  const box = form({
    fields: [
      { name: 'height', label: 'Block', kind: 'number', half: true, value: node.status.verified.height },
      { name: 'path', label: 'Folder name', half: true, example: 'nacre-model', hint: 'Inside the approved export folder.' },
      { name: 'part', label: 'Size', half: true, options: [['full', 'Whole model'], ['fit', 'Fit into a size'], ['experts', 'Number of experts'], ['domain', 'One subject']] },
      { name: 'limit', half: true, when: inputs => ({ fit: 'Size in GB', experts: 'Experts to keep', domain: 'Subject' })[inputs.part.value] },
      { name: 'score', label: 'Measure quality of the export', kind: 'flag' },
    ],
    yes: 'Export', tone: 'go',
    extra: served('model/slices-preview') && plan,
    submit: values => start('model/export', request(values), `Export ${values.path}`),
  });
  if (served('model/slices-preview')) {
    box.querySelector('.form-foot').prepend(button('Show size first', async () => {
      try {
        const values = box.values();
        const { job_id: job } = await call('model/slices-preview', { ...request(values), limit: 100 });
        await finished(job, scope);
        const rows = Object.fromEntries((await collect('jobs/page', { job_id: job }, 400)).map(row => [row.name, row.value]));
        fill(plan, facts(
          kv('Files', count(rows['export.files'] ?? 0)),
          kv('On disk', size(rows['export.file-bytes'] ?? 0)),
          kv('Memory for the weights', size(rows['export.weight-memory'] ?? 0)),
          rows['export.local-derivative'] === '1' && kv('Part of the model', 'Yes', 'Answers differ from the network model')));
      } catch (error) {
        failed(error);
      }
    }));
  }
  return box;
}

/** The reference to the empty settings record that safetensors exports use. */
const NO_SETTINGS = { id: '644e50cbe4ee745d52712971d10b3a8f83fa7ed431fc7d5beaf6e03098b81d55', bytes: '0', type: 'Settings' };

function slice({ part, limit }) {
  if (part === 'full') return FULL_SLICE;
  const little = (value, width) => Array.from({ length: width }, (_, i) => Number((value >> BigInt(8 * i)) & 255n));
  if (part === 'fit') {
    const match = /^(\d{1,9})(?:\.(\d{1,9}))?$/.exec(limit);
    if (!match) throw new Error('Use a number of GB, like 12.5.');
    return base64([1, ...little(BigInt(match[1]) * 1000000000n + BigInt((match[2] ?? '').padEnd(9, '0')), 8)]);
  }
  if (part === 'experts') {
    if (!/^\d{1,9}$/.test(limit)) throw new Error('Use a whole number of experts.');
    return base64([2, ...little(BigInt(limit), 4)]);
  }
  const name = new TextEncoder().encode(limit.normalize('NFC'));
  if (name.length > 127) throw new Error('This subject name is too long.');
  return base64([3, name.length, ...name]);
}

function chat(scope) {
  return scope.panel({
    title: 'Talk to the model',
    needs: ['chat/complete', 'jobs/status', 'jobs/read'],
    wide: true,
    render: () => {
      const said = [];
      // Which release gave each answer, by its place in the thread.
      const by = new Map();
      const thread = h('div', { class: 'thread', role: 'log', 'aria-live': 'polite' });
      const draw = busy => fill(thread, said.length ? said.map(({ role, content }, i) => h('div', { class: `said ${role}` }, h('b', null, role === 'user' ? 'You' : 'Model'), by.get(i), h('p', null, content))) : empty('Runs on this computer', 'Messages stay here and are gone when you leave.'), busy && h('div', { class: 'said assistant' }, h('b', null, 'Model'), h('div', { class: 'skeleton short' })));
      draw();
      const box = form({
        fields: [{ name: 'text', label: 'Message', kind: 'long' }, { name: 'tokens', label: 'Longest answer', kind: 'number', half: true, value: '256', unit: 'tokens' }],
        yes: 'Send',
        submit: async ({ text, tokens }) => {
          // Without a stable release nothing is asked. The newest one answers only a person who chose it.
          const found = selects() ? await selection() : null;
          if (found && !found.selection) throw new Error(`${without(found).join('. ')}`);
          const source = release.latest ? { latest: true } : { stable: true };
          said.push({ role: 'user', content: text });
          box.inputs.text.value = '';
          draw(true);
          try {
            const { job_id: job } = await call('chat/complete', { chat: { source, messages: said, tools: [], mode: GREEDY, max_tokens: Number(tokens) } });
            const done = await answer(job, scope);
            const used = done.selection;
            const from = used && releaseOf(used.release);
            if (from) {
              const status = { latest: 'newest', stable: 'stable', historical: 'older version' }[used.status];
              const label = [
                `block ${count(from.height)}, ${status}`,
                `age ${count(used.age)} blocks`,
                `wait ${count(used.wait)} blocks`,
                used.warning,
              ].filter(Boolean).join(' · ');
              by.set(said.length, h('details', null,
                h('summary', null, h('small', null, label)),
                facts(
                  kv('Network', `${from.network}, fork ${from.fork}`),
                  kv('Block ID', id(from.block, 'Block ID')),
                  kv('Model fingerprint', id(used.fingerprint, 'Model fingerprint')))));
            }
            said.push(done.message);
          } finally {
            draw();
          }
        },
      });
      return [thread, box];
    },
  });
}

/** The same model for other programs on this computer, if the node was started for that. The page never sees the key. */
function endpoint(scope) {
  return scope.panel({
    title: 'Use it from other programs',
    live: true,
    load: async () => node.status.openai ?? null,
    render: found => (found?.enabled ? [
      h('p', null, 'Programs that speak the OpenAI chat format can use this model at:'), command(found.address),
      h('p', null, 'They need a key. Show it in the terminal:'), command('nacre chat key'),
      selects() && facts(kv('Stable release', h('code', null, 'nacre'), 'The usual model name'), kv('Newest release', h('code', null, 'nacre-latest'), 'Only for a program that asks for it by this name')),
      h('p', { class: 'note' }, 'Only programs on this computer can reach it.'),
    ] : [
      h('p', null, 'Off. To let programs that speak the OpenAI chat format use this model, stop the node and start it with a port:'), command('nacre node start --openai-port 8712')]),
  });
}

async function answer(job, scope) {
  return outcome(await finished(job, scope), true);
}

const VIEWS = {
  overview: ['Overview', scope => [answering(scope), skippedReleases(scope), now(scope), progress(scope), shape(scope)]],
  versions: ['Versions', versions],
  copy: ['Your copy', copy],
  publish: ['Publish', publish],
  chat: ['Chat', scope => [answering(scope), chat(scope), endpoint(scope)]],
};

export default (scope, section) => {
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  const open = VIEWS[section] ? section : 'overview';
  return [sections('model', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), h('div', { class: 'grid' }, VIEWS[open][1](scope))];
};
