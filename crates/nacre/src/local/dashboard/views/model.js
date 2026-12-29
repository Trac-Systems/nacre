import { call, collect, served, HEAD } from '/api.js';
import { columns, line, releases } from '/charts.js';
import { h, fill } from '/dom.js';
import { blocks, count, date, size, until, words } from '/format.js';
import { showEdit } from '/edits.js';
import { FULL_SLICE, GREEDY, base64, releaseOf } from '/nbe.js';
import { canReadHeaders, headers, node, release, selection, selects } from '/state.js';
import { button, confirm, copyBox, dialog, empty, failed, finished, form, id, jobName, jobRow, kv, facts, lead, notice, outcome, paged, pill, runningJob, start, stats, toast } from '/ui.js';

// ---- the release that answers

/** `2,016 blocks, about 14 days` without the blocks. */
const days = value => words(blocks(value).split(', ')[1]);
const redraw = () => dispatchEvent(new HashChangeEvent('hashchange'));
const LEAST = 2016n;
const MOST = 4032n;

/** Why there is no stable release, with what comes next. Nothing else is used in its place. */
export function without({ reason, earliest, checked }) {
  const next = earliest === null ? '' : `The ${reason === 'too-young' ? 'first' : 'next'} one comes ${until(earliest, checked.height)}.`;
  return {
    'too-young': ['No reviewed version yet', next],
    'none-eligible': ['No reviewed version right now', `Every older one has a proven fault. ${next}`],
    'missing-data': ['The reviewed version is not on this computer', 'Download it first.'],
    'finality-stop': ['Stopped', 'Home shows why.'],
  }[reason] ?? ['No reviewed version right now', next];
}

const RISK = 'It has not had its two weeks of review. It can have a fault nobody knows yet.';

/** Only a person makes this choice, for this page, until it is loaded again. */
function useLatest(now) {
  confirm({
    title: 'Use the newest version?',
    why: 'Chat on this page uses it until you go back or load the page again.',
    body: notice('Not reviewed yet', RISK),
    yes: 'Use newest',
    run: async () => { release.latest = true; redraw(); },
  });
}

function setWait(wait, reload) {
  const box = dialog({
    title: 'Review time',
    body: form({
      fields: [{ name: 'wait', label: 'Use a version after', kind: 'number', unit: 'blocks', value: wait, hint: `From ${count(LEAST)}, about two weeks, to ${count(MOST)}, about four weeks.` }],
      yes: 'Save',
      submit: async ({ wait: chosen }) => {
        if (BigInt(chosen) < LEAST || BigInt(chosen) > MOST) throw new Error(`Use ${count(LEAST)} to ${count(MOST)} blocks.`);
        await call('model/set-wait', { wait: chosen });
        box.close();
        toast('Saved', 'ok');
        reload();
      },
    }),
  });
}

/** Which release chat and serving use, how old it is, and the one way to another. */
export function answering(scope) {
  return scope.panel({
    title: 'Version in use',
    why: 'New versions of the AI model are used after two weeks of review, so that faults can be found first. Training always uses the newest one.',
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
      const back = button('Back to the reviewed one', () => { release.latest = false; redraw(); }, { small: true });
      // Without a stable release the newest one is the way on. A person still chooses it.
      const only = !latest && !stable.selection && stable.reason !== 'finality-stop' && newest.selection;
      const other = newest.selection && button('Use newest', () => useLatest(newest), only ? { tone: 'go' } : { small: true, tone: 'ghost' });
      const missing = stable.reason === 'missing-data' && stable.missing && releaseOf(stable.missing);
      return [
        latest && notice('You chose the newest version', RISK),
        point ? [
          h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, `Version from block ${count(point.height)}`)), latest ? pill('Newest', 'warn') : pill('Reviewed', 'ok')),
          stats(
            lead(used.age === '0' ? 'New' : days(used.age), 'Age'),
            lead(days(stable.wait), 'Review time'),
            lead(id(used.fingerprint, 'Model ID'), 'Model ID'))]
          : empty(...without(stable)),
        only && h('div', { class: 'row' }, other),
        stable.reason !== 'finality-stop' && stable.checked.height !== '0' && releases({ head: stable.checked.height, wait: stable.wait, used: point?.height ?? null, skipped }),
        h('div', { class: 'row' },
          missing && served('model/pull') && button('Download it', () => start('model/pull', { source: { height: missing.height } }, `Download of block ${count(missing.height)}`), { small: true }),
          served('model/set-wait') && button('Change review time', () => setWait(stable.wait, reload), { small: true }),
          latest ? back : !only && other),
      ];
    },
  });
}

/** Releases nobody gets by default, because a fault was proven in them. */
export function skippedReleases(scope) {
  return scope.panel({
    title: 'Versions with a fault',
    why: 'Chat and paid answers never use these.',
    needs: ['model/skipped'],
    wide: true,
    render: () => paged({
      scope, operation: 'model/skipped', head: ['Blocks', 'Versions', 'Fault proven', 'Improvement', ''],
      row: row => [
        `${count(row.from)} to ${count(row.to)}`, count(BigInt(row.to) - BigInt(row.from) + 1n), [`Block ${count(row.found)}`, h('small', null, row.open ? 'Not repaired yet' : 'Repaired')], id(row.commit, 'Improvement ID'),
        served('work/parent-status') && button('Details', () => showEdit(row.commit), { small: true, tone: 'ghost' })],
      none: empty('None', 'No version has a known fault.'),
    }),
  });
}

/** How many of the newest blocks a chart of gains covers. */
const LATELY = 48;
const lately = () => {
  const top = Number(node.status.verified.height);
  return headers(Array.from({ length: Math.min(LATELY, top) }, (_, i) => top - i));
};

/** The block of the last improvement this page looked for. */
let last = null;

/**
 * The block that made the model what `newest` says, when it is further back
 * than the chart. Every header counts the improvements so far, so halving the
 * chain finds the first one with the same count.
 */
async function lastBetter(newest) {
  const right = row => row?.improvements === newest.improvements && row.gain !== '0';
  if (last?.improvements === newest.improvements) {
    const [row] = await headers([last.height]);
    if (right(row)) return row;
  }
  let [low, high] = [1, Number(newest.height)];
  while (low < high) {
    const middle = Math.floor((low + high) / 2);
    const [row] = await headers([middle]);
    if (row.improvements === newest.improvements) high = middle;
    else low = middle + 1;
  }
  const [row] = await headers([low]);
  // The newest blocks can change during the search.
  last = right(row) ? row : null;
  return last;
}

/** The model everyone trains, as Home shows it: its version, the last improvement and the newest gains. */
export function shared(scope) {
  return scope.panel({
    title: 'The shared model',
    why: 'Everyone here trains this one open language model, in public. It keeps growing with every accepted improvement.',
    wide: true,
    every: 30,
    live: true,
    load: async () => {
      const { verified: { height }, improvements } = node.status;
      const rows = canReadHeaders() ? await lately() : null;
      const newest = rows?.at(-1);
      const total = newest?.improvements ?? improvements;
      const better = !newest || total === '0' ? null : rows.findLast(row => row.gain !== '0') ?? await lastBetter(newest).catch(() => null);
      return { height, total, rows, better };
    },
    render: ({ height, total, rows, better }) => {
      if (height === '0') return empty('No blocks here yet', 'The model and how it grows show up here once this node has its first blocks.');
      const some = rows?.filter(row => row.gain !== '0').length;
      return [
        h('div', { class: 'sum' }, `Version from block ${count(height)}`),
        total === '0' ? empty('No improvement accepted yet', 'The first one shows up here, with its gain, once the network accepts it.') : [
          stats(
            lead(count(total), 'Improvements in all', undefined, 'Changes to the model that the network tested and accepted.'),
            rows && lead(count(some), 'Improvements lately', `In the newest ${count(rows.length)} blocks`),
            better && lead(`${count(better.gain)} points`, 'Latest gain', `Block ${count(better.height)}, ${better.height === height ? 'the newest' : until(better.height, height)}`, 'How much better the model did in the test of that block.')),
          rows && (some ? gainChart(rows.map(row => ({ height: row.height, gain: row.gain, note: date(row.time) })))
            : empty('Nothing new lately', 'The next accepted improvement shows up here.'))],
        h('div', { class: 'row' }, served('chat/complete') && h('a', { class: 'btn sec small', href: '#/training/chat' }, 'Chat with the model'),
          h('a', { class: 'btn ghost small', href: '#/training/model' }, 'See its progress')),
      ];
    },
  });
}

/** Sampled evenly over the chain, so the cost stays the same as it grows. */
export function progress(scope) {
  if (!canReadHeaders()) return null;
  return scope.panel({
    title: 'How the model got better',
    why: 'Every accepted improvement since the first block.',
    wide: true,
    every: 60,
    load: () => {
      const top = Number(node.status.head.height);
      const points = Math.min(32, top);
      return headers(Array.from({ length: points }, (_, i) => Math.max(1, Math.round(top - (i * (top - 1)) / Math.max(1, points - 1)))));
    },
    render: rows => (rows.length > 1
      ? line({ label: 'Accepted improvements by block', unit: 'improvements', points: rows.map(row => ({ x: Number(row.height), y: Number(row.improvements), notes: [[date(row.time), '']] })) })
      : empty('Nothing to show yet')),
  });
}

function gains(scope) {
  if (!canReadHeaders()) return null;
  return scope.panel({
    title: 'Recent improvements',
    wide: true,
    live: true,
    load: lately,
    render: rows => (rows.some(row => row.gain !== '0') ? gainChart(rows.map(row => ({ height: row.height, gain: row.gain, note: date(row.time) })))
      : empty('None in the newest blocks')),
  });
}

/** Blocks without a gain keep their place, so distance on the axis is time. */
const gainChart = rows => columns({
  label: 'Points by block', unit: 'points', series: ['Points'],
  rows: rows.map(({ height, gain, note }) => ({ from: Number(height), to: Number(height), parts: [Number(gain)], notes: note ? [[note, '']] : [] })),
});

export function shape(scope) {
  return scope.panel({
    title: 'Size of the model',
    needs: ['compute/budget'],
    wide: true,
    load: async () => (await collect('compute/budget', { source: HEAD }, 1200)).filter(row => row.name.startsWith('model.')),
    render: rows => {
      const all = Object.fromEntries(rows.map(row => [row.name, row.value]));
      const layers = Number(all['model.layers'] ?? 0);
      const of = (i, name) => all[`model.layer.${i}.${name}`];
      return [
        stats(lead(count(layers), 'Layers'), lead(count(all['model.H'] ?? 0), 'Width'), lead(count(Array.from({ length: layers }, (_, i) => BigInt(of(i, 'experts.enabled') ?? 0)).reduce((a, b) => a + b, 0n)), 'Experts in use')),
        layers > 0 && [h('h3', null, 'Width of each layer'), columns({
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

export function versions(scope) {
  const table = h('div');
  const show = source => fill(table, paged({
    operation: 'chain/blocks', input: { source }, head: ['Block', 'Time', 'Model', 'Change', ''],
    expand: async items => (await headers(items)).reverse(),
    row: row => [count(row.height), date(row.time), id(row.model, 'Model ID'), row.gain === '0' ? 'None' : `${count(row.gain)} points better`,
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
        lead(count(better.reduce((sum, row) => sum + BigInt(row.amount), 0n)), 'Points gained', undefined, 'Each block was measured with its own test, so the sum is a rough guide.'),
        changed && lead(count(changed.amount), 'Parts that differ')),
      better.length ? gainChart(grouped(blocks)) : empty('Same model', 'No block between these two changed the model.'),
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
    title: 'Model on this computer',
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
      if (!found) return empty('Not installed', 'Chat needs it.', update);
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

export function copy(scope) {
  const height = (value = node.status.verified.height) => ({ name: 'height', label: 'Block', kind: 'number', value });
  return [
    installed(scope),
    scope.panel({
      title: 'Keep it up to date',
      needs: ['model/follow', 'jobs/list'],
      every: 6,
      load: async () => runningJob(await collect('jobs/list', {}, 100), 'model/follow'),
      render: (job, reload) => (job ? jobRow(job, reload) : form({
        fields: [
          { name: 'mode', label: 'Update', options: [['head', 'With every new version'], ['every', 'After some blocks'], ['gain', 'After some improvement']] },
          { name: 'size', kind: 'number', when: inputs => ({ every: 'Blocks between updates', gain: 'Points' })[inputs.mode.value] },
        ],
        yes: 'Turn on',
        submit: async ({ mode, size: every }) => { await start('model/follow', mode === 'head' ? { head: true } : { [mode]: every }, UPDATES); reload(); },
      })),
    }),
    scope.panel({
      title: 'Download a version',
      needs: ['model/pull'],
      render: () => form({
        fields: [height()], yes: 'Download', tone: 'sec',
        submit: values => start('model/pull', { source: { height: values.height } }, `Download of block ${count(values.height)}`),
      }),
    }),
    scope.panel({
      title: 'Check the files',
      needs: ['model/verify'],
      render: () => form({
        fields: [height()], yes: 'Check files', tone: 'sec',
        submit: values => start('model/verify', { source: { height: values.height } }, `File check of block ${count(values.height)}`),
      }),
    }),
    scope.panel({
      title: 'Check against the network',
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
          { name: 'path', label: 'File', example: 'nacre-model/model-00001.safetensors', hint: 'Inside the export folder of this node.' },
        ],
        yes: 'Check file', tone: 'sec',
        submit: ({ index, path }) => start('verify/export-file', { index: found[Number(index)].reference, path }, 'Exported file check'),
      }) : empty('No exports yet', 'Export the model first.')),
    }),
  ];
}

const PUBLISH = { name: 'publish', label: 'Publish', kind: 'flag', hint: 'Also saves it for others. Only some nodes may do that.' };

export function publish(scope) {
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
      title: 'Difference between two versions',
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
    facts(kv('ID', id(digest)), kv('Size', size(bytes)), input.publish && kv('File', h('code', { class: 'full' }, `model-publications/${digest}`), 'In the data folder of this node'), kv('Published', input.publish ? 'Yes' : 'No'))] });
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
      { name: 'path', label: 'Folder name', half: true, example: 'nacre-model', hint: 'Inside the export folder of this node.' },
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
          rows['export.local-derivative'] === '1' && kv('Part of the model', 'Yes', undefined, 'Its answers differ from the full model.')));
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

export function chat(scope) {
  return scope.panel({
    title: 'Chat with the model',
    why: 'It runs on this computer. Messages stay here and are gone when you leave.',
    needs: ['chat/complete', 'jobs/status', 'jobs/read'],
    wide: true,
    render: () => {
      const said = [];
      // Which release gave each answer, by its place in the thread.
      const by = new Map();
      const thread = h('div', { class: 'thread', role: 'log', 'aria-live': 'polite' });
      const draw = busy => fill(thread, said.length ? said.map(({ role, content }, i) => h('div', { class: `said ${role}` }, h('b', null, role === 'user' ? 'You' : 'Model'), by.get(i), h('p', null, content))) : empty('Say something', 'The answer is made on this computer.'), busy && h('div', { class: 'said assistant' }, h('b', null, 'Model'), h('div', { class: 'skeleton short' })));
      draw();
      const box = form({
        fields: [{ name: 'text', label: 'Message', kind: 'long' }, { name: 'tokens', label: 'Longest answer', kind: 'number', half: true, value: '256', unit: 'word pieces' }],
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
              const status = { latest: 'newest', stable: 'reviewed', historical: 'older' }[used.status];
              const label = `Version from block ${count(from.height)}, ${status}`;
              by.set(said.length, h('details', null,
                h('summary', null, h('small', null, label)),
                facts(
                  kv('Age', `${count(used.age)} blocks`),
                  kv('Block ID', id(from.block, 'Block ID')),
                  kv('Model ID', id(used.fingerprint, 'Model ID')))));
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
export function endpoint(scope) {
  return scope.panel({
    title: 'Use it from other programs',
    why: 'Programs on this computer that know the OpenAI chat format can use the model. They need a key that this page never shows.',
    live: true,
    load: async () => node.status.openai ?? null,
    render: found => (found?.enabled ? [copyBox(found.address, 'Address'), facts(kv('Key', 'Needed'), selects() && [kv('Reviewed version', h('code', null, 'nacre')), kv('Newest version', h('code', null, 'nacre-latest'))])]
      : empty('Off', 'It is turned on when Nacre starts.')),
  });
}

async function answer(job, scope) {
  return outcome(await finished(job, scope), true);
}
