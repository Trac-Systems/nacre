// Settings: how the page looks, this node, its connection, updates of the
// network, and the way to everything else.

import { built, call, collect, current, operations as rows, read, served, signOut, version, HEAD } from '/api.js';
import { limits, trace } from '/charts.js';
import { h, fill } from '/dom.js';
import { count, date, short, size, until, words } from '/format.js';
import { proposal } from '/nbe.js';
import { node, stopNode } from '/state.js';
import { setTheme, theme } from '/theme.js';
import { button, dialog, empty, facts, failed, form, id, kv, lead, pages, pill, record, sections, start, stats, toast } from '/ui.js';
import { index } from '/views/advanced.js';
import { choosePayout } from '/views/mining.js';
import { connection } from '/views/network.js';

const KINDS = { full: 'Full node', archive: 'Archive', serving: 'Answers questions', light: 'Light', sampler: 'Light, with archives' };

function general(scope) {
  const { status } = node;
  const pick = h('select', { id: 'theme', onchange: event => setTheme(event.target.value) }, [['auto', 'Like this computer'], ['light', 'Light'], ['dark', 'Dark']].map(([value, text]) => h('option', { value, selected: value === theme() }, text)));
  return [
    scope.panel({
      title: 'Look',
      render: () => h('div', { class: 'field' }, h('div', { class: 'label' }, h('label', { for: 'theme' }, 'Colors')), h('div', { class: 'control' }, pick)),
    }),
    scope.panel({
      title: 'This browser',
      load: () => (served('wallet/session-status') ? call('wallet/session-status') : {}),
      render: ({ grant }) => [
        facts(kv('Signed in until', date((grant ?? current()).expires_ms))),
        h('div', { class: 'row' }, button('Sign out', signOut)),
      ],
    }),
    scope.panel({
      title: 'This node', wide: true, every: 5,
      load: async () => ({ now: node.status.resources ?? null, seen: node.use }),
      render: ({ now, seen }) => {
        const show = bytes => (bytes === null ? 'Not known' : size(bytes));
        const memory = seen.filter(item => item.resident_bytes !== null).map(item => ({ at: item.at, y: Number(item.resident_bytes) / 1e6 }));
        return [
          now && stats(lead(show(now.resident_bytes), 'Memory'), lead(show(now.graphics_bytes), 'Graphics memory'), lead(show(now.disk_used_bytes), 'Disk', undefined, 'Used by all programs on the disk Nacre is on.')),
          memory.length > 2 && trace({ label: 'Memory', unit: 'MB', points: memory }),
          facts(kv('Version', version()), kv('Kind', KINDS[status.kind] ?? words(status.kind), undefined, 'A full node checks every block itself and trusts nobody.'), kv('Network', status.head.network === 1 ? 'Live' : `Test network ${status.head.network}`)),
          served('node/stop') && h('div', { class: 'row' }, button('Stop Nacre', stopNode, { glyph: 'stop' })),
        ];
      },
    }),
  ];
}

const VOTE = {
  defined: ['Not started', 'off'], started: ['Voting', 'ok'], 'locked-in': ['Accepted', 'ok'],
  active: ['In force', 'ok'], failed: ['Could not be applied', 'bad'], rejected: ['Rejected', 'bad'], 'timed-out': ['Ended without a decision', 'off'], superseded: ['Replaced by another', 'off'],
};
const CLOSED = { continued: 'Not enough yet', 'locked-in': 'Accepted', 'timed-out': 'Ended without a decision', superseded: 'Replaced by another' };
const SEEN = 'nacre-proposals';
/** Votes are counted in windows of this many blocks, and the delay of a proposal is a number of them (10 §3). */
const WINDOW = 2016n;

/** Proposals at one checked block. Those this tab saw before stay after they leave the list, to show how they ended. */
async function proposals(at) {
  const source = { at };
  const seen = new Map(JSON.parse(sessionStorage.getItem(SEEN) ?? '[]'));
  const live = await collect('upgrade/proposals', { source }, 64);
  const rows = await Promise.all(live.map(async item => ({
    id: item.id, found: proposal(await read(item.id, 0, Math.min(Number(item.bytes), 1048576))), vote: await call('upgrade/signal-window', { id: item.id, source }) })));
  rows.forEach(({ id: key, found }) => seen.set(key, found?.title ?? short(key)));
  sessionStorage.setItem(SEEN, JSON.stringify([...seen].slice(-50)));
  const gone = [...seen].filter(([key]) => !rows.some(row => row.id === key));
  const ended = await Promise.all(gone.map(([key, title]) => call('upgrade/signal-window', { id: key, source }).then(vote => ({ id: key, title, vote }), () => null)));
  return [...rows.map(row => ({ ...row, title: seen.get(row.id) })), ...ended.filter(Boolean)];
}

/** Votes count the gain of accepted edits, not their number. */
const support = ({ yes, total }) => (total === '0' ? facts(kv('Support', 'No votes yet'))
  : limits({ label: 'Support', goal: true, show: count, rows: [{ name: 'Support', used: BigInt(yes), limit: BigInt(total) }] }));

const VOTES = 'Your vote counts each time one of your improvements is accepted.';

function upgrades(scope) {
  return [
    scope.panel({
      title: 'New network rules',
      why: 'The network votes on changes to its rules. A change is accepted when 90% of the improvements in two weeks support it.',
      needs: ['upgrade/proposals', 'upgrade/signal-window', 'jobs/read'],
      wide: true,
      live: true,
      load: () => proposals(node.status.verified),
      render: rows => pages(rows, row => {
        const { live, receipt } = row.vote;
        return h('div', { class: 'line vote' },
          h('div', null, h('b', null, row.title), h('small', null, live ? LEFT[live.status](row) : receipt && `At block ${count(receipt.height)}`), live?.status === 'started' && support(live)),
          pill(...(VOTE[live?.status ?? receipt?.outcome] ?? ['Not known', 'off'])),
          button('Details', () => openProposal(row), { small: true, tone: 'ghost' }));
      }, empty('Nothing proposed', 'You will see it here before anything changes.')),
    }),
    !node.payout ? scope.has('upgrade/my-signals', 'upgrade/set-signals') && scope.panel({
      title: 'Your vote',
      why: VOTES,
      wide: true,
      render: () => choosePayout({ hint: 'The account you train with.', yes: 'Show my vote' }),
    }) : scope.panel({
      title: 'Your vote',
      why: VOTES,
      wide: true,
      needs: ['upgrade/my-signals', 'upgrade/set-signals', 'upgrade/proposals', 'upgrade/signal-window', 'jobs/read'],
      // A vote names the block its list came from, so the list stays put while someone chooses.
      load: async () => {
        const at = node.status.verified;
        const [rows, mask] = await Promise.all([proposals(at), call('upgrade/my-signals', { account: node.payout })]);
        return { at, mask, rows: rows.filter(({ vote }) => vote.live && vote.live.status !== 'locked-in') };
      },
      render: ({ at, mask, rows }, reload) => (rows.length ? form({
        fields: rows.map(({ title, vote: { bit } }) => ({ name: String(bit), label: title, kind: 'flag', value: ((mask >>> bit) & 1) === 1 })),
        yes: 'Save vote', tone: 'sec', chain: true,
        submit: async values => {
          const signals = Object.entries(values).reduce((all, [bit, on]) => (on ? all | (1 << Number(bit)) : all), 0) >>> 0;
          try {
            await call('upgrade/set-signals', { account: node.payout, signals, at });
            toast(signals ? 'Vote saved' : 'Vote cleared', 'ok');
          } catch (error) {
            if (error.code !== 'stale-reference') throw error;
            failed(error);
          }
          await reload();
        },
      }) : empty('Nothing to vote on')),
    }),
  ];
}

const LEFT = {
  defined: ({ found }) => `Voting starts ${until(found?.start ?? 0, node.status.head.height)}`,
  started: ({ found }) => (found ? `Ends without a decision ${until(found.timeout, node.status.head.height)}` : 'Voting'),
  'locked-in': ({ vote }) => `Applies ${until(vote.live.activation ?? 0, node.status.head.height)}`,
};
const RULES = { 0: 'Rules', 1: 'Rule data', 2: 'Migration' };

function openProposal({ id: key, title, found, vote: { bit, live, last_closed: closed, receipt } }) {
  const { head } = node.status;
  const at = (name, height, note) => height !== null && kv(name, `Block ${count(height)}`, note ?? until(height, head.height));
  dialog({
    title,
    className: 'big',
    body: [
      facts(
        kv('State', pill(...(VOTE[live?.status ?? receipt?.outcome] ?? ['Not known', 'off']))), kv('ID', id(key, 'Proposal ID')), kv('Number', count(bit)),
        found && [
          kv('Changes', RULES[found.kind] ?? `Kind ${found.kind}`), at('Voting starts', found.start), at('Ends without a decision', found.timeout),
          kv('Starts to apply', `${count(found.delay)} ${found.delay === 1 ? 'voting window' : 'voting windows'} after it is accepted`, `${count(BigInt(found.delay) * WINDOW)} blocks`), kv('New rules', id(found.next, 'Rules ID')), kv('Written description', id(found.spec, 'Description ID'))],
        live && [at('Accepted at', live.lock), at('In force from', live.activation)],
        receipt && [at('Left the list', receipt.height), kv('Deposit', receipt.refunded ? 'On its way back to the proposer' : 'Burned')]),
      live?.status === 'started' && [h('h3', null, `This vote, since block ${count(live.window_start)}`), support(live)],
      closed && [
        h('h3', null, `Last vote, block ${count(closed.start)} to ${count(BigInt(closed.end) - 1n)}`), support(closed),
        facts(kv('Outcome', CLOSED[closed.outcome] ?? words(closed.outcome)), closed.principal && kv('Deposit', closed.principal === 'refund' ? 'Goes back to the proposer' : 'Burned', `At block ${count(closed.end)}`))],
    ],
  });
}

const ACCESS = { R: 'Reads', L: 'Changes this node', S: 'Spends', T: 'Trains', P: 'Paid answers', H: 'Needs the main key' };

/**
 * Every shared operation, with the names an agent and the terminal use. Reads
 * and local changes run from here. The rest have their own reviewed screens.
 */
export function operations(scope) {
  return scope.panel({
    title: 'All functions',
    why: 'Your agent can do everything this page does. It uses the same functions with its own permissions.',
    wide: true,
    render: () => {
      const list = h('div', { class: 'ops' });
      const draw = text => {
        const wanted = text.trim().toLowerCase();
        const found = Object.entries(rows()).filter(([name]) => name.includes(wanted));
        fill(list, pages(found, ([name, row]) => h('div', { class: 'line' },
          h('div', null, h('b', null, name), h('small', null, ACCESS[row.role])),
          row.role === 'H' ? pill('Not on this page') : served(name) ? pill('Ready', 'ok') : built(name) ? pill('Not allowed here', 'warn') : pill('Not in this version'),
          h('button', { class: 'btn ghost small', type: 'button', onclick: () => open(name, row) }, served(name) && 'RL'.includes(row.role) ? 'Run' : 'Details')), empty('No match', 'Try a shorter name, like wallet or jobs.')));
      };
      draw('');
      return [
        h('div', { class: 'field' }, h('label', { for: 'ops-find' }, 'Find a function'), h('div', { class: 'control' }, h('input', { id: 'ops-find', type: 'search', autocomplete: 'off', oninput: event => draw(event.target.value) }))),
        list,
      ];
    },
  });
}

function open(name, row) {
  const agent = `nacre_${name.replaceAll('/', '_').replaceAll('-', '_')}`;
  const names = facts(kv('Name for agents', h('code', null, agent)), kv('Kind', ACCESS[row.role]), kv('Returns', h('code', null, row.result)));
  const runnable = served(name) && 'RL'.includes(row.role) && name !== 'node/stop';
  const out = h('div');
  dialog({
    title: name,
    className: 'big',
    body: [names, runnable && form({
      network: node.network,
      fields: row.fields.filter(field => field.name !== 'cursor').map(field => ({ name: field.name, label: words(field.name), optional: !field.required, hint: hint(field.schema), value: field.schema === 'Select' ? 'head' : '', half: true })),
      yes: 'Run', tone: 'sec',
      submit: async values => {
        const input = Object.fromEntries(Object.entries(values).map(([field, text]) => [field, convert(row.fields.find(item => item.name === field).schema, text)]));
        if (row.job) {
          await start(name, input, name);
          return;
        }
        const data = await call(name, input);
        fill(out, h('h3', null, 'Result'), data?.items ? [facts(kv('Rows', count(data.items.length), data.next_cursor && 'First page')), h('div', { class: 'records' }, data.items.map(item => (typeof item === 'object' ? record(item) : h('code', { class: 'full' }, String(item)))))]
          : typeof data === 'object' && data ? record(data) : h('code', { class: 'full' }, String(data)));
      },
    }), out],
  });
}

function hint(schema) {
  if (schema === 'Select') return 'head, or a block number';
  if (/^(U|N|A)$/.test(schema)) return 'Whole number';
  if (schema.startsWith('H')) return '64 character ID';
  if (schema === 'B') return 'yes or no';
  if (/^(Label|Text)$/.test(schema)) return undefined;
  return /^(Wire<|bytes<)/.test(schema) ? 'Encoded bytes (base64url)' : `JSON, ${schema}`;
}

function convert(schema, text) {
  if (schema === 'Select') return text === 'head' ? HEAD : /^\d+$/.test(text) ? { height: text } : JSON.parse(text);
  if (schema === 'U') return Number(text);
  if (schema === 'B') return ['true', 'yes'].includes(text.toLowerCase());
  if (/^(H|N|A|Label|Text|Wire<|bytes<)/.test(schema)) return text;
  return JSON.parse(text);
}

const VIEWS = { general: ['General', general], connection: ['Connection', connection], updates: ['Updates', upgrades], advanced: ['Advanced', () => index()] };

export default (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const at = VIEWS[section] ? section : 'general';
  const parts = VIEWS[at][1](scope);
  return [sections('settings', at, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), at === 'advanced' ? parts : h('div', { class: 'grid' }, parts)];
};
