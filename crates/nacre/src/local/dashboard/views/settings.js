import { built, call, collect, current, operations, read, served, signOut, version, HEAD } from '/api.js';
import { limits } from '/charts.js';
import { h, fill } from '/dom.js';
import { count, date, short, until, words } from '/format.js';
import { proposal } from '/nbe.js';
import { node, stopNode, trust } from '/state.js';
import { button, command, dialog, empty, facts, failed, form, id, kv, pages, pill, record, sections, start, toast } from '/ui.js';
import { choosePayout } from '/views/contribute.js';

function session(scope) {
  return scope.panel({
    title: 'This browser',
    load: () => (served('wallet/session-status') ? call('wallet/session-status') : {}),
    render: ({ grant, approved_sessions: keys }) => [
      facts(
        kv('Signed in until', date((grant ?? current()).expires_ms)),
        grant && kv('May use', `${count(grant.operations.length)} operations`, 'The list is under Operations'),
        keys && kv('May pay with', keys.length ? `${count(keys.length)} session ${keys.length === 1 ? 'key' : 'keys'}` : 'Nothing', keys.length ? 'Their limits are in the wallet' : 'No session key is approved for this page'),
        kv('Holds your main key', 'No', 'It stays in the terminal')),
      h('div', { class: 'row' }, button('Sign out', signOut)),
    ],
  });
}

const START = 'nacre node start';

function general(scope) {
  const { status } = node;
  return [
    scope.panel({
      title: 'Node',
      render: () => [
        facts(
          kv('Version', version()),
          kv('Kind', words(status.kind)),
          kv('Block checks', status.check === 'all' ? 'Every item' : status.check === 'sample' ? 'A sample' : words(status.check)),
          kv('Network', `${status.head.network}, fork ${status.head.fork}`),
          trust(status).map(([name, value, note]) => kv(name, value, note))),
        served('node/stop') && h('div', { class: 'row' }, button('Stop node', stopNode, { glyph: 'stop' })),
      ],
    }),
    session(scope),
    scope.panel({
      title: 'Change how it runs',
      wide: true,
      render: () => {
        const line = h('div');
        const box = h('div', { class: 'fields' });
        const pick = { kind: status.kind, check: status.check, router: false };
        const show = () => fill(line, command(`${START} --kind ${pick.kind} --check ${pick.check}${pick.router ? ' --home-router' : ''}`));
        const choice = (name, text, options) => h('div', { class: 'field half' }, h('label', { for: `run-${name}` }, text), h('div', { class: 'control' }, h('select', { id: `run-${name}`, onchange: event => { pick[name] = event.target.value; show(); } }, options.map(([value, label]) => h('option', { value, selected: pick[name] === value }, label)))));
        fill(box,
          choice('kind', 'Kind', [['full', 'Full: follow and check'], ['serving', 'Serving: ready to answer requests'], ['archive', 'Archive: keep all history']]),
          choice('check', 'Block checks', [['sample', 'A sample of every block'], ['all', 'Every item of every block']]),
          h('div', { class: 'field flag' }, h('input', { id: 'run-router', type: 'checkbox', onchange: event => { pick.router = event.target.checked; show(); } }), h('label', { for: 'run-router' }, 'Go easy on a home router'), h('small', null, 'Fewer connections at once.')));
        show();
        return [h('p', null, 'Stop the node, then start it with this command. A change of block checks needs a new data directory.'), box, line];
      },
    }),
  ];
}

const VOTE = {
  defined: ['Not started', 'off'], started: ['Voting', 'ok'], 'locked-in': ['Accepted', 'ok'],
  active: ['In force', 'ok'], failed: ['Could not be applied', 'bad'], rejected: ['Rejected', 'bad'], 'timed-out': ['Ended without a decision', 'off'], superseded: ['Replaced by another', 'off'],
};
const CLOSED = { continued: 'Not enough. The vote went on', 'locked-in': 'Accepted', 'timed-out': 'Ended without a decision', superseded: 'Replaced by another' };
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
const support = ({ yes, total }) => (total === '0' ? h('p', { class: 'note' }, 'No edit was accepted in this window yet.')
  : limits({ label: 'Support', goal: true, show: count, rows: [{ name: 'Support', used: BigInt(yes), limit: BigInt(total) }] }));

function upgrades(scope) {
  return [
    scope.panel({
      title: 'Upgrade proposals',
      needs: ['upgrade/proposals', 'upgrade/signal-window', 'jobs/read'],
      wide: true,
      live: true,
      load: () => proposals(node.status.verified),
      render: rows => pages(rows, row => {
        const { live, receipt } = row.vote;
        return h('div', { class: 'line vote' },
          h('div', null, h('b', null, row.title), h('small', null, live ? `${LEFT[live.status](row)}, vote slot ${row.vote.bit}${live.status === 'started' ? ', needs 90%' : ''}` : receipt && `At block ${count(receipt.height)}`), live?.status === 'started' && support(live)),
          pill(...(VOTE[live?.status ?? receipt?.outcome] ?? ['Not known', 'off'])),
          button('Details', () => openProposal(row), { small: true, tone: 'ghost' }));
      }, empty('No open proposals', 'New network rules are voted on here before they apply.')),
    }),
    !node.payout ? scope.has('Your vote', 'upgrade/my-signals', 'upgrade/set-signals') && scope.panel({
      title: 'Your vote',
      render: () => choosePayout({ label: 'Author account', hint: 'Its accepted edits carry your vote.', yes: 'Show my vote' }),
    }) : scope.panel({
      title: 'Your vote',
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
            toast(signals ? 'Vote saved. It counts with your next accepted edit.' : 'Vote cleared');
          } catch (error) {
            if (error.code !== 'stale-reference') throw error;
            failed(error);
          }
          await reload();
        },
      }) : empty('Nothing to vote on', 'Open proposals show up here with a box for each.')),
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
  const head = node.status.head;
  const at = (name, height, note) => height !== null && kv(name, `Block ${count(height)}`, note ?? until(height, head.height));
  dialog({
    title,
    className: 'big',
    body: [
      facts(
        kv('State', pill(...(VOTE[live?.status ?? receipt?.outcome] ?? ['Not known', 'off']))), kv('ID', id(key, 'Proposal ID')), kv('Vote slot', count(bit)),
        found && [
          kv('Changes', RULES[found.kind] ?? `Kind ${found.kind}`), at('Voting starts', found.start), at('Ends without a decision', found.timeout),
          kv('Starts to apply', `${count(found.delay)} ${found.delay === 1 ? 'voting window' : 'voting windows'} after it is accepted`, `${count(BigInt(found.delay) * WINDOW)} blocks`), kv('New rules', id(found.next, 'Rules ID')), kv('Written description', id(found.spec, 'Description ID'))],
        live && [at('Accepted at', live.lock), at('In force from', live.activation)],
        receipt && [at('Left the list', receipt.height), kv('Deposit', receipt.refunded ? 'On its way back to the proposer' : 'Burned')]),
      live?.status === 'started' && [h('h3', null, `This window, since block ${count(live.window_start)}`), support(live), h('p', { class: 'note' }, 'Support counts the ticks gained by accepted edits. A proposal is accepted when 90% of a whole window supports it.')],
      closed && [
        h('h3', null, `Last window, block ${count(closed.start)} to ${count(BigInt(closed.end) - 1n)}`), support(closed),
        facts(kv('Outcome', CLOSED[closed.outcome] ?? words(closed.outcome)), closed.principal && kv('Deposit', closed.principal === 'refund' ? 'Goes back to the proposer' : 'Burned', `At block ${count(closed.end)}`))],
      live && [
        h('h3', null, 'Refuse it on this node'),
        h('p', { class: 'note' }, 'Your node then stays on the old rules and leaves the others when they switch. Stop the node first. The terminal shows both chains and everything that is dropped before it asks.'),
        command(`nacre upgrade reject ${key} --at '${JSON.stringify(head)}'`)],
    ],
  });
}

const ACCESS = { R: 'Read', L: 'Local change', S: 'Spends with a session key', T: 'Training', P: 'Paid service', H: 'Terminal only' };

/**
 * Every shared operation, with the names an agent and the terminal use. Reads
 * and local changes run from here. The rest have their own reviewed screens.
 */
function all(scope) {
  return scope.panel({
    title: 'All operations',
    wide: true,
    render: () => {
      const list = h('div', { class: 'ops' });
      const draw = text => {
        const wanted = text.trim().toLowerCase();
        const rows = Object.entries(operations()).filter(([name]) => name.includes(wanted));
        fill(list, pages(rows, ([name, row]) => h('div', { class: 'line' },
          h('div', null, h('b', null, name), h('small', null, ACCESS[row.role])),
          row.role === 'H' ? pill(row.terminal ? 'Terminal' : 'Sign in the terminal') : served(name) ? pill('Ready', 'ok') : built(name) ? pill('Not approved here', 'warn') : pill('Not in this version'),
          h('button', { class: 'btn ghost small', type: 'button', onclick: () => open(name, row) }, served(name) && 'RL'.includes(row.role) ? 'Run' : 'Details')), empty('No match', 'Try a shorter name, like wallet or jobs.')));
      };
      draw('');
      return [
        h('p', null, 'Your agent can do everything this page does. It uses the same operations with its own permissions.'),
        h('div', { class: 'field' }, h('label', { for: 'ops-find' }, 'Find an operation'), h('div', { class: 'control' }, h('input', { id: 'ops-find', type: 'search', autocomplete: 'off', oninput: event => draw(event.target.value) }))),
        list,
      ];
    },
  });
}

function open(name, row) {
  const agent = `nacre_${name.replaceAll('/', '_').replaceAll('-', '_')}`;
  const terminal = `nacre ${name.replace('/', ' ')}${row.fields.map(field => (field.required ? ` --${field.name.replaceAll('_', '-')} …` : '')).join('')}`;
  const names = facts(kv('Agent tool', h('code', null, agent)), kv('Access', ACCESS[row.role]), kv('Returns', h('code', null, row.result)));
  const runnable = served(name) && 'RL'.includes(row.role) && name !== 'node/stop';
  const out = h('div');
  dialog({
    title: name,
    className: 'big',
    body: [names, command(terminal), built(name) && !served(name) && row.role !== 'H' && h('p', { class: 'note' }, `To use it here, add ${name} to the grant of the dashboard in ~/.nacre/grants.json and open a new link.`), runnable && form({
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
        fill(out, h('h3', null, 'Result'), data?.items ? [h('p', { class: 'caption' }, `${count(data.items.length)} rows${data.next_cursor ? ', first page' : ''}`), h('div', { class: 'records' }, data.items.map(item => (typeof item === 'object' ? record(item) : h('code', { class: 'full' }, String(item)))))]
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

const VIEWS = { general: ['General', general], upgrades: ['Upgrades', upgrades], operations: ['Operations', scope => [all(scope)]] };

export default (scope, section) => {
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  const at = VIEWS[section] ? section : 'general';
  return [sections('settings', at, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), h('div', { class: 'grid' }, VIEWS[at][1](scope))];
};
