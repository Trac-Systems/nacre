// The connection of this node to others, its place on the chain, and the check
// of a proof someone else gave.

import { call, collect, served } from '/api.js';
import { links } from '/charts.js';
import { h } from '/dom.js';
import { FILE, FILES, bring, prove } from '/files.js';
import { count, stamp, words } from '/format.js';
import { chosenSplit, follows, node, startFollowing, unsynced } from '/state.js';
import { button, confirm, copyBox, dialog, empty, facts, finding, form, id, jobRow, kv, paged, pill, runningJob, toast } from '/ui.js';
import { judge } from '/views/work.js';

const CHECKS = { sample: 'A sample of every block', all: 'Everything in every block', none: 'Trusts another node', paths: 'A sample' };

/** Exact places on the chain and what was checked how. */
export const details = scope => [
  scope.panel({
    title: 'Place on the chain', wide: true, live: true,
    load: async () => node.status,
    render: now => facts(
      kv('Newest block', count(now.head.height), id(now.head.block_id, 'Block ID')),
      kv('Checked', count(now.verified.height), id(now.verified.block_id, 'Block ID')),
      kv('Final', count(now.finalized.height), id(now.finalized.block_id, 'Block ID')),
      kv('Network', `${now.head.network}, fork ${now.head.fork}`),
      kv('Started from', now.checkpoint ? 'A saved point' : 'The first block', now.checkpoint && id(now.checkpoint.id), 'A node that starts from the first block has checked everything itself.'),
      kv('Checks', CHECKS[now.check] ?? words(now.check)),
      kv('Work so far', now.verified_work === null ? 'Not checked' : count(now.verified_work)),
      chosenSplit(now) && kv('Own version', h('code', { class: 'full' }, chosenSplit(now)))),
  }),
  scope.panel({
    title: 'Next block', wide: true, live: true,
    load: async () => node.status.work,
    render: work => facts(
      kv('Ready to check it', work.prepared ? 'Yes' : 'Preparing'),
      kv('Difficulty', work.difficulty === null ? 'Not known' : count(work.difficulty), undefined, 'How much work the network asks for a block. It follows how many people mine.'),
      kv('Key from block', work.key_height === null ? 'Not known' : count(work.key_height), work.key && id(work.key, 'Key'))),
  }),
  archives(scope),
];

/** Following the network is one job for the whole node, whoever started it. */
function sync(scope) {
  return scope.panel({
    title: 'Sync',
    why: 'Gets new blocks from other computers and checks them.',
    wide: true,
    needs: ['node/sync', 'jobs/list'],
    every: 5,
    live: true,
    load: async () => {
      const { following, follow_reason: reason } = node.status;
      return { now: follows({ following, follow_reason: reason }), doing: unsynced(), job: runningJob(await collect('jobs/list', {}, 100), 'node/sync') };
    },
    render: ({ now, doing, job }, reload) => [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, now.text === 'On' ? 'In sync' : doing ?? 'Not in sync'), now.next && h('small', null, now.next)), pill(now.text, now.tone)),
      job && jobRow(job, reload),
      !job && now.start && h('div', { class: 'row' }, startFollowing(reload)),
    ],
  });
}

const SAYS = { checked: 'Checked by itself', custody: 'Has all data', available: 'Can share it' };
const MODES = { sample: 'A sample of each block', all: 'Every item' };

/** What each archive source claims for the block it was last asked about. One claim does not stand for another. */
function archives(scope) {
  if (!node.status.sources.length) return null;
  return scope.panel({
    title: 'Archives',
    why: 'Nodes that keep the whole history. This node asks them for samples.',
    wide: true,
    live: true,
    load: async () => node.status.sources,
    render: all => all.map(({ identity, minimum, response, error }) => h('div', { class: 'host' },
      h('div', { class: 'line' }, h('div', null, h('b', null, identity), h('small', null, `Checks at least ${(MODES[minimum] ?? words(minimum)).toLowerCase()}`)),
        response ? pill(response.checked && response.custody && response.available ? 'Complete' : 'Incomplete', response.checked && response.custody && response.available ? 'ok' : 'warn') : pill('No answer', 'bad')),
      response ? facts(
        kv('Checked from', `Block ${count(response.boundary.height)}`, id(response.boundary.block_id, 'Block ID')), kv('Checks', MODES[response.mode] ?? words(response.mode)),
        Object.entries(SAYS).map(([name, text]) => kv(text, response[name] ? pill('Yes', 'ok') : pill('No', 'warn'))),
        kv('About', `Block ${count(response.at.height)}`, id(response.at.block_id, 'Block ID')))
        : h('small', null, words(error ?? 'no answer')))),
  });
}

const PROOFS = ['BalanceProof', 'TxProof', 'ReceiptProof', 'Ancestry', 'ItemDispute'];

/** Check something another node claims, without trusting that node. */
export function proof(scope) {
  return scope.panel({
    title: 'Check a proof',
    why: 'Someone can give you a file that proves a payment or a balance. Here you check it without trusting them.',
    needs: ['jobs/import', 'jobs/status', 'jobs/read', 'chain/search', 'chain/blocks', ...PROOFS.map(type => FILES[type][2])],
    render: () => form({
      fields: [{ name: 'type', label: 'Proof of', options: PROOFS.map(type => [type, FILES[type][0]]) }, ...FILE],
      yes: 'Check proof', tone: 'sec',
      submit: async ({ type, ...given }) => {
        if (type === 'ItemDispute') {
          await judge(await bring(type, given, scope), scope);
          return;
        }
        const { at, valid, detail } = await prove(type, given, scope);
        dialog({ title: 'Proof', body: [
          finding(valid, valid ? 'The proof is good' : 'The proof is wrong', !valid && detail),
          facts(kv('Proof of', FILES[type][0]), kv('At block', count(at.height), id(at.block_id, 'Block ID')), kv('File', given.file.name))] });
      },
    }),
  });
}

/** Sync, the computers this node talks to, and the relays between them. */
export function connection(scope) {
  let list;
  const add = () => {
    const box = dialog({
      title: 'Add a computer',
      body: form({
        fields: [{ name: 'key', label: 'Its key', kind: 'hash', example: '64 characters', hint: 'The other person finds it in their Nacre.' }], yes: 'Add',
        submit: async ({ key }) => {
          const { accepted } = await call('node/peer-add', { key });
          if (!accepted) throw new Error('This is your own key.');
          box.close();
          toast('Added', 'ok');
          list?.reload();
        },
      }),
    });
  };
  return [
    sync(scope),
    scope.panel({
      title: 'Connected computers',
      why: 'More connections make sync faster and safer.',
      needs: ['node/peers'],
      wide: true,
      every: 10,
      tools: served('node/peer-add') && button('Add', add, { glyph: 'plus', small: true }),
      load: () => collect('node/peers', {}, 200),
      render: all => (all.length ? links({ peers: all }) : empty('Nobody yet', 'Check your internet connection, or add someone you know.', served('node/peer-add') && button('Add a computer', add, { small: true }))),
    }),
    scope.panel({
      title: 'All computers',
      needs: ['node/peers'],
      wide: true,
      render: () => (list = paged({
        operation: 'node/peers', head: ['Key', 'State', 'Way'],
        row: peer => [id(peer.key, 'Key'), pill(peer.up ? 'Connected' : 'Not connected', peer.up ? 'ok' : 'off'), !peer.up ? 'None' : peer.via_relay ? 'Through a relay' : 'Direct'],
        none: empty('Nobody yet'),
      })),
    }),
    scope.panel({
      title: 'Relays',
      why: 'If two computers cannot reach each other directly, a third one passes the data on.',
      needs: ['node/relay-status'],
      every: 10,
      wide: true,
      load: async () => (await collect('node/relay-status', {}, 200)).filter(peer => peer.via_relay),
      render: relayed => [
        relayed.length ? relayed.map(peer => h('div', { class: 'line' }, id(peer.key, 'Key'), pill('Through a relay', 'ok')))
          : h('div', { class: 'line' }, h('div', null, 'Not needed'), pill('Direct', 'ok')),
        served('node/relay-set') && relayed.length > 0 && button('Use direct connections only', () => confirm({
          title: 'Stop using relays?', body: h('p', { class: 'say' }, 'You may lose some connections.'), yes: 'Use direct only',
          run: async () => { await call('node/relay-set', { mode: 0, keys: [] }); toast('Relays off'); },
        }), { small: true }),
      ],
    }),
    served('node/transport') && scope.panel({
      title: 'Your key', why: 'Give it to someone who wants to add your computer.', wide: true,
      load: () => call('node/transport'),
      render: found => (found.key ? copyBox(found.key, 'Key') : empty('Not known yet', 'It shows up once the connection runs.')),
    }),
  ];
}

/** Messages of the connection to other nodes. The node writes only fixed sentences, without names or addresses. */
export function logs(scope) {
  let list;
  return scope.panel({
    title: 'Connection log',
    why: 'Oldest first. It starts again with the node.',
    needs: ['node/logs'],
    wide: true,
    tools: served('node/logs') && button('Refresh', () => list.restart(), { small: true, tone: 'ghost' }),
    render: () => [
      list = paged({
        operation: 'node/logs', head: ['Time', 'Level', 'Message'], last: 'Newest',
        row: line => [stamp(line.time_ms), pill(LEVELS[line.level] ?? words(line.level), { error: 'bad', warn: 'warn' }[line.level] ?? 'off'), line.text],
        none: empty('The log is empty'),
      })],
  });
}

const LEVELS = { info: 'Info', warn: 'Warning', error: 'Error' };
