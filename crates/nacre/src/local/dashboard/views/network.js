import { call, collect, served, HEAD } from '/api.js';
import { columns, links } from '/charts.js';
import { h, fill } from '/dom.js';
import { FILE, FILES, bring, prove } from '/files.js';
import { count, date, digits, money, stamp, words } from '/format.js';
import { quote } from '/human.js';
import { canReadHeaders, chosenSplit, follows, headers, node, startFollowing, trust } from '/state.js';
import { openTx, outcome, receipts } from '/tx.js';
import { account, button, command, confirm, dialog, empty, facts, failed, finding, form, id, jobRow, kv, paged, pill, runningJob, sections, start, toast } from '/ui.js';
import { judge } from '/views/contribute.js';

const RECENT = 24;

function recent(scope) {
  if (!canReadHeaders()) return null;
  return scope.panel({
    title: 'Recent blocks',
    wide: true,
    live: true,
    load: () => {
      const top = Number(node.status.head.height);
      return headers(Array.from({ length: Math.min(RECENT + 1, top) }, (_, i) => top - i));
    },
    render: rows => {
      if (rows.length < 2) return empty('Not enough blocks yet', 'The chart starts with the second block.');
      const gaps = rows.slice(1).map((row, i) => ({ row, minutes: Math.max(0, Number(row.time) - Number(rows[i].time)) / 60000 }));
      const rounded = n => (n < 10 ? String(+n.toFixed(1)) : count(Math.round(n)));
      return [
        h('p', { class: 'caption' }, 'Minutes since the block before'),
        columns({
          label: 'Minutes between recent blocks', unit: 'minutes', series: ['Minutes'], show: rounded,
          rows: gaps.map(({ row, minutes }) => ({ from: Number(row.height), to: Number(row.height), parts: [minutes], notes: [[date(row.time), ''], ...(row.gain === '0' ? [] : [['Gain', `${count(row.gain)} ticks`]])] })),
        }),
      ];
    },
  });
}

/** Every block from one height down, a page at a time. */
function blocks(scope) {
  if (!scope.has('Blocks', 'chain/blocks', 'chain/block', 'jobs/read')) return null;
  const box = h('div');
  const show = source => fill(box, paged({
    scope: source.head && scope, operation: 'chain/blocks', input: { source }, head: ['Block', 'Time', 'Producer', 'Transactions', 'Model', ''],
    expand: async items => {
      const rows = new Map((await headers(items)).map(row => [row.id, row]));
      return items.map(item => ({ ...item, row: rows.get(item.block_id) }));
    },
    row: ({ height, block_id: block, row }) => (row ? [
      count(height), date(row.time), account(row.producer, node.network), count(row.transactions),
      row.gain === '0' ? 'Unchanged' : pill(`Improved by ${count(row.gain)}`, 'ok'), button('Open', () => openBlock(row), { small: true, tone: 'ghost' })]
      : [count(height), 'First block', '', '', '', id(block, 'Block ID')]),
    none: empty('No blocks', 'Choose a lower block.'),
  }));
  show(HEAD);
  const at = h('input', { id: 'block-at', type: 'text', inputmode: 'numeric', placeholder: 'Newest', autocomplete: 'off' });
  const jump = event => {
    event.preventDefault();
    const height = at.value.trim() && digits(at.value, 19);
    if (height === null) failed(new Error('Use a block number.'));
    else show(height ? { height } : HEAD);
  };
  return scope.panel({
    title: 'Blocks',
    wide: true,
    tools: h('form', { class: 'jump', onsubmit: jump }, h('label', { for: 'block-at' }, 'From block'), at, button('Go', null, { small: true, type: 'submit' })),
    render: () => box,
  });
}

export function openBlock(row) {
  // The same block even when the chain switched since the list was read.
  const source = row.at ? { at: row.at } : { height: row.height };
  dialog({
    title: `Block ${count(row.height)}`,
    className: 'big',
    body: [
      facts(
        kv('Block ID', id(row.id, 'Block ID')), kv('Time', date(row.time)), kv('Producer', account(row.producer, node.network)),
        kv('Model', id(row.model, 'Model ID'), row.gain === '0' ? 'Unchanged' : `Improved by ${count(row.gain)} ticks`),
        kv('Improvements so far', count(row.improvements)), kv('Difficulty', count(row.work))),
      served('chain/receipts') && [h('h3', null, 'Transactions'), paged({
        operation: 'chain/receipts', input: { source }, head: ['Transaction', 'Result', 'Fee burned', 'Tip', ''],
        expand: receipts,
        row: item => [id(item.tx, 'Transaction ID'), ...(item.units === undefined ? ['', '', ''] : [outcome(item), money(item.burned), money(item.tip)]),
          served('chain/tx') && button('Details', () => openTx(item.tx), { small: true, tone: 'ghost' })],
        none: empty('No transactions', 'This block carries only its reward.'),
      })],
      served('verify/block') && h('div', { class: 'row' }, button('Check this block again', () => start('verify/block', { source, check: 'sample' }, `Check of block ${count(row.height)}`), { small: true })),
    ],
  });
}

function chain(scope) {
  return [
    recent(scope),
    pair([sync(scope), find(scope)], proof(scope)),
    blocks(scope),
    scope.panel({
      title: 'Chain position',
      load: async () => node.status,
      live: true,
      render: now => facts(
        kv('Network', `${now.head.network}, fork ${now.head.fork}`),
        kv('Newest', `Block ${count(now.head.height)}`, id(now.head.block_id, 'Block ID')),
        kv('Checked', `Block ${count(now.verified.height)}`, id(now.verified.block_id, 'Block ID')),
        kv('Final', `Block ${count(now.finalized.height)}`, id(now.finalized.block_id, 'Block ID')),
        kv('Work checked', now.verified_work === null ? 'Not checked' : count(now.verified_work), now.verified_work !== now.claimed_work && `${count(now.claimed_work)} claimed`),
        trust(now).map(([name, value, note]) => kv(name, value, note)),
        chosenSplit(now) && kv('Own branch', h('code', { class: 'full' }, chosenSplit(now)), 'This node refused an upgrade the others took')),
    }),
    scope.panel({
      title: 'Next block',
      load: async () => node.status.work,
      live: true,
      render: work => facts(
        kv('Ready to check it', work.prepared ? 'Yes' : 'Preparing'),
        kv('Difficulty', work.difficulty === null ? 'Not known' : count(work.difficulty)),
        kv('Key from block', work.key_height === null ? 'Not known' : count(work.key_height), work.key && id(work.key, 'Key')),
        kv('Hash must be below', work.threshold === null ? 'Not known' : count(work.threshold))),
    }),
    archives(scope),
  ];
}

/** Two short cards beside a tall one. */
const pair = (short, tall) => (tall ? [h('div', { class: 'stack' }, short), tall] : short);

/** Following the network is one job for the whole node, whoever started it. */
function sync(scope) {
  return scope.panel({
    title: 'Follow the network',
    needs: ['node/sync', 'jobs/list'],
    every: 5,
    live: true,
    load: async () => {
      const { following, follow_reason: reason } = node.status;
      return { now: follows({ following, follow_reason: reason }), job: runningJob(await collect('jobs/list', {}, 100), 'node/sync') };
    },
    render: ({ now, job }, reload) => [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, now.text === 'On' ? 'Following' : 'Not following'), h('small', null, now.next || 'New blocks from peers are fetched and checked.')), pill(now.text, now.tone)),
      job && jobRow(job, reload),
      !job && now.text === 'On' && h('p', { class: 'note' }, 'Another program on this computer started it. It can stop it too.'),
      !job && now.start && h('div', { class: 'row' }, startFollowing(reload)),
    ],
  });
}

const SAYS = { checked: 'Checked by itself', custody: 'Has all its data', available: 'Can hand it out' };
const MODES = { sample: 'A sample of each block', all: 'Every item' };

/** What each archive source claims for the block it was last asked about. One claim does not stand for another. */
function archives(scope) {
  const { sources, kind } = node.status;
  if (kind === 'archive') return claim(scope);
  if (!sources.length) return null;
  return scope.panel({
    title: 'Archive sources',
    live: true,
    load: async () => node.status.sources,
    render: all => all.map(({ identity, minimum, response, error }) => h('div', { class: 'host' },
      h('div', { class: 'line' }, h('div', null, h('b', null, identity), h('small', null, `Has to check at least ${(MODES[minimum] ?? words(minimum)).toLowerCase()}`)),
        response ? pill(response.checked && response.custody && response.available ? 'Complete' : 'Incomplete', response.checked && response.custody && response.available ? 'ok' : 'warn') : pill('No answer', 'bad')),
      response ? facts(
        kv('Checked from', `Block ${count(response.boundary.height)}`, id(response.boundary.block_id, 'Block ID')), kv('Checks', MODES[response.mode] ?? words(response.mode)),
        Object.entries(SAYS).map(([name, text]) => kv(text, response[name] ? pill('Yes', 'ok') : pill('No', 'warn'))),
        kv('About', `Block ${count(response.at.height)}`, id(response.at.block_id, 'Block ID')))
        : h('small', null, `${words(error ?? 'no answer')}. What it said before no longer counts.`))),
  });
}

/** Others ask an archive to prove itself with a number it cannot know before. The same question can be asked here, in the terminal. */
function claim(scope) {
  return scope.panel({
    title: 'Check this archive',
    needs: ['chain/block'],
    live: true,
    load: async () => ({ genesis: (await call('chain/block', { source: { height: '0' } })).id, at: node.status.verified, split: chosenSplit(node.status) }),
    render: ({ genesis, at, split }) => {
      const fresh = Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, '0')).join('');
      return [
        h('p', null, `Ask it about block ${count(at.height)} the way another node would. It answers whether it checked the chain by itself, has all its data and can hand it out.`),
        command(`nacre --json archive check --challenge ${fresh} --genesis ${genesis} --split ${split ?? 'null'} --at ${quote(JSON.stringify(at))}`),
        h('p', { class: 'note' }, 'The random number is new for each block. Use each command once, and compare the number in the answer.'),
      ];
    },
  });
}

const KINDS = { block: 'Block', tx: 'Transaction', 'signed-tx': 'Signed transaction', receipt: 'Receipt' };

function find(scope) {
  return scope.panel({
    title: 'Find by ID',
    needs: ['chain/search'],
    render: () => form({
      fields: [{ name: 'id', label: 'Block, transaction or receipt ID', kind: 'hash', example: '64 characters' }],
      yes: 'Find', tone: 'sec',
      submit: async ({ id: value }) => {
        dialog({ title: 'Found', className: 'big', body: paged({
          operation: 'chain/search', input: { id: value }, head: ['Kind', 'Block', 'Time', 'By', ''],
          expand: async items => {
            const rows = canReadHeaders() ? await headers(items.map(item => item.at)) : [];
            return items.map(item => ({ ...item, block: rows.find(row => row.id === item.at.block_id) }));
          },
          row: item => [KINDS[item.kind] ?? words(item.kind), count(item.at.height), item.block ? date(item.block.time) : '', /^0+$/.test(item.account) ? '' : account(item.account, node.network),
            h('div', { class: 'row tight' }, item.kind === 'tx' && served('chain/tx') && button('Details', () => openTx(item.id), { small: true, tone: 'ghost' }), item.block && button('Open block', () => openBlock(item.block), { small: true, tone: 'ghost' }))],
          none: empty('Nothing found', 'Check the ID. New transactions show up after their block is checked.'),
        }) });
      },
    }),
  });
}

const PROOFS = ['BalanceProof', 'TxProof', 'ReceiptProof', 'Ancestry', 'ItemDispute'];

/** Check something another node claims, without trusting that node. */
function proof(scope) {
  return scope.panel({
    title: 'Check a proof',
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
          finding(valid, valid ? 'The proof is good' : 'The proof is wrong', detail),
          facts(kv('Proof of', FILES[type][0]), kv('At block', count(at.height), id(at.block_id, 'Block ID')), kv('File', given.file.name))] });
      },
    }),
  });
}

function peers(scope) {
  let list;
  const add = () => {
    const box = dialog({
      title: 'Add a peer',
      body: form({
        fields: [{ name: 'key', label: 'Peer key', kind: 'hash', hint: 'The other operator reads it from their node.' }], yes: 'Add peer',
        submit: async ({ key }) => {
          const { accepted } = await call('node/peer-add', { key });
          if (!accepted) throw new Error('This is the key of your own node.');
          box.close();
          toast('Peer added');
          list?.reload();
        },
      }),
    });
  };
  return [
    scope.panel({
      title: 'Connections',
      needs: ['node/peers'],
      wide: true,
      every: 10,
      tools: served('node/peer-add') && button('Add peer', add, { glyph: 'plus', small: true }),
      load: () => collect('node/peers', {}, 200),
      render: all => (all.length ? links({ peers: all }) : empty('No peers yet', 'Check your internet connection, or add a peer you know.', served('node/peer-add') && button('Add peer', add, { small: true }))),
    }),
    scope.panel({
      title: 'Peers',
      needs: ['node/peers'],
      wide: true,
      render: () => (list = paged({
        operation: 'node/peers', head: ['Peer', 'State', 'Route'],
        row: peer => [id(peer.key, 'Peer key'), pill(peer.up ? 'Connected' : 'Not connected', peer.up ? 'ok' : 'off'), !peer.up ? 'None' : peer.via_relay ? 'Through a relay' : 'Direct'],
        none: empty('No peers yet', 'The list fills when the node connects.'),
      })),
    }),
    scope.panel({
      title: 'Relays',
      needs: ['node/relay-status'],
      every: 10,
      load: async () => (await collect('node/relay-status', {}, 200)).filter(peer => peer.via_relay),
      render: relayed => [
        relayed.length ? relayed.map(peer => h('div', { class: 'line' }, id(peer.key, 'Peer key'), pill('Through a relay', 'ok')))
          : empty('Direct connections only', 'No peer is reached through a relay.'),
        served('node/relay-set') && relayed.length > 0 && button('Use direct connections only', () => confirm({
          title: 'Stop using relays?', body: h('p', null, 'Peers you can only reach through a relay disconnect.'), yes: 'Use direct only',
          run: async () => { await call('node/relay-set', { mode: 0, keys: [] }); toast('Relays off'); },
        }), { small: true }),
      ],
    }),
  ];
}

/** Messages of the connection to other nodes. The node writes only fixed sentences, without names or addresses. */
function logs(scope) {
  let list;
  return scope.panel({
    title: 'Connection log',
    needs: ['node/logs'],
    wide: true,
    tools: served('node/logs') && button('Refresh', () => list.restart(), { small: true, tone: 'ghost' }),
    render: () => [
      h('p', { class: 'caption' }, 'Oldest first. It starts again with the node.'),
      list = paged({
        operation: 'node/logs', head: ['Time', 'Level', 'Message'], last: 'Newest',
        row: line => [stamp(line.time_ms), pill(LEVELS[line.level] ?? words(line.level), { error: 'bad', warn: 'warn' }[line.level] ?? 'off'), line.text],
        none: empty('The log is empty', 'Messages show up here when the node connects to others.'),
      })],
  });
}

const LEVELS = { info: 'Info', warn: 'Warning', error: 'Error' };

export default (scope, section = 'chain') => {
  const views = { chain, peers, logs };
  const open = views[section] ? section : 'chain';
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  return [sections('network', open, [['chain', 'Chain'], ['peers', 'Peers'], ['logs', 'Log']]), h('div', { class: 'grid' }, views[open](scope))];
};
