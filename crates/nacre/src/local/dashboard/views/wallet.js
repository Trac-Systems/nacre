import { built, call, collect, everything, propose, served, HEAD } from '/api.js';
import { limits, segments } from '/charts.js';
import { h, fill } from '/dom.js';
import { NACRE, address, amount, count, date, money, short, until } from '/format.js';
import { lockList, showLock } from '/locks.js';
import { GRACE, WEEK, allowance, allowed, balance, keep, later, move, moves, pay, secretOf, sessionKeys } from '/money.js';
import { recovery, tab } from '/nbe.js';
import { FRESH, addKey, byProgram, cancelRecovery, change, finishRecovery, holdings, revokeKey } from '/owner.js';
import { editRewards, paymentList, showPayment } from '/payments.js';
import { tabMove } from '/service.js';
import { node } from '/state.js';
import { openTx, owned } from '/tx.js';
import { account, button, command, confirm, copy, dialog, empty, explain, facts, finding, form, id, kindName, kv, named, paged, pages, pill, table, toast, unlock } from '/ui.js';
import { earnings, miningPay } from '/views/contribute.js';

let chosen = null;

const label = item => item.label || `Account ${short(item.account)}`;

function watch(done) {
  const box = dialog({
    title: 'Watch an account',
    body: form({
      network: node.network,
      fields: [{ name: 'account', label: 'Address', kind: 'account', example: 'Address' }, { name: 'label', label: 'Name', example: 'For you only' }],
      yes: 'Watch account',
      submit: async values => {
        const added = await call('wallet/watch-add', values);
        chosen = added.account;
        box.close();
        toast('Account added');
        done();
      },
    }),
  });
}

// ---- a new account

const MAKE = 'wallet/new-account';

/** Why the node did not make the account, in its words. */
const UNMADE = {
  'human-action-required': ['This wallet has a recovery passphrase.', 'Add the account in the terminal with nacre wallet create-account.'],
  unverified: ['The password does not open the wallet of this node.', 'Use the password you chose when its first account was made.'],
  busy: ['The wallet is in use.', 'Wait until the terminal or another tab is done with it, then try again.'],
  'limit-exceeded': ['No more accounts can be added for now.', 'Use one of the accounts that has not received anything yet.'],
  'invalid-argument': ['The terminal could not type this password.', 'Use 1 to 1024 bytes, without a tab or another control character.'],
};

function why(error) {
  const [title, next] = UNMADE[error.code] ?? [];
  return title ? { title, next } : explain(error);
}

/** A password field of this dialog. The shared form has none. */
function secretField(id, label, hint) {
  const input = h('input', { type: 'password', id, name: id, autocomplete: 'new-password', spellcheck: 'false' });
  return { input, part: h('div', { class: 'field' }, h('label', { for: id }, label), h('div', { class: 'control' }, input), hint && h('small', null, hint)) };
}

/**
 * The node makes the key the way the terminal does, in its own protected keys
 * folder. The page sends the password once and never gets a key or a file.
 * A new wallet comes back with its recovery phrase, shown here once.
 */
export function makeAccount(done) {
  const first = secretField('new-password', 'Wallet password', 'The node keeps the key encrypted with it. The terminal asks for it whenever this key signs.');
  const again = secretField('new-password-again', 'Password again');
  const clear = () => { first.input.value = ''; again.input.value = ''; };
  const box = dialog({
    title: 'Make an account',
    body: form({
      fields: [{ name: 'label', label: 'Name', example: 'For you only', optional: true }, { part: first.part }, { part: again.part }],
      yes: 'Make account',
      submit: async ({ label }) => {
        const password = first.input.value;
        if (!password) throw new Error('The password is empty.');
        if (password !== again.input.value) throw new Error('The two passwords are not the same.');
        let step;
        try {
          step = await propose(MAKE, label ? { label, password } : { password });
        } catch (error) {
          const { title, next } = why(error);
          throw new Error(`${title} ${next}`.trim());
        }
        clear();
        box.close();
        confirm({
          title: 'Make this account?',
          body: [h('p', null, `The node makes a new key${label ? ` named ${label}` : ''} in its protected keys folder.`),
            h('p', { class: 'note' }, 'If this node has no wallet yet, you see its recovery phrase next, once.')],
          yes: 'Make account', tone: 'go',
          run: async () => {
            let made;
            try {
              made = await step.approve();
            } catch (error) {
              const { title, next } = why(error);
              toast(`${title} ${next}`.trim(), 'bad');
              return;
            }
            chosen = made.account.account;
            if (made.phrase === null) {
              toast('Account added');
              done();
            } else backup(made.phrase, done);
          },
        });
      },
    }),
  });
  box.addEventListener('close', clear);
}

/** The recovery phrase, once. It closes only after the person says it is written down. */
function backup(phrase, done) {
  const kept = h('input', { type: 'checkbox', id: 'phrase-kept' });
  const finish = button('Done', () => box.close(), { tone: 'go', disabled: true });
  kept.addEventListener('change', () => { finish.disabled = !kept.checked; });
  const words = h('ol', { class: 'steps plain' }, phrase.split(' ').map(word => h('li', null, h('b', null, word))));
  const box = dialog({
    title: 'Write down your recovery phrase',
    body: [
      h('p', null, 'This page shows it only now. Anyone with these words can take every account of this wallet. Write them on paper, in this order, and keep it offline. Do not copy them to a file or a message.'),
      words,
      h('div', { class: 'field flag' }, kept, h('label', { for: 'phrase-kept' }, 'I wrote down all words in this order.')),
    ],
    actions: finish,
  });
  // Neither the close button, the backdrop nor Escape ends it early.
  box.querySelector('header .ib').hidden = true;
  box.addEventListener('click', event => { if (event.target === box) event.stopImmediatePropagation(); }, { capture: true });
  box.addEventListener('cancel', event => { if (!kept.checked) event.preventDefault(); });
  box.addEventListener('close', () => {
    words.replaceChildren();
    toast('Account made');
    done();
  });
}

function receive(item) {
  const text = item.address || address(item.account, node.network);
  const box = dialog({
    title: 'Receive',
    body: [h('p', null, 'Send NACRE or other assets on this network to:'), h('code', { class: 'address' }, text)],
    actions: button('Copy address', async () => {
      await copy(text, 'Address');
      box.close();
    }, { tone: 'go' }),
  });
}

function ask(item) {
  const head = node.status.head;
  const box = dialog({
    title: 'Request a payment',
    body: form({
      fields: [
        { name: 'amount', label: 'Amount', kind: 'amount', unit: 'NACRE' },
        { name: 'window', label: 'Valid for', kind: 'number', value: '144', unit: 'blocks' },
        { name: 'memo', label: 'Note', optional: true },
      ],
      yes: 'Create request',
      submit: async values => {
        const payment = await call('wallet/payment-request', { payment: { network: head.network, fork: head.fork, to: item.account, asset: NACRE, amount: String(values.amount), valid_until: String(BigInt(head.height) + BigInt(values.window)), memo: values.memo ?? '' } });
        box.close();
        const text = JSON.stringify(payment);
        dialog({ title: 'Payment request', body: [facts(kv('Amount', money(payment.amount)), kv('Valid until', `Block ${count(payment.valid_until)}`), payment.memo && kv('Note', payment.memo)), h('code', { class: 'address' }, text)], actions: button('Copy request', () => copy(text, 'Request'), { tone: 'go' }) });
      },
    }),
  });
}

function accounts(scope, detail) {
  const panel = scope.panel({
    title: 'Accounts',
    needs: ['wallet/accounts'],
    wide: true,
    tools: [served(MAKE) && button('Make an account', () => makeAccount(() => panel.reload()), { glyph: 'plus', small: true }),
      served('wallet/watch-add') && button('Watch an account', () => watch(() => panel.reload()), { glyph: 'plus', small: true, tone: 'ghost' })],
    load: () => everything('wallet/accounts'),
    render: (items, reload) => {
      if (!items.length) {
        fill(detail);
        return served(MAKE)
          ? empty('No accounts yet', 'Make one here, or watch an address you know.', button('Make an account', () => makeAccount(reload), { tone: 'go', glyph: 'plus' }))
          : empty('No accounts yet', 'Create one in the terminal, or watch an address you know.', command('nacre wallet create'));
      }
      const current = items.find(item => item.account === chosen) ?? items[0];
      const show = item => {
        chosen = item.account;
        for (const row of list.children) row.setAttribute('aria-pressed', String(row.dataset.account === chosen));
        fill(detail, one(scope, item, reload));
      };
      const list = h('div', { class: 'picker' }, items.map(item => h('button', { type: 'button', 'data-account': item.account, onclick: () => show(item) },
        h('b', null, label(item)), h('small', null, `${address(item.account, node.network).slice(0, 14)}…`), item.watch_only && pill('Watching'))));
      show(current);
      return list;
    },
  });
  return panel;
}

function one(scope, item, reload) {
  const network = node.network;
  const able = moves();
  const [main, ...rest] = able;
  const more = rest.length > 0 && h('select', { 'aria-label': 'More payments', class: 'more', onchange: event => {
    const move = rest.find(option => option.operation === event.target.value);
    event.target.value = '';
    if (move) pay({ move, from: item.account, network, done: () => card?.reload() });
  } }, h('option', { value: '' }, 'More payments'), rest.map(move => h('option', { value: move.operation }, move.title)));
  const card = scope.panel({
    title: label(item),
    needs: ['wallet/balance'],
    wide: true,
    live: true,
    tools: item.watch_only && served('wallet/watch-remove') && button('Stop watching', () => confirm({
      title: `Stop watching ${label(item)}?`, body: h('p', null, 'The account itself does not change.'), yes: 'Stop watching',
      run: async () => { await call('wallet/watch-remove', { account: item.account }); chosen = null; toast('Account removed'); reload(); },
    }), { small: true, tone: 'ghost' }),
    load: async () => {
      if (!served('wallet/session-keys') || !served('wallet/session-status')) return { now: await balance(item.account), keys: 0 };
      const { now, keys } = await sessionKeys(item.account);
      return { now, keys: keys.length };
    },
    render: ({ now, keys }) => {
      // Someone else's account can still have a session key for this node.
      const payable = keys > 0 || !item.watch_only;
      const parts = [['Spendable', now.spendable, 'var(--c3)'], ['Not unlocked yet', now.immature, 'var(--c2)'], ['Held as deposits', now.locked, 'var(--c1)']];
      return [
        h('p', { class: 'sum' }, money(now.spendable)),
        h('p', { class: 'note' }, `Spendable at block ${count(now.at.height)}`),
        segments({ label: 'Balance', parts: parts.map(([name, units, color]) => ({ name, value: BigInt(units), color, text: money(units) })) }),
        h('div', { class: 'row' },
          payable && main && served('wallet/session-status') && button(main.title, () => pay({ move: main, from: item.account, network, done: () => card.reload() }), { tone: 'go', glyph: 'send', chain: true }),
          button('Receive', () => receive(item), { glyph: 'receive' }),
          served('wallet/payment-request') && button('Request payment', () => ask(item)),
          served('verify/state') && button('Check on the chain', () => proven(now), { tone: 'ghost' }),
          payable && more),
        item.watch_only && h('p', { class: 'note' }, payable ? 'Payments from here use a session key. The main key is somewhere else.' : 'You can only watch this account here. Its keys are somewhere else.'),
      ];
    },
  });
  return [
    card,
    recurring(scope, item, () => card?.reload()),
    locks(scope, item, () => card?.reload()),
    titles(scope, item),
    scope.panel({
      title: 'Recovery',
      needs: ['wallet/recovery'],
      live: true,
      load: () => call('wallet/recovery', { account: item.account }),
      render: pending => (pending === null ? empty('No recovery in progress', 'If one starts without you, cancel it in the terminal at once.') : recovering(pending, item)),
    }),
    tabs(scope, item),
    // Edits are paid in parts over months, mining after 100 blocks. They never share a sum.
    editRewards(scope, item.account),
    built('wallet/safety') ? miningPay(scope, item.account, 'Mining pay') : earnings(scope, item.account, 'Rewards'),
    scope.panel({
      title: 'History',
      needs: ['wallet/history'],
      wide: true,
      render: () => paged({
        scope, operation: 'wallet/history', input: { account: item.account }, head: ['Block', 'Kind', 'Amount', 'State', 'ID', ''],
        row: entry => [count(entry.at.height), kindName(entry.kind), money(entry.payment_deposit ?? entry.tab_deposit ?? entry.amount, entry.asset), unlock(entry, node.status.head.height), id(entry.id),
          BY_TX.has(entry.kind) && served('chain/tx') && button('Details', () => openTx(entry.id), { small: true, tone: 'ghost' })],
        none: empty('No activity yet', 'Payments and rewards show up here after their block is checked.'),
      }),
    }),
    scope.panel({
      title: 'Session keys',
      needs: ['wallet/session-status', 'wallet/session-keys', 'wallet/balance', 'jobs/read'],
      live: true,
      tools: served('wallet/storage-price') && button('Add a key', () => addKey(item.account), { small: true, glyph: 'plus' }),
      load: () => sessionKeys(item.account),
      render: ({ keys, others, at }) => (keys.length + others.length
        ? [keys.map(key => sessionRow(key, at.height, item)), others.map(key => strangerRow(key, at.height, item))]
        : empty('No session keys', 'This page and your agents pay with a limited session key. Your main key adds one in the terminal.')),
    }),
    !item.watch_only && scope.panel({
      title: 'Backup and keys',
      render: () => [
        h('p', null, 'These run in the terminal. Keys never reach this page. Only an account made here shows its recovery phrase here, once.'),
        h('ol', { class: 'steps plain' }, [['Back up', 'nacre wallet backup --path wallet.backup'], ['Restore', 'nacre wallet restore'], ['Add account', 'nacre wallet create-account --label NAME'], ['Export key', `nacre wallet export-key --account ${item.account} --path key.backup`], ['Unlock', 'nacre wallet unlock --seconds 60']]
          .map(([name, text]) => h('li', null, h('b', null, name), command(text)))),
        h('h3', null, 'Change the account'),
        h('div', { class: 'row' },
          button('New signing rule', () => byProgram('wallet/set-auth', item.account, 'Set a new signing rule', 'The new rule comes from the program that made its keys, for example your agent. Put its bytes in place of ACTION.'), { small: true }),
          button('Recover it', () => byProgram('wallet/recovery-start', item.account, 'Start a recovery', 'This is signed with your recovery key. The new rule comes from the program that made its keys. Put its bytes in place of ACTION.'), { small: true }),
          button('Close account', () => change(item.account, ['wallet/close-account']), { small: true })),
      ],
    }),
  ];
}

/** History rows whose ID is a transaction. */
const BY_TX = new Set(['fee', 'transfer-in', 'transfer-out', 'deposit', 'deposit-return', 'tab-open', 'tab-top-up', 'stream-open', 'schedule-open']);

/** Payments that go on for a while, both those this account makes and those it gets. */
function recurring(scope, item, changed) {
  const { network } = node;
  const opens = ['wallet/stream-open', 'wallet/schedule-open'];
  const start = async operation => {
    const next = BigInt((await call('chain/head')).height) + 1n;
    const given = operation === opens[0] ? { start: String(next), cliff: String(next), end: String(next + MONTH) } : { first: String(next), every: String(MONTH) };
    await pay({ move: move(operation), from: item.account, network, given, done: tx => { changed(); started(tx); } });
  };
  return scope.panel({
    title: 'Payments over time',
    needs: [...opens, 'wallet/recurring-payments', 'wallet/stream-withdraw', 'wallet/schedule-claim', 'wallet/session-status', 'wallet/session-keys', 'wallet/storage-price', 'wallet/balance', 'jobs/read'],
    wide: true,
    render: () => [
      h('div', { class: 'row' }, opens.map(operation => button(move(operation).title, () => start(operation), { small: true, glyph: 'plus', chain: true }))),
      paymentList(scope, item.account, async (act, row) => showPayment(act, row, await owned([row.creator, row.to]), changed)),
    ],
  });
}

/** The usual time between installments: 30 days. */
const MONTH = 4320n;

const CANCELS = 'It starts when a block takes it. After that it is listed under Payments over time, for you and for the person you pay.';
const started = (tx, text = CANCELS, more) => {
  const box = dialog({
    title: 'Payment sent',
    body: [h('p', null, text), h('code', { class: 'address' }, tx), more],
    actions: button('Copy transaction ID', async () => { await copy(tx, 'Transaction ID'); box.close(); }, { tone: 'go' }),
  });
};

/** Money that waits for a block, a secret or a decision. */
function locks(scope, item, changed) {
  const settles = 'It is locked when a block takes it, and you find it under Locks and escrow. Everyone else in it needs this transaction ID.';
  const usual = { 'wallet/time-lock': ['unlock', WEEK], 'wallet/hash-lock': ['refund', 2n * 144n], 'wallet/escrow-open': ['deadline', MONTH] };
  const start = async (operation, given) => {
    const [field, wait] = usual[operation];
    const next = BigInt((await call('chain/head')).height) + 1n;
    await pay({
      move: move(operation), from: item.account, network: node.network, given: { [field]: String(next + wait), ...given },
      done: (tx, values) => {
        changed();
        const secret = values.digest && secretOf(values.digest);
        const place = h('div', { class: 'host' });
        if (secret) keep(place, secret);
        started(tx, settles, place);
      },
    });
  };
  return scope.panel({
    title: 'Locks and escrow',
    needs: [...Object.keys(usual), 'wallet/locks', 'wallet/claim', 'wallet/refund', 'wallet/session-status', 'wallet/session-keys', 'wallet/storage-price', 'wallet/balance', 'chain/search', 'chain/tx', 'chain/receipts', 'jobs/read'],
    wide: true,
    render: () => [
      h('div', { class: 'row' },
        Object.keys(usual).map(operation => button(move(operation).title, () => start(operation), { small: true, glyph: 'plus', chain: true })),
        served('wallet/swap-plan') && button('Plan a swap', () => plan(given => start('wallet/hash-lock', given)), { small: true })),
      lockList(scope, item.account, async (act, row) => showLock(act, row, await owned([item.account, act.to, act.arbiter].filter(Boolean)), item.account, changed)),
      h('h3', null, 'Someone else locked money for you'),
      form({
        fields: [{ name: 'tx', label: 'Transaction that locked it', kind: 'hash', example: '64 characters', hint: 'From the person who locked it.' }],
        yes: 'Open', tone: 'sec',
        submit: ({ tx }) => openTx(tx, { done: changed }),
      }),
    ],
  });
}

/** Chains the node can plan a swap with, and how each one counts its deadline. */
const CHAINS = { BTC: ['Bitcoin', 'Bitcoin block', 'bitcoin-blocks'], TAP: ['TAP', 'Bitcoin block', 'bitcoin-blocks'], ETH: ['Ethereum', 'Time', 'unix-seconds'], TNK: ['Trac Network', 'Trac block', 'trac-blocks'] };

/** Both deadlines of a swap side by side. It plans, and `open` starts the lock on this side. */
function plan(open) {
  const { height } = node.status.head;
  const box = dialog({
    title: 'Plan a swap',
    body: form({
      fields: [
        { name: 'chain', label: 'Other chain', options: Object.entries(CHAINS).map(([key, [name]]) => [key, name]) },
        { name: 'amount', label: 'Your amount', kind: 'amount', unit: 'NACRE' },
        { name: 'refund', label: 'Your refund from block', kind: 'number', value: String(BigInt(height) + 289n), hint: `Now block ${count(height)}. 144 blocks are about a day.` },
        { name: 'block', label: 'Their deadline', kind: 'number', when: inputs => inputs.chain.value !== 'ETH' && `Their deadline, ${CHAINS[inputs.chain.value][1]}` },
        { name: 'time', label: 'Their deadline', kind: 'time', when: inputs => inputs.chain.value === 'ETH' && 'Their deadline, your local time' },
      ],
      yes: 'Show the plan', tone: 'sec',
      submit: async ({ chain, amount: units, refund, block, time }) => {
        const counter = time === undefined ? block : String(time);
        let rows;
        try {
          rows = await collect('wallet/swap-plan', { chain, amount: String(units), refund_height: refund, counter_deadline: counter });
        } catch (error) {
          if (error.code !== 'unsupported') throw error;
          unready(chain);
          return;
        }
        box.close();
        planned(chain, rows, open);
      },
    }),
  });
}

/** The node plans only with chains its operator set up. */
function unready(chain) {
  const [name, , unit] = CHAINS[chain];
  dialog({
    title: `${name} is not set up`,
    className: 'big',
    body: [
      h('p', null, `This node plans swaps only with chains you chose for it. Save this file as swap-endpoints/${chain}.json in the data directory, with your endpoint and contract, and let only yourself read it.`),
      command(JSON.stringify({ endpoint: `your ${name} endpoint`, contract: 'the swap contract there', endpoint_unit: unit, contract_unit: unit })),
    ],
  });
}

const RISKS = {
  work_delay_risk: ['Slow blocks', 'Blocks here can take longer than planned. Your refund then comes later than shown.'],
  reorg_risk: ['Undone blocks', 'Either chain can switch branches and undo a step. Wait for enough blocks before you rely on it.'],
  counterparty_timing_risk: ['Late moves', 'The other side can act at the last moment. Leave enough time between both deadlines.'],
};

function planned(chain, rows, open) {
  const [name, unit] = CHAINS[chain];
  const all = named(rows);
  const { height } = rows[0].at;
  const box = dialog({
    title: `Swap with ${name}`,
    className: 'big',
    body: [
      table(['', 'This chain', name], [
        ['Amount', money(all.amount), 'You agree on it there'],
        ['Money back from', [`Block ${count(all.refund_height)}`, h('small', null, until(all.refund_height, height))],
          chain === 'ETH' ? date(BigInt(all.counter_deadline) * 1000n) : `${unit} ${count(all.counter_deadline)}`],
      ]),
      h('p', null, 'Whoever made the secret locks first and needs the later deadline. The other side locks second and gets its money back first.'),
      h('h3', null, 'What can go wrong'),
      facts(Object.entries(RISKS).filter(([risk]) => all[risk] === '1').map(([, [title, text]]) => kv(title, text))),
      h('p', { class: 'note' }, 'An estimate as of this block. The node does not look at the other chain.'),
    ],
    actions: button('Lock with a secret', async () => { box.close(); await open({ amount: amount(all.amount), refund: all.refund_height }); }, { tone: 'go' }),
  });
}

/** Only the main key changes these. The page makes the command, the terminal signs. */
const titles = (scope, item) => scope.panel({
  title: 'Stakes, names and assets',
  needs: ['wallet/holdings', 'wallet/resolve', 'wallet/storage-price', 'wallet/balance', 'jobs/read'],
  wide: true,
  tools: button('New', () => change(item.account, FRESH), { small: true, glyph: 'plus' }),
  render: () => [
    holdings(scope, item.account),
    h('p', { class: 'note' }, item.watch_only ? 'The main key of this account is somewhere else. Run the commands there.' : 'Your main key signs every change in the terminal.'),
    form({
      fields: [{ name: 'name', label: 'Look up a name', example: 'coffee-bar' }], yes: 'Look up', tone: 'sec',
      submit: async ({ name }) => {
        const found = await call('wallet/resolve', { name, source: HEAD });
        dialog({ title: name, body: facts(kv('Points to', h('code', { class: 'full' }, address(found.account, node.network)))) });
      },
    }),
  ],
});

/** Check the balance against the state this node reached by itself. */
async function proven({ proof, at, account: owner }) {
  const { valid, detail } = await call('verify/state', { proof, at });
  dialog({ title: 'Balance check', body: [
    finding(valid, valid ? 'This balance is on the chain' : 'This balance is not on the chain', detail),
    facts(kv('Account', account(owner, node.network)), kv('At block', count(at.height), id(at.block_id, 'Block ID')), kv('Proof', id(proof.id, 'Proof ID')))] });
}

/** Tabs this account pays for. Tabs it earns from are under Serve. */
function tabs(scope, item) {
  const { network } = node;
  const go = async (operation, given) => pay({ move: operation === 'wallet/tab-close' ? move(operation) : await tabMove(operation), from: item.account, network, given, done: () => panel?.reload() });
  const panel = scope.panel({
    title: 'Tabs',
    needs: ['serve/tabs', 'wallet/tab-open', 'wallet/tab-top-up', 'wallet/tab-close', 'wallet/session-status', 'wallet/session-keys', 'wallet/storage-price', 'wallet/balance', 'jobs/read'],
    wide: true,
    live: true,
    load: async () => {
      const [rows, { keys, at }] = await Promise.all([collect('serve/tabs', { account: item.account }, 400), sessionKeys(item.account)]);
      return { rows: rows.filter(row => row.client === item.account).map(row => ({ id: row.tab_id, ...tab(row.terms) })), payable: keys.length > 0 || !item.watch_only, height: BigInt(at.height) };
    },
    render: ({ rows, payable, height }) => {
      const open = payable && button('Open a tab', () => go('wallet/tab-open', { expiry: String(height + WEEK) }), { small: true, glyph: 'plus', chain: true });
      return [
        pages(rows, row => tabRow(row, height, payable, go), empty('No tabs', 'A tab prepays one provider. What it does not collect comes back.', open)),
        rows.length > 0 && open && h('div', { class: 'row' }, open),
      ];
    },
  });
  return panel;
}

/** Requests count for the next block, so each limit is one block earlier than the rule. */
function tabRow(row, height, payable, go) {
  const back = row.expiry + GRACE;
  const running = height + 1n < row.expiry;
  const over = height + 1n >= back;
  return h('div', { class: 'line tab' },
    h('div', null, h('b', null, money(row.deposit)), h('small', null, 'Provider ', account(row.provider, node.network)), h('small', null, 'Tab ', id(row.id, 'Tab ID')),
      h('small', null, running ? `Ends at block ${count(row.expiry)}, ${until(row.expiry, height)}` : over ? 'Nothing was collected. Close it to get the deposit back.' : `The provider can collect until block ${count(back - 1n)}, ${until(back - 1n, height)}`)),
    running ? pill('Open', 'ok') : pill(over ? 'Can be closed' : 'Ended', 'warn'),
    payable && running && button('Add', () => go('wallet/tab-top-up', { id: row.id }), { small: true, chain: true }),
    payable && over && button('Close tab', () => go('wallet/tab-close', { id: row.id }), { small: true, chain: true }));
}

/** What a payment under this key still fits into. A daily limit frees up by itself, an approval does not. */
function sessionRow(key, head, item) {
  const used = ({ cap, left }) => ({ used: cap - left, limit: cap });
  const what = allowed(key).join(', ') || 'No payments';
  return h('div', { class: 'host' },
    h('div', { class: 'line' }, h('div', null, h('b', null, `Session key ${key.number}`), h('small', null, what)), key.active ? pill('Active', 'ok') : pill('Ended', 'bad'), ending(key, item)),
    key.active && [
      limits({ label: `Limits of session key ${key.number}`, show: units => amount(units), rows: [
        { name: 'Spent today', ...used(key.today) }, { name: 'Spent in all', ...used(key.spend) }, { name: 'Fees in all', ...used(key.fees) }].filter(row => row.limit > 0n) }),
      h('small', null, `${count(key.requests.left)} of ${count(key.requests.cap)} payments left under the approval of this page. The daily limit counts the last 144 blocks.`)],
    h('small', null, `${key.active ? 'Ends' : 'Ended'} at block ${count(key.expiry)}, ${until(key.expiry, head)}. ${reach(key)} Lane ${key.lane}, next number ${count(key.queued)}.${key.queued > key.nonce ? ` ${count(key.queued - key.nonce)} waiting for a block.` : ''}`));
}

/** Only a key with a known number can be named to the chain. */
const ending = (key, item) => key.number !== null && button('End', () => revokeKey(item.account, { number: key.number, expiry: key.chainExpiry ?? key.expiry }), { small: true, tone: 'ghost', title: 'End this key before its last block' });

const reach = ({ recipients }) => (recipients === null ? 'Can pay anyone.' : recipients.length ? `Can pay ${count(recipients.length)} chosen ${recipients.length === 1 ? 'account' : 'accounts'}.` : 'Can pay only this account.');

/** A key on the chain that this page has no approval for, for example one of an agent. */
function strangerRow(key, head, item) {
  const today = allowance(key, head);
  const over = key.expiry <= BigInt(head);
  return h('div', { class: 'host' },
    h('div', { class: 'line' }, h('div', null, h('b', null, key.number === null ? 'Another session key' : `Session key ${key.number}`), h('small', null, allowed(key).join(', ') || 'No payments')), over ? pill('Ended') : pill('Not for this page', 'off'), ending(key, item)),
    today.cap > 0n && !over && limits({ label: 'Spent today', show: units => amount(units), rows: [{ name: 'Spent today', used: today.cap - today.left, limit: today.cap }] }),
    h('small', null, `${over ? 'Ended' : 'Ends'} at block ${count(key.expiry)}, ${until(key.expiry, head)}. ${reach(key)}`));
}

function recovering(pending, item) {
  const found = recovery(pending);
  const head = node.status.head.height;
  const due = found && BigInt(head) + 1n >= found.finish;
  return h('div', { class: 'notice' }, h('div', null, h('b', null, 'A recovery is in progress'),
    h('p', null, `${found ? `It can take over this account at block ${count(found.finish)}, ${until(found.finish, head)}. ` : ''}If you did not start it, cancel it now.`),
    h('div', { class: 'row' }, button('Cancel the recovery', () => cancelRecovery(item.account), { small: true }), due && button('Finish it', () => finishRecovery(item.account), { small: true, tone: 'ghost' }))));
}

export default scope => {
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  later().forEach(({ title, operation }) => scope.has(title, operation));
  // The cards of an account are drawn after this list is.
  scope.has('Edit rewards', 'wallet/safety');
  const detail = h('div', { class: 'grid' });
  const list = accounts(scope, detail);
  if (!list) {
    for (const [title, ...needs] of [['Balance', 'wallet/balance'], ['History', 'wallet/history'], ['Rewards', 'wallet/earnings'], ['Session keys', 'wallet/session-keys'], ['Recovery', 'wallet/recovery']]) scope.has(title, ...needs);
  }
  const create = !list && scope.panel({
    title: 'Create an account',
    render: () => [h('p', null, 'Run this in the terminal on this computer. It shows your recovery phrase once.'), command('nacre wallet create'),
      h('p', { class: 'note' }, 'Keys and phrases never reach this page.')],
  });
  return [h('div', { class: 'grid' }, list, create), detail];
};

