import { built, call, collect, everything, propose, served, HEAD } from '/api.js';
import { coin, info, limits, segments } from '/charts.js';
import { h, fill } from '/dom.js';
import { NACRE, address, amount, count, date, money, short, until } from '/format.js';
import { lockList, showLock } from '/locks.js';
import { GRACE, KEYLESS, OFF, WEEK, allowance, allowed, balance, keep, move, moves, pay, payDoor, payable, secretOf, sessionKeys, trains, unpayable } from '/money.js';
import { recovery, tab } from '/nbe.js';
import { holdings } from '/owner.js';
import { editRewards, paymentList, showPayment } from '/payments.js';
import { tabMove } from '/service.js';
import { learnAccounts, learnPayout, node } from '/state.js';
import { STATES, canSetUp, machineCard, machineRow, machinesIfAllowed, openRequests, requestRow, revoke, setUpPayments } from '/training-keys.js';
import { openTx, owned } from '/tx.js';
import { account, button, byName, confirm, copy, dialog, empty, explain, facts, failed, finding, form, id, kindName, kv, notice, paged, pages, pill, sections, table, toast, unlock } from '/ui.js';
import { profile } from '/views/blocks.js';
import { earnings, miningPay } from '/views/mining.js';

let chosen = null;

const label = item => item.label || `Account ${short(item.account)}`;

function watch(done) {
  const box = dialog({
    title: 'Watch an account',
    why: 'You see its balance here. You cannot spend from it.',
    body: form({
      network: node.network,
      fields: [{ name: 'account', label: 'Address', kind: 'account', example: 'Address' }, { name: 'label', label: 'Name', example: 'For you only' }],
      yes: 'Watch account',
      submit: async values => {
        const added = await call('wallet/watch-add', values);
        await learnAccounts();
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
const canSetUpLater = () => built('wallet/training-request');

/** Why the node did not make the account, in its words. */
const UNMADE = {
  'human-action-required': ['This wallet has an extra passphrase.', 'It cannot get more accounts on this page.'],
  unverified: ['This is not the password of your wallet.', 'Use the one you chose for your first account.'],
  busy: ['The wallet is in use.', 'Try again in a moment.'],
  'limit-exceeded': ['No more accounts for now.', 'Use one that has not received anything yet.'],
  'invalid-argument': ['This password does not work.', 'Leave out tabs and other special keys.'],
};

function reason(error) {
  const [title, next] = UNMADE[error.code] ?? [];
  return title ? { title, next } : explain(error);
}

/** A password field of this dialog. The shared form has none. */
function secretField(id, label, hint) {
  const input = h('input', { type: 'password', id, name: id, autocomplete: 'new-password', spellcheck: 'false' });
  return { input, part: h('div', { class: 'field' }, h('div', { class: 'label' }, h('label', { for: id }, label), hint && info(hint)), h('div', { class: 'control' }, input)) };
}

/**
 * The node makes the key the way the terminal does, in its own protected keys
 * folder. The page sends the password once and never gets a key or a file.
 * A new wallet comes back with its recovery phrase, shown here once.
 */
export function makeAccount(done) {
  const first = secretField('new-password', 'Wallet password', 'It protects the key on this computer. Nobody can reset it for you.');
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
          const { title, next } = reason(error);
          throw new Error(`${title} ${next}`.trim());
        }
        clear();
        box.close();
        confirm({
          title: 'Make this account?',
          why: 'If this is your first account, you see its recovery phrase next, once.',
          body: facts(kv('Name', label || 'None'), kv('Kept', 'On this computer'), kv('Payments from this page', 'Off', canSetUpLater() ? 'You can set them up later' : 'You can receive and mine', KEYLESS)),
          yes: 'Make account', tone: 'go',
          run: async () => {
            let made;
            try {
              made = await step.approve();
            } catch (error) {
              const { title, next } = reason(error);
              toast(`${title} ${next}`.trim(), 'bad');
              return;
            }
            chosen = made.account.account;
            await learnAccounts();
            await learnPayout();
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
  const words = h('ol', { class: 'phrase' }, phrase.split(' ').map((word, i) => h('li', null, h('small', null, i + 1), h('b', null, word))));
  const box = dialog({
    title: 'Write down your recovery phrase',
    body: [
      notice('You see it only now', 'Write the words on paper, in this order. Anyone who has them can take your money.'),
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
    body: [h('div', { class: 'label' }, 'Your address'), h('code', { class: 'address' }, text)],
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
    why: 'Makes a text you can send to someone. Their wallet fills in the payment from it.',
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

/** The accounts and, below them, the open tab about the chosen one. */
function accounts(scope, detail, draw) {
  const panel = scope.panel({
    title: 'Accounts',
    needs: ['wallet/accounts'],
    wide: true,
    tools: [served(MAKE) && button('New account', () => makeAccount(() => panel.reload()), { glyph: 'plus', small: true }),
      served('wallet/watch-add') && button('Watch', () => watch(() => panel.reload()), { small: true, tone: 'ghost' })],
    load: () => everything('wallet/accounts'),
    render: (items, reload) => {
      if (!items.length) {
        fill(detail);
        return empty('No account yet', served(MAKE) ? 'Make one to receive, mine and send.' : 'Accounts of this node show up here.', served(MAKE) && button('Make an account', () => makeAccount(reload), { tone: 'go', glyph: 'plus' }));
      }
      const current = items.find(item => item.account === chosen) ?? items[0];
      const show = item => {
        chosen = item.account;
        for (const row of list.children) row.setAttribute('aria-pressed', String(row.dataset.account === chosen));
        fill(detail, draw(scope, item, reload));
      };
      const list = h('div', { class: 'picker' }, items.map(item => h('button', { type: 'button', 'data-account': item.account, onclick: () => show(item) },
        h('b', null, label(item)), h('small', null, `${address(item.account, node.network).slice(0, 14)}…`), item.watch_only && pill('Watching'))));
      show(current);
      return list;
    },
  });
  return panel;
}

/** Requests for a key to pay with that nobody approved yet. */
const asked = (account, items) => openRequests(account, items).filter(({ kind }) => kind === 'payments');
/** The state of a key to pay with that is on its way. */
const pending = (account, items) => (asked(account, items).length ? 'waiting' : items.find(row => row.kind === 'payments' && ['waiting', 'queued'].includes(row.state))?.state ?? null);

/** What there is, and the ways to send and receive. */
function overview(scope, item, reload) {
  const { network } = node;
  const others = rest => rest.length > 0 && h('select', { 'aria-label': 'More payments', class: 'more', onchange: event => {
    const move = rest.find(option => option.operation === event.target.value);
    event.target.value = '';
    if (move) pay({ move, from: item.account, network, done: () => card?.reload() });
  } }, h('option', { value: '' }, 'More'), rest.map(move => h('option', { value: move.operation }, move.title)));
  const card = scope.panel({
    title: 'Balance',
    needs: ['wallet/balance'],
    wide: true,
    live: true,
    tools: item.watch_only && served('wallet/watch-remove') && button('Stop watching', () => confirm({
      title: `Stop watching ${label(item)}?`, body: h('p', { class: 'say' }, 'The account itself does not change.'), yes: 'Stop watching',
      run: async () => { await call('wallet/watch-remove', { account: item.account }); await learnAccounts(); chosen = null; toast('Account removed'); reload(); },
    }), { small: true, tone: 'ghost' }),
    load: async () => {
      if (!served('wallet/session-keys') || !served('wallet/session-status')) return { now: await balance(item.account), keys: 0, off: null, ways: null };
      const { owner, now, keys, others } = await sessionKeys(item.account);
      const off = unpayable(keys, others);
      return { now, keys: keys.filter(key => !trains(key)).length, off, ways: moves().filter(move => payable(keys, move)).map(move => move.operation), coming: off && owner ? pending(item.account, await machinesIfAllowed(item.account)) : null };
    },
    render: ({ now, keys, off, ways, coming }) => {
      // Someone else's account can still have a session key for this node.
      const known = keys > 0 || !item.watch_only;
      const open = known && !off;
      // Only what the key of this page allows.
      const [main, ...rest] = moves().filter(({ operation }) => ways === null || ways.includes(operation));
      const parts = [['Ready to spend', now.spendable, 'var(--c3)'], ['Ready soon', now.immature, 'var(--c2)'], ['Held as deposits', now.locked, 'var(--c1)']];
      return [
        h('p', { class: 'sum' }, coin(now.spendable)),
        segments({ label: 'Balance', parts: parts.map(([name, units, color]) => ({ name, value: BigInt(units), color })) }),
        h('div', { class: 'row' },
          open && main && served('wallet/session-status') && button(main.title, () => pay({ move: main, from: item.account, network, done: () => card.reload() }), { tone: 'go', glyph: 'send', chain: true }),
          button('Receive', () => receive(item), { glyph: 'receive' }),
          served('wallet/payment-request') && button('Request payment', () => ask(item)),
          open && others(rest)),
        known && off && h('div', { class: 'row' }, pill(OFF), info(off), coming ? [pill(...STATES[coming].slice(0, 2)), h('a', { class: 'btn sec small', href: '#/wallet/security' }, 'See the request')] : payDoor(item.account, () => card.reload())),
      ];
    },
  });
  return [
    card,
    scope.panel({
      title: 'Activity',
      needs: ['wallet/history'],
      wide: true,
      render: () => paged({
        scope, operation: 'wallet/history', input: { account: item.account }, head: ['What', 'Amount', 'Block', 'State'],
        // A payment opens itself, anything else the block it came with.
        row: entry => [h('a', { class: 'row-link', href: `#/blocks/${entry.at.height}`, onclick: event => {
          if (!BY_TX.has(entry.kind) || !served('chain/tx')) return;
          event.preventDefault();
          openTx(entry.id).catch(failed);
        } }, kindName(entry.kind)), coin(entry.payment_deposit ?? entry.tab_deposit ?? entry.amount, entry.asset), count(entry.at.height), unlock(entry, node.status.head.height)],
        none: empty('Nothing yet', 'Payments and mined coins show up here.'),
      }),
    }),
  ];
}

/** What mining and training brought in. Edits are paid in parts over months, mining after 100 blocks. They never share a sum. */
const income = (scope, item) => [built('wallet/safety') ? miningPay(scope, item.account, 'Mining') : earnings(scope, item.account, 'Rewards'), editRewards(scope, item.account)];

/** Payments that go on for a while or wait for something. */
function scheduled(scope, item) {
  return [recurring(scope, item, () => {}), locks(scope, item, () => {}), tabs(scope, item)];
}

/** The entry of a key in the list that can renew and end it. Two alike differ in what they used today. */
function entryOf(key, items) {
  const { limit } = key.limits.find(({ asset }) => asset === NACRE) ?? { limit: 0n };
  const alike = items.filter(row => row.kind !== 'training' && BigInt(row.actions) === key.actions && BigInt(row.limit) === limit && BigInt(row.expiry) === (key.chainExpiry ?? key.expiry) && JSON.stringify(row.recipients) === JSON.stringify(key.recipients));
  const exact = alike.filter(row => key.today && BigInt(row.used) === key.today.cap - key.today.left);
  return alike.length > 1 ? (exact.length === 1 ? exact[0] : null) : alike[0] ?? null;
}

/** The keys that can pay for this account, and whether someone tries to take it over. */
function security(scope, item) {
  return [
    machineCard(scope, item),
    scope.panel({
      title: 'Spending keys',
      why: 'This page and your agents never hold the main key. They pay with a spending key that has a daily limit and an end. You approve each key once.',
      needs: ['wallet/session-status', 'wallet/session-keys', 'wallet/balance', 'jobs/read'],
      wide: true,
      live: true,
      load: async () => {
        const { owner, keys, others, at } = await sessionKeys(item.account);
        // An account that never received anything has no keys to ask about.
        const items = owner ? await machinesIfAllowed(item.account) : [];
        const pays = list => list.filter(key => !trains(key));
        return { keys: pays(keys), others: pays(others), at, items, open: asked(item.account, items) };
      },
      render: ({ keys, others, at, items, open }, reload) => {
        const tools = key => keyTools(item, entryOf(key, items), reload);
        const coming = items.filter(row => row.kind === 'payments' && ['waiting', 'queued', 'incomplete', 'displaced'].includes(row.state));
        const off = unpayable(keys, others);
        const door = off && !coming.length && !open.length && payDoor(item.account, reload);
        if (!keys.length && !others.length && !coming.length && !open.length) return empty(item.watch_only ? 'No spending key' : [OFF, ' ', info(KEYLESS)], item.watch_only ? 'You only watch this account.' : 'You can receive and mine.', door);
        return [
          open.map(request => requestRow(request, reload)),
          coming.map(row => machineRow(item.account, row, at.height, reload)),
          keys.map(key => sessionRow(key, at.height, tools(key))), others.map(key => strangerRow(key, at.height, tools(key))),
          door && h('div', { class: 'row' }, door)];
      },
    }),
    scope.panel({
      title: 'Recovery',
      why: 'A recovery replaces the main key of this account, for example after you lost it. Your recovery key starts it, and it takes some time so that you can stop a thief.',
      needs: ['wallet/recovery'],
      wide: true,
      live: true,
      load: () => call('wallet/recovery', { account: item.account }),
      render: pending => (pending === null ? h('div', { class: 'line' }, h('div', null, 'No recovery is running'), pill('Safe', 'ok')) : recovering(pending)),
    }),
    served('verify/state') && scope.panel({
      title: 'Balance check', why: 'Proves that the balance shown here is really on the chain.', wide: true, needs: ['wallet/balance'],
      render: () => h('div', { class: 'row' }, button('Check my balance', async () => proven(await balance(item.account)), { small: true })),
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
    title: 'Scheduled payments',
    why: 'Money that goes to someone bit by bit, or in fixed parts.',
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

const CANCELS = 'It starts with the next block.';
const started = (tx, text = CANCELS, more) => {
  const box = dialog({
    title: 'Sent',
    body: [h('p', { class: 'say' }, text), kv('Transaction', h('code', { class: 'full' }, tx)), more],
    actions: button('Copy transaction ID', async () => { await copy(tx, 'Transaction ID'); box.close(); }, { tone: 'go' }),
  });
};

/** Money that waits for a block, a secret or a decision. */
function locks(scope, item, changed) {
  const settles = 'It is locked with the next block. Give the transaction ID to everyone else in it.';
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
    title: 'Locked money',
    why: 'Money that waits for a block, a secret, or a decision by someone you both trust.',
    needs: [...Object.keys(usual), 'wallet/locks', 'wallet/claim', 'wallet/refund', 'wallet/session-status', 'wallet/session-keys', 'wallet/storage-price', 'wallet/balance', 'chain/search', 'chain/tx', 'chain/receipts', 'jobs/read'],
    wide: true,
    render: () => [
      h('div', { class: 'row' },
        Object.keys(usual).map(operation => button(move(operation).title, () => start(operation), { small: true, glyph: 'plus', chain: true })),
        served('wallet/swap-plan') && button('Plan a swap', () => plan(given => start('wallet/hash-lock', given)), { small: true })),
      lockList(scope, item.account, async (act, row) => showLock(act, row, await owned([item.account, act.to, act.arbiter].filter(Boolean)), item.account, changed)),
      h('h3', null, 'Did someone lock money for you?'),
      form({
        fields: [{ name: 'tx', label: 'Their transaction', kind: 'hash', example: '64 characters', hint: 'Ask the person who locked it for the transaction ID.' }],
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
  const [name] = CHAINS[chain];
  dialog({ title: `${name} is not set up`, body: empty('This node cannot plan swaps with it yet', 'Choose another network.') });
}

const RISKS = {
  work_delay_risk: ['Slow blocks', 'Your refund can come later than shown.'],
  reorg_risk: ['Undone blocks', 'Wait for enough blocks before you rely on a step.'],
  counterparty_timing_risk: ['Late moves', 'Leave enough time between both deadlines.'],
};

function planned(chain, rows, open) {
  const [name, unit] = CHAINS[chain];
  const all = byName(rows);
  const { height } = rows[0].at;
  const box = dialog({
    title: `Swap with ${name}`,
    why: 'Whoever made the secret locks first and needs the later deadline. This is an estimate. The node does not look at the other network.',
    className: 'big',
    body: [
      table(['', 'Here', name], [
        ['Amount', money(all.amount), 'You agree on it there'],
        ['Money back from', [`Block ${count(all.refund_height)}`, h('small', null, until(all.refund_height, height))],
          chain === 'ETH' ? date(BigInt(all.counter_deadline) * 1000n) : `${unit} ${count(all.counter_deadline)}`],
      ]),
      h('h3', null, 'What can go wrong'),
      facts(Object.entries(RISKS).filter(([risk]) => all[risk] === '1').map(([, [title, text]]) => kv(title, text))),
    ],
    actions: button('Lock with a secret', async () => { box.close(); await open({ amount: amount(all.amount), refund: all.refund_height }); }, { tone: 'go' }),
  });
}

/** Names, stakes and assets, for looking. */
const titles = (scope, item) => scope.panel({
  title: 'Names, stakes and assets',
  why: 'Changing these needs the main key of the account, which this page never holds.',
  needs: ['wallet/holdings', 'wallet/resolve', 'wallet/storage-price', 'wallet/balance', 'jobs/read'],
  wide: true,
  render: () => [
    holdings(scope, item.account),
    form({
      fields: [{ name: 'name', label: 'Look up a name', example: 'coffee-bar', hint: 'People can register a short name for their address.' }], yes: 'Look up', tone: 'sec',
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
    finding(valid, valid ? 'This balance is right' : 'This balance is wrong', !valid && detail),
    facts(kv('Account', account(owner, node.network)), kv('At block', count(at.height), id(at.block_id, 'Block ID')), kv('Proof', id(proof.id, 'Proof ID')))] });
}

/** Balances this account prepaid to providers. Those it earns from are under Paid answers. */
function tabs(scope, item) {
  const { network } = node;
  const go = async (operation, given) => pay({ move: operation === 'wallet/tab-close' ? move(operation) : await tabMove(operation), from: item.account, network, given, done: () => panel?.reload() });
  const panel = scope.panel({
    title: 'Prepaid answers',
    why: 'Money you put down with a provider who answers questions with the AI model. It collects only what your questions cost.',
    needs: ['serve/tabs', 'wallet/tab-open', 'wallet/tab-top-up', 'wallet/tab-close', 'wallet/session-status', 'wallet/session-keys', 'wallet/storage-price', 'wallet/balance', 'jobs/read'],
    wide: true,
    live: true,
    load: async () => {
      const [rows, { keys, at }] = await Promise.all([collect('serve/tabs', { account: item.account }, 400), sessionKeys(item.account)]);
      return { rows: rows.filter(row => row.client === item.account).map(row => ({ id: row.tab_id, ...tab(row.terms) })), payable: keys.length > 0 || !item.watch_only, height: BigInt(at.height) };
    },
    render: ({ rows, payable, height }) => {
      const open = payable && button('Prepay a provider', () => go('wallet/tab-open', { expiry: String(height + WEEK) }), { small: true, glyph: 'plus', chain: true });
      return [
        pages(rows, row => tabRow(row, height, payable, go), empty('Nothing prepaid', 'Only needed to ask a provider.', open)),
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
    h('div', null, h('b', null, coin(row.deposit)), h('small', null, 'Provider ', account(row.provider, node.network)), h('small', null, 'ID ', id(row.id, 'ID')),
      h('small', null, running ? `Ends ${until(row.expiry, height)}` : over ? 'Close it to get the money back.' : `The provider can collect ${until(back - 1n, height)}`)),
    running ? pill('Open', 'ok') : pill(over ? 'Can be closed' : 'Ended', 'warn'),
    payable && running && button('Add', () => go('wallet/tab-top-up', { id: row.id }), { small: true, chain: true }),
    payable && over && button('Close it', () => go('wallet/tab-close', { id: row.id }), { small: true, chain: true }));
}

/** What a person can do about a key. Both need the wallet of the account on this computer. */
function keyTools({ account: owner }, row, reload) {
  if (!row || !canSetUp(owner) || ['revoking', 'revoked'].includes(row.state)) return null;
  return h('div', { class: 'row' },
    row.kind === 'payments' && row.local && button('Renew', () => setUpPayments({ account: owner, old: row, done: reload }), { small: true, tone: row.state === 'expiring' ? 'go' : 'sec', chain: true }),
    button(row.state === 'expired' ? 'Remove' : 'Revoke', () => revoke(owner, row, reload), { small: true, tone: 'ghost', chain: true }));
}

/** What a payment under this key still fits into. A daily limit frees up by itself, an approval does not. */
function sessionRow(key, head, tools) {
  const used = ({ cap, left }) => ({ used: cap - left, limit: cap });
  return h('div', { class: 'host key-row' },
    h('div', { class: 'line' }, h('div', null, h('b', null, 'Spending key'), h('small', null, 'For this page')), key.active ? pill('Active', 'ok') : pill('Ended', 'bad')),
    key.active && limits({ label: 'Limits of this spending key', show: units => coin(units), rows: [
      { name: 'Spent today', ...used(key.today) }, { name: 'Spent in all', ...used(key.spend) }, { name: 'Fees in all', ...used(key.fees) }].filter(row => row.limit > 0n) }),
    facts(kv('May', allowed(key).join(', ') || 'Nothing'), kv('Can pay', reach(key)), key.active && kv('Payments left', `${count(key.requests.left)} of ${count(key.requests.cap)}`), kv(key.active ? 'Ends' : 'Ended', `Block ${count(key.expiry)}`, until(key.expiry, head))),
    tools);
}

const reach = ({ recipients }) => (recipients === null ? 'Anyone' : recipients.length ? `${count(recipients.length)} chosen ${recipients.length === 1 ? 'account' : 'accounts'}` : 'Only this account');

/** A key on the chain that this page has no approval for, for example one of an agent. */
function strangerRow(key, head, tools) {
  const today = allowance(key, head);
  const over = key.expiry <= BigInt(head);
  return h('div', { class: 'host key-row' },
    h('div', { class: 'line' }, h('div', null, h('b', null, 'Another spending key'), h('small', null, 'For an agent or another program')), over ? pill('Ended') : pill('Active', 'ok')),
    today.cap > 0n && !over && limits({ label: 'Spent today', show: units => coin(units), rows: [{ name: 'Spent today', used: today.cap - today.left, limit: today.cap }] }),
    facts(kv('May', allowed(key).join(', ') || 'Nothing'), kv('Can pay', reach(key)), kv(over ? 'Ended' : 'Ends', `Block ${count(key.expiry)}`, until(key.expiry, head))),
    tools);
}

function recovering(pending) {
  const found = recovery(pending);
  const head = node.status.head.height;
  return h('div', { class: 'notice bad' }, h('div', null, h('b', null, 'Someone is taking over this account'),
    h('p', null, `${found ? `It is done at block ${count(found.finish)}, ${until(found.finish, head)}. ` : ''}If it is not you, stop it now with your main key.`)));
}

const VIEWS = {
  overview: ['Overview', overview], earnings: ['Earnings', income], scheduled: ['Scheduled', scheduled], assets: ['Assets', (scope, item) => [titles(scope, item)]], security: ['Security', security],
};

export default (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  // The explorer reads a public account without adding it to the wallet.
  if (node.accountsDenied && node.miningPayout && served('wallet/balance')) {
    return h('div', { class: 'grid' }, profile(scope, node.miningPayout, { watching: true }));
  }
  const open = VIEWS[section] ? section : 'overview';
  const detail = h('div', { class: 'grid' });
  const list = accounts(scope, detail, VIEWS[open][1]);
  if (!list) return h('section', { class: 'card' }, h('div', { class: 'card-body' }, empty('Not allowed on this page', 'Whoever set up this node left the wallet out.')));
  return [sections('wallet', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), list, detail];
};
