import { call, collect, read, served, HEAD } from '/api.js';
import { coin, limits } from '/charts.js';
import { h } from '/dom.js';
import { FILE, bring } from '/files.js';
import { address, compact, count, money, until } from '/format.js';
import { WEEK, fromAccount, pay } from '/money.js';
import { offer as parse, tab } from '/nbe.js';
import { begin, checkerForm, halt, reprice, requestForm, service, tabMove } from '/service.js';
import { node, standstill } from '/state.js';
import { account, button, confirm, empty, form, id, lead, paged, pill, start, stats } from '/ui.js';
import { earnings } from '/views/mining.js';
import { answering } from '/views/model.js';

/** Why nothing can be started or asked from here. */
const NOTES = {
  closed: () => empty('Not open yet', 'The network has not turned on paid answers.'),
  unknown: () => empty('Not known right now', standstill() ? 'Home shows why.' : 'Look again in a moment.'),
};

function state(scope, paid) {
  return scope.panel({
    title: 'Paid answers',
    why: 'Your computer can answer questions of others with the AI model and get paid for it.',
    needs: ['serve/status'],
    wide: true,
    every: 6,
    // An account without a provider record reads as not found.
    load: () => call('serve/status').catch(error => { if (error.code === 'not-found') return null; throw error; }),
    render: (now, reload) => {
      const has = now && !/^0+$/.test(now.account);
      const on = now?.enabled === true;
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, on ? 'Answering' : 'Not answering'), h('small', null, has && ['Paid to ', account(now.account, node.network)])),
          paid === 'closed' ? pill('Not open yet') : on ? pill('On', 'ok') : pill('Off')),
        !on && NOTES[paid]?.(),
        has && stats(
          lead(count(now.tabs), 'Customers'),
          lead(money(now.price_in), 'Price for reading', undefined, 'Per million word pieces of a question.'),
          lead(money(now.price_out), 'Price for writing', undefined, 'Per million word pieces of an answer.')),
        (on || paid === 'open') && h('div', { class: 'row' },
          !on && has && served('serve/start') && served('model/release') && button('Start answering', () => begin(now, scope, reload), { tone: 'go', glyph: 'play', chain: true }),
          on && served('serve/set-price') && button('Change prices', () => reprice(now, reload), { chain: true }),
          on && served('serve/stop') && button('Stop answering', () => confirm({
            title: 'Stop answering?',
            body: h('p', { class: 'say' }, 'New questions are refused.'),
            yes: 'Stop answering',
            run: () => halt(reload),
          }), { glyph: 'stop' })),
        paid !== 'closed' && !has && empty('Not set up', 'Your agent can prepare it. It needs a stake.'),
      ];
    },
  });
}

function tabs(scope, owner) {
  return scope.panel({
    title: 'Customers',
    why: 'Each customer prepays an amount. You collect what their questions cost.',
    needs: ['serve/tabs'],
    wide: true,
    render: () => paged({
      scope, operation: 'serve/tabs', input: { account: owner }, head: ['ID', 'Customer', 'Prepaid', 'Ends'],
      // The list also has tabs this account pays for. Those are in the wallet.
      expand: items => items.map(item => ({ ...item, terms: tab(item.terms) })).filter(item => item.terms?.provider === owner),
      row: ({ terms, ...item }) => {
        return [id(item.tab_id), account(item.client, node.network), money(terms.deposit), [`Block ${count(terms.expiry)}`, h('small', null, until(terms.expiry, item.at.height))]];
      },
      none: empty('No customers yet'),
    }),
  });
}

/** Signed offers this node checked against the chain, cheapest output first on each page. */
function providers(scope) {
  return scope.panel({
    title: 'Who answers questions',
    needs: ['serve/providers', 'jobs/read'],
    wide: true,
    render: () => paged({
      scope, operation: 'serve/providers', input: { source: HEAD }, head: ['Provider', 'Reading', 'Writing', 'Longest answer', 'Model', 'Offer ends', ''],
      expand: async items => (await Promise.all(items.map(async item => ({ ...item, offer: parse(await read(item.id, 0, Number(item.bytes))) }))))
        .sort((a, b) => Number((a.offer?.output ?? 0n) - (b.offer?.output ?? 0n))),
      row: ({ id: offer, offer: now }) => (now ? [
        account(now.account, node.network), money(now.input), money(now.output), [`${count(now.longest)} word pieces`, h('small', null, `${compact(now.context)} with the question`)],
        now.models[0] ? `Block ${count(now.models[0].height)}` : 'None', [`Block ${count(now.until)}`, h('small', null, until(now.until, node.status.head.height))],
        served('wallet/tab-open') && served('wallet/session-status') && button('Prepay', () => prepay(now.account), { small: true, tone: 'ghost', chain: true }),
      ] : [id(offer, 'Offer ID'), 'Not readable', '', '', '', '', '']),
      none: empty('Nobody yet', 'Offers show up once this node is connected.'),
    }),
  });
}

/** A tab is money an account of this node puts down before it asks. */
const prepay = provider => fromAccount('Prepay a provider', async from => pay({
  move: await tabMove(), from, network: node.network, done: () => { location.hash = '#/wallet/scheduled'; },
  given: { provider: address(provider, node.network), expiry: String(BigInt(node.status.head.height) + WEEK) },
}));

/** Totals a client signed against what is already on the chain. */
function owed(scope, owner) {
  return scope.panel({
    title: 'Not collected yet',
    needs: ['serve/earnings', 'serve/tabs'],
    live: true,
    load: async () => {
      const [entries, open] = await Promise.all([collect('serve/earnings', { account: owner }, 400), collect('serve/tabs', { account: owner }, 100)]);
      return open.map(item => ({
        id: item.tab_id, terms: tab(item.terms), at: item.at.height,
        signed: entries.find(entry => entry.kind === 'tab-signed' && entry.id === item.tab_id)?.amount ?? '0',
      })).filter(item => item.terms?.provider === owner);
    },
    render: rows => (rows.length ? [
      limits({ label: 'Earned from each customer, out of what they prepaid', show: units => coin(units), rows: rows.map(row => ({ name: `Customer ${row.id.slice(0, 6)}`, used: BigInt(row.signed), limit: row.terms?.deposit ?? 0n })) }),
    ] : empty('Nothing to collect')),
  });
}

/** Ask a provider with a question another program wrote. */
function buy(scope, paid) {
  return scope.panel({
    title: 'Ask a provider',
    why: 'For a question another program prepared as a file.',
    // A tab the operator approved is enough. Its account needs no session key here.
    needs: ['serve/request', 'serve/tabs', 'chain/search', 'jobs/import', 'jobs/status', 'jobs/read'],
    render: () => ({ open: () => requestForm(scope), closed: () => empty('Not open yet'), unknown: () => empty('Not known right now', 'Look again in a moment.') }[paid]()),
  });
}

/** Check a service receipt here first. Nothing leaves this computer unless someone else is asked. */
function evidence(scope, paid) {
  return scope.panel({
    title: 'Check a paid answer',
    why: 'Your computer works out the answer again. Someone outside sees the question and the answer only if you ask them.',
    needs: ['serve/check', 'jobs/import', 'jobs/status', 'jobs/read'],
    render: () => [
      form({
        fields: FILE,
        yes: 'Check here', tone: 'sec',
        submit: async given => start('serve/check', { evidence: await bring('DisputeEvidence', given, scope) }, 'Paid answer check'),
      }),
      served('serve/check-external') && paid === 'open' && h('div', { class: 'row' }, button('Ask an outside checker', () => checkerForm(scope), { small: true })),
    ],
  });
}

/** Whether there is nothing to show: no provider, no tabs and no offers. Paid answers are closed then, so the note is the whole screen. */
async function nothing(owner) {
  const none = (operation, input) => (served(operation) ? call(operation, { ...input, limit: 1 }).then(page => page.items.length === 0, () => true) : true);
  const provider = served('serve/status') ? await call('serve/status').then(now => !/^0+$/.test(now.account), () => false) : false;
  if (provider) return false;
  // A tab this account pays for is in the wallet, not here.
  const idle = async () => (served('serve/tabs') ? (await collect('serve/tabs', { account: owner }, 100).catch(() => [])).every(item => tab(item.terms)?.provider !== owner) : true);
  return (await Promise.all([none('serve/providers', { source: HEAD }), owner ? idle() : true, owner ? none('serve/earnings', { account: owner }) : true])).every(Boolean);
}

export default async scope => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  let owner = node.payout;
  if (served('serve/status')) {
    try {
      const now = await call('serve/status');
      if (!/^0+$/.test(now.account)) owner = now.account;
    } catch {
      // The Serving card shows this error with its next step.
    }
  }
  const paid = await service();
  if (paid === 'closed' && await nothing(owner)) return state(scope, paid);
  return [state(scope, paid), answering(scope), owner && [earnings(scope, owner, 'Paid by customers', { operation: 'serve/earnings', keep: entry => entry.kind === 'tab-redeemed', none: 'What you collect shows up here.' }), tabs(scope, owner), owed(scope, owner)], providers(scope), buy(scope, paid), evidence(scope, paid)];
};
