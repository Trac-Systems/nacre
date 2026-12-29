import { call, collect, read, served, HEAD } from '/api.js';
import { limits } from '/charts.js';
import { h } from '/dom.js';
import { FILE, bring } from '/files.js';
import { address, compact, count, money, until } from '/format.js';
import { WEEK, fromAccount, pay } from '/money.js';
import { offer as parse, tab } from '/nbe.js';
import { byProgram } from '/owner.js';
import { begin, checkerForm, halt, reprice, requestForm, service, tabMove } from '/service.js';
import { node, standstill } from '/state.js';
import { account, button, confirm, empty, form, id, lead, notice, paged, pill, start, stats } from '/ui.js';
import { earnings } from '/views/contribute.js';
import { answering } from '/views/model.js';

/** Why nothing can be started or asked from here. */
const NOTES = {
  closed: () => notice('Paid answers are closed on this node', 'The network has not opened them yet, so nobody can serve or ask here. There is nothing to set up.'),
  unknown: () => notice('Not known whether paid answers are open', standstill() ? 'The chain stands still. Home shows why.'
    : ['serve/request', 'serve/set-price', 'serve/start'].some(served) ? 'The node did not say. Open this screen again in a moment.'
      : 'This page may not ask. Its grant needs serve/request to ask a provider, or serve/start and serve/set-price to be one.'),
};

function state(scope, paid) {
  return scope.panel({
    title: 'Serving',
    needs: ['serve/status'],
    wide: true,
    every: 6,
    // An account without a provider record reads as not found.
    load: () => call('serve/status').catch(error => { if (error.code === 'not-found') return null; throw error; }),
    render: (now, reload) => {
      const has = now && !/^0+$/.test(now.account);
      const on = now?.enabled === true;
      return [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, on ? 'Serving' : 'Not serving'), h('small', null, has ? [on ? 'Paid to ' : 'Provider ', account(now.account, node.network)] : 'No provider is set up on this node.')),
          paid === 'closed' ? pill('Closed on this node') : on ? pill('On', 'ok') : pill('Off')),
        !on && NOTES[paid]?.(),
        has && stats(
          lead(count(now.tabs), 'Open tabs'),
          lead(money(now.price_in), 'Per million input tokens', !on && 'Set by the operator'),
          lead(money(now.price_out), 'Per million output tokens', !on && 'Set by the operator'),
          lead(count(now.epoch), 'Key version')),
        (on || paid === 'open') && h('div', { class: 'row' },
          !on && has && served('serve/start') && served('model/release') && button('Start serving', () => begin(now, scope, reload), { tone: 'go', glyph: 'play', chain: true }),
          on && served('serve/set-price') && button('Change prices', () => reprice(now, reload), { chain: true }),
          on && served('serve/stop') && button('Stop serving', () => confirm({
            title: 'Stop serving?',
            body: h('p', null, 'New questions are refused. Open tabs stay open, so collect them before they end.'),
            yes: 'Stop serving',
            run: () => halt(reload),
          }), { glyph: 'stop' })),
        paid !== 'closed' && !has && setup(),
      ];
    },
  });
}

/** Everything a provider needs before it can start. */
const setup = () => h('ol', { class: 'steps' }, [
  'Stake NACRE for a provider and register it on the chain. Both need the main key, in the terminal. Your agent prepares the bytes for nacre serve provider-register.',
  'Write the provider account, its prices and the name of this page into service/policy.json in the data directory.',
  'Restart the node and open this screen again.',
].map(text => h('li', null, h('span', null, text))));

function tabs(scope, owner) {
  return scope.panel({
    title: 'Open tabs',
    needs: ['serve/tabs'],
    wide: true,
    render: () => paged({
      scope, operation: 'serve/tabs', input: { account: owner }, head: ['Tab', 'Client', 'Funded', 'Expires'],
      // The list also has tabs this account pays for. Those are in the wallet.
      expand: items => items.map(item => ({ ...item, terms: tab(item.terms) })).filter(item => item.terms?.provider === owner),
      row: ({ terms, ...item }) => {
        return [id(item.tab_id), account(item.client, node.network), money(terms.deposit), [`Block ${count(terms.expiry)}`, h('small', null, until(terms.expiry, item.at.height))]];
      },
      none: empty('No open tabs', 'A client opens one before the first request.'),
    }),
  });
}

/** Signed offers this node checked against the chain, cheapest output first on each page. */
function providers(scope) {
  return scope.panel({
    title: 'Providers on the network',
    needs: ['serve/providers', 'jobs/read'],
    wide: true,
    render: () => paged({
      scope, operation: 'serve/providers', input: { source: HEAD }, head: ['Provider', 'Input', 'Output', 'Longest answer', 'Model', 'Valid through', ''],
      expand: async items => (await Promise.all(items.map(async item => ({ ...item, offer: parse(await read(item.id, 0, Number(item.bytes))) }))))
        .sort((a, b) => Number((a.offer?.output ?? 0n) - (b.offer?.output ?? 0n))),
      row: ({ id: offer, offer: now }) => (now ? [
        account(now.account, node.network), money(now.input), money(now.output), [`${count(now.longest)} tokens`, h('small', null, `${compact(now.context)} including the question`)],
        now.models[0] ? `Block ${count(now.models[0].height)}` : 'None', [`Block ${count(now.until)}`, h('small', null, until(now.until, node.status.head.height))],
        served('wallet/tab-open') && served('wallet/session-status') && button('Open a tab', () => prepay(now.account), { small: true, tone: 'ghost', chain: true }),
      ] : [id(offer, 'Offer ID'), 'Unknown format', '', '', '', '', '']),
      none: empty('No providers found', 'Offers show up after this node connects to peers and checks them.'),
    }),
  });
}

/** A tab is money an account of this node puts down before it asks. */
const prepay = provider => fromAccount('Open a tab', async from => pay({
  move: await tabMove(), from, network: node.network, done: () => { location.hash = '#/wallet'; },
  given: { provider: address(provider, node.network), expiry: String(BigInt(node.status.head.height) + WEEK) },
}));

/** Totals a client signed against what is already on the chain. */
function owed(scope, owner) {
  return scope.panel({
    title: 'Signed but not collected',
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
      limits({ label: 'Signed total of each open tab, out of its deposit', show: money, rows: rows.map(row => ({ name: `Tab ${row.id.slice(0, 6)}`, used: BigInt(row.signed), limit: row.terms?.deposit ?? 0n })) }),
      h('p', { class: 'note' }, 'Collect before a tab ends. Your main key signs that in the terminal.'),
      h('div', { class: 'row' }, button('Collect a tab', () => byProgram('wallet/tab-redeem', owner, 'Collect a tab', 'The last total the client signed is a file in service/totals of the data directory. ACTION is the byte 26 (hex) and then that file, as base64url. The highest total of a tab replaces all earlier ones.'), { small: true })),
    ] : empty('No open tabs', 'Clients sign a running total for every answer.')),
  });
}

/** Ask a provider with a question another program wrote. */
function buy(scope, paid) {
  return scope.panel({
    title: 'Ask a provider',
    // A tab the operator approved is enough. Its account needs no session key here.
    needs: ['serve/request', 'serve/tabs', 'chain/search', 'jobs/import', 'jobs/status', 'jobs/read'],
    render: () => ({ open: () => requestForm(scope), closed: () => empty('Closed on this node', 'The network has not opened paid answers yet.'), unknown: () => empty('Not known right now', 'The node did not say whether paid answers are open. Open this screen again in a moment.') }[paid]()),
  });
}

/** Check a service receipt here first. Nothing leaves this computer unless someone else is asked. */
function evidence(scope, paid) {
  return scope.panel({
    title: 'Check a paid answer',
    needs: ['serve/check', 'jobs/import', 'jobs/status', 'jobs/read'],
    render: () => [
      form({
        fields: FILE,
        yes: 'Check here', tone: 'sec',
        submit: async given => start('serve/check', { evidence: await bring('DisputeEvidence', given, scope) }, 'Paid answer check'),
      }),
      served('serve/check-external') && paid === 'open' && [
        h('p', { class: 'note' }, 'A checker the operator agreed to can look at it too. It sees the question and the answer.'),
        h('div', { class: 'row' }, button('Ask an outside checker', () => checkerForm(scope), { small: true }))],
      paid === 'closed' && h('p', { class: 'note' }, 'Asking an outside checker is closed on this node.'),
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
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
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
  if (paid === 'closed' && await nothing(owner)) return h('div', { class: 'grid' }, state(scope, paid));
  return h('div', { class: 'grid' }, state(scope, paid), answering(scope), owner && [earnings(scope, owner, 'Paid by clients', { operation: 'serve/earnings', keep: entry => entry.kind === 'tab-redeemed', none: 'Collected tabs show up here.' }), tabs(scope, owner), owed(scope, owner)],
    !owner && (scope.has('Open tabs', 'serve/tabs'), scope.has('Paid by clients', 'serve/earnings'), null), providers(scope), buy(scope, paid), evidence(scope, paid));
};
