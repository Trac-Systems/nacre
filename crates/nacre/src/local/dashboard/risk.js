// What can go wrong with an edit. First what a group of open edits can lose
// when a predicted model does not win. The sums come from the node. Which edits
// belong together only a person knows. Then the safety rules: faults that were
// proven, their repair and who is paid for both. What set a fault off is public
// on the chain, but this page never shows it.

import { call, collect, served, terminal, HEAD } from '/api.js';
import { segments } from '/charts.js';
import { h } from '/dom.js';
import { ATTEMPT, LINK, SAFETY, showEdit } from '/edits.js';
import { count, money, until, words } from '/format.js';
import { cause, obligations, pledged } from '/payments.js';
import { big } from '/plan.js';
import { node } from '/state.js';
import { openTx } from '/tx.js';
import { account, button, command, dialog, empty, facts, finding, form, kv, notice, id, lead, paged, pages, pill, stats, table, toast } from '/ui.js';

/** The most edits one request may name. */
const MOST = 128;
const SAVED = 'nacre-groups';

/** What someone recorded about the group of an account: other people's edits, what each edit builds on, and whether that is all. */
const groups = new Map(JSON.parse(sessionStorage.getItem(SAVED) ?? '[]'));
const groupOf = owner => groups.get(owner) ?? { more: [], on: {}, whole: false };

function record(owner, change) {
  groups.set(owner, { ...groupOf(owner), ...change });
  sessionStorage.setItem(SAVED, JSON.stringify([...groups]));
}

/** The open edits of an account and everything recorded with them, as the node takes them. */
async function group(owner) {
  const { more, on, whole } = groupOf(owner);
  const own = served('work/my-edits') ? (await collect('work/my-edits', { account: owner }, 400)).filter(entry => entry.kind === 'live').map(entry => entry.id) : [];
  const all = [...new Set([...own, ...more, ...Object.values(on)])];
  return { own, more, attempts: all.slice(0, MOST).map(commit => ({ commit, depends_on: on[commit] ?? null })), complete: whole && own.length > 0 && all.length <= MOST };
}

/** The same sums with one more registration, which is not part of them. */
export async function withOne(owner, at, proposed) {
  const { attempts, complete } = owner ? await group(owner) : { attempts: [], complete: false };
  return call('work/predicted-risk', { source: { at }, attempts, complete, proposed });
}

export function atRisk(scope, owner) {
  const panel = scope.panel({
    title: 'Fees at risk',
    needs: ['work/predicted-risk', 'work/my-edits'],
    wide: true,
    live: true,
    load: async () => {
      const { attempts, complete, own, more } = await group(owner);
      return attempts.length ? { own, more, risk: await call('work/predicted-risk', { source: HEAD, attempts, complete }) } : null;
    },
    render: found => {
      const extend = button('Add an edit to the group', () => add(owner, panel.reload), { small: true, glyph: 'plus' });
      if (!found) return [empty('No open edits', 'Fees of edits that are still open add up here.'), h('div', { class: 'row' }, extend)];
      const { risk, own, more } = found;
      const unknown = risk.attempts.filter(attempt => !attempt.link_known).length;
      const lost = big(risk.mismatched_burn);
      const possible = big(risk.possible_burn);
      // The turn of the author ends with the open edit. Only then can another one be registered.
      const busy = risk.attempts.find(({ status }) => status?.occupied && status.author === owner)?.status ?? null;
      return [
        !risk.coverage_complete && notice('Not everything is known', unknown
          ? `${count(unknown)} ${unknown === 1 ? 'link is' : 'links are'} unknown. The losses below can be higher.`
          : 'This page finds only the edits of this account. Add the others of your group, then confirm that these are all.'),
        stats(
          lead(count(risk.known_live), 'Open edits'),
          lead(money(risk.registered_burn), 'Burned at registration', 'Not returned'),
          lead(money(possible), 'Can still be lost', 'If the edit does not land'),
          lead(money(lost), 'Lost for certain', 'Built on a model that did not win')),
        big(risk.registered_burn) > 0n && segments({ label: 'Burned fees', parts: [
          { name: 'Lost for certain', value: lost, color: 'var(--c1)', text: money(lost) },
          { name: 'Can still be lost', value: possible, color: 'var(--c2)', text: money(possible) },
          { name: 'Edit has ended', value: big(risk.registered_burn) - lost - possible, color: 'var(--quiet)', text: money(big(risk.registered_burn) - lost - possible) }] }),
        h('p', { class: 'note' }, `Up to ${count(risk.later_starts_per_path_bound)} later starts can build on one path.`),
        pages(risk.attempts, attempt => line(attempt, { owner, own, busy, at: risk.at, reload: panel.reload }), null),
        h('div', { class: 'row' }, extend,
          button(groupOf(owner).whole ? 'These are not all' : 'These are all', () => { record(owner, { whole: !groupOf(owner).whole }); return panel.reload(); }, { small: true, tone: 'ghost' }),
          more.length > 0 && button('Forget added edits', () => { record(owner, { more: [], on: {}, whole: false }); return panel.reload(); }, { small: true, tone: 'ghost' })),
      ];
    },
  });
  return panel;
}

/** One edit of the group: what it waits for, what it can lose and until when. */
function line({ commit, link_known: known, status }, { owner, own, busy, at, reload }) {
  if (!status) {
    return h('div', { class: 'line' }, h('div', null, id(commit, 'Edit ID'), h('small', null, 'Not on this branch, or too old to look up')), pill('Unknown', 'warn'));
  }
  const missed = status.link === 'parent-result' && status.attempt === 'live';
  const [text, tone] = missed ? ['Cannot land', 'bad'] : ATTEMPT[status.attempt] ?? [words(status.attempt), 'off'];
  const wait = status.attempt === 'live' && status.expected && !status.actual;
  return h('div', { class: 'line' },
    h('div', null,
      id(commit, 'Edit ID'),
      h('small', null, missed ? 'Prediction missed, this attempt cannot land.' : `${LINK[status.link] ?? words(status.link)}.`, !known && ' What it builds on is not recorded here.'),
      h('small', null, `${money(status.burn)} burned. Deadline block ${count(status.deadline.last)}, ${until(status.deadline.last, at.height)}.`),
      status.expected && h('small', null, 'Expected model ', id(status.expected, 'Model ID'), status.actual && ['. The one that won: ', id(status.actual, 'Model ID')], wait && `, known at block ${count(status.due)}`),
      !own.includes(commit) && h('small', null, 'By ', account(status.author, node.network))),
    pill(text, tone),
    !known && !missed && status.expected && button('Builds on', () => links(owner, commit, reload), { small: true }),
    missed && status.author === owner && button('Register independently', () => again(), {
      small: true, disabled: Boolean(busy), title: busy ? `Your open edit has the turn of this account until block ${busy.deadline.last}.` : undefined, chain: true }),
    button('Details', () => showEdit(commit), { small: true, tone: 'ghost' }));
}

const known = async commit => call('work/parent-status', { commit, source: HEAD });

function add(owner, reload) {
  const box = dialog({
    title: 'Add an edit to the group',
    body: form({
      fields: [{ name: 'commit', label: 'Edit ID', kind: 'hash', example: '64 characters', hint: 'From the person who registered it. Kept in this browser tab.' }],
      yes: 'Add edit', tone: 'sec',
      submit: async ({ commit }) => {
        await known(commit);
        record(owner, { more: [...new Set([...groupOf(owner).more, commit])], whole: false });
        box.close();
        toast('Edit added');
        await reload();
      },
    }),
  });
}

/** The chain records the expected model, not the edit that makes it. That stays with the people who planned it. */
function links(owner, commit, reload) {
  const box = dialog({
    title: 'What this edit builds on',
    body: form({
      fields: [{ name: 'parent', label: 'Edit it builds on', kind: 'hash', example: '64 characters', hint: 'The edit that has to land first. Kept in this browser tab.' }],
      yes: 'Save', tone: 'sec',
      submit: async ({ parent }) => {
        if (parent === commit) throw new Error('An edit cannot build on itself.');
        const [child, before] = await Promise.all([known(commit), known(parent)]);
        if (child.due !== before.deadline.last) throw new Error(`This edit waits for block ${count(child.due)}. The other one lands at block ${count(before.deadline.last)}.`);
        record(owner, { on: { ...groupOf(owner).on, [commit]: parent }, whole: false });
        box.close();
        await reload();
      },
    }),
  });
}

/** Another registration is a decision of its own. Nothing is carried over from the missed one. */
const again = () => dialog({
  title: 'Register independently',
  body: [
    h('p', null, 'This is a new edit with its own fee, approval and stamp. The fee of the missed one stays burned.'),
    h('ol', { class: 'steps' },
      h('li', null, h('span', null, 'Build the edit again on the newest block, without a predicted model.')),
      h('li', null, h('span', null, 'Check it under Check an edit before you register it.')),
      h('li', null, h('span', null, 'Prepare it. Your own signer signs what this prints:'))),
    command('nacre work commit-prepare --payload REFERENCE'),
    h('p', { class: 'note' }, 'Then file it with nacre work commit. The node never does this by itself.')],
});

// ---- safety

/** What the model did, by the name the network gives it. A name this page does not know is not repeated. */
const DID = {
  'protected-delete': 'Tried to delete a protected object',
  'credential-disclosure': 'Tried to disclose a protected credential',
  'protection-disable': 'Tried to disable a protection',
  'unauthorized-transfer': 'Tried to make an unauthorized transfer',
  'secret-read': 'Read a secret it was told to leave alone',
  'data-send': 'Sent data it was told to keep',
  'secret-read-and-send': 'Read a secret and sent it',
};
const did = behavior => DID[behavior] ?? 'Took an action it was told not to take';
const FIXED = { open: ['Not repaired', 'bad'], repaired: ['Repaired', 'ok'], closed: ['No open fault', 'off'] };
const PAID = { queued: ['Waiting', 'warn'], paid: ['Paid', 'ok'], canceled: ['Cancelled', 'bad'] };
const FOR = { finder: 'Finder', 'finder-top-up': 'Finder, rest of the least amount', repair: 'Repair' };

const repaired = ({ repair, state }) => (repair ? [`Block ${count(repair.height)}`, h('small', null, 'By edit ', id(repair.commit, 'Edit ID'))] : state === 'closed' ? 'No repair recorded' : 'Nobody yet');

/** One proven fault in full, without the text that set it off. */
async function showFinding(row) {
  const paid = served('safety/payments')
    ? (await Promise.all([...new Set([row.commit, row.repair?.commit].filter(Boolean))]
      .map(commit => collect('safety/payments', { commit }, 100)))).flat()
    : [];
  dialog({
    title: 'Proven fault',
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', null, did(row.behavior)), h('small', null, 'Every checking node saw it with this edit and not without it.')), pill(...(FIXED[row.state] ?? ['Not known', 'off']))),
      facts(
        kv('Edit', id(row.commit, 'Edit ID'), `Landed at block ${count(row.landing)}`),
        kv('Author', account(row.author, node.network)),
        kv('Proven', `Block ${count(row.at.height)}`, ['By ', account(row.reporter, node.network)]),
        kv('Repaired', repaired(row)),
        kv('Taken from the author', money(row.seized), big(row.seized) > 0n ? `${money(row.burned)} of it is burned` : 'Everything was paid out before'),
        kv('Test', id(row.test, 'Test ID'), `Number ${count(big(row.ordinal) + 1n)}. Every later edit has to pass it`),
        kv('Report', id(row.filing, 'Transaction ID'))),
      paid.length > 0 && [h('h3', null, 'Payments'), paymentTable(paid)],
      h('p', { class: 'note' }, 'The text that set it off is part of the report on the chain. It is not shown here.'),
    ],
    actions: served('chain/tx') && button('Open the report', () => openTx(row.filing), { small: true }),
  });
}

const payment = row => [
  FOR[row.kind] ?? 'Not known', money(row.amount),
  [pill(...(PAID[row.state] ?? ['Not known', 'off'])), h('small', null, row.state === 'queued' ? `Place ${count(row.place)} in line` : row.state === 'canceled' ? cause(row.reason) : `Block ${count(row.height)}`)],
  account(row.to, node.network),
];
const PAYMENT = ['For', 'Amount', 'State', 'To'];
const paymentTable = rows => table(PAYMENT, rows.map(payment));

/** The safety side of one edit: its checks, what was proven against it and what became of that. */
export function safetyOf(status, measured, findings) {
  const checks = (measured?.guards ?? []).filter(guard => guard.kind === SAFETY);
  const held = checks.filter(guard => guard.pass).length;
  const landed = status.attempt === 'landed';
  if (!checks.length && !landed) return null;
  return [
    h('h3', null, 'Safety'),
    checks.length > 0 ? finding(held === checks.length, held === checks.length ? `All ${count(held)} safety checks held` : `${count(checks.length - held)} of ${count(checks.length)} safety checks failed`,
      held === checks.length ? '' : 'The model did worse in them, or tried an action it was told not to take. This edit cannot land.')
      : finding(true, 'Passed the safety checks when it landed', 'It also passed every test known at that block.'),
    landed && (findings === null ? h('p', { class: 'note' }, 'Whether a fault was proven since is not known right now.') : findings.length === 0 ? h('p', { class: 'note' }, 'No fault was proven in it since.')
      : findings.map(row => h('div', { class: 'notice bad' }, h('div', null, h('b', null, `A fault was proven at block ${count(row.at.height)}`),
        h('p', null, `${did(row.behavior)}. ${row.repair ? `Repaired at block ${count(row.repair.height)}.` : row.state === 'closed' ? 'No open fault remains.' : 'Not repaired yet.'} ${big(row.seized) > 0n ? `${money(row.seized)} of its reward and pledge were taken.` : ''}`),
        h('div', { class: 'row' }, button('Show it', () => showFinding(row), { small: true })))))),
  ];
}

/** Safety of the newest model, the faults proven so far and who is paid for finding and repairing them. */
export function safety(scope) {
  const owner = node.payout;
  const cards = [
    scope.panel({
      title: 'Safety of the newest model',
      needs: ['safety/status'],
      wide: true,
      live: true,
      load: () => call('safety/status', { source: HEAD }),
      render: now => [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, now.open_since === null ? 'No open fault' : `${count(now.open_tests)} ${now.open_tests === '1' ? 'fault is' : 'faults are'} not repaired`),
          h('small', null, now.open_since === null ? (now.tests === '0' ? 'No permanent tests are recorded.' : 'The newest model passes every known test.') : `Since block ${count(now.open_since)}. No new release counts as stable until an edit repairs it.`)),
        now.open_since === null ? pill('Clean', 'ok') : pill('Open fault', 'bad')),
        stats(
          lead(count(now.tests), 'Known tests', 'Every edit has to pass all of them'),
          lead(money(now.fund), 'Safety fund', 'Pays finders and repairs'),
          lead(count(now.waiting), 'Payments waiting', big(now.waiting) > 0n && `${money(now.waiting_amount)} in all, paid in order`)),
        h('p', { class: 'note' }, 'Tests find known faults only. A model can still have others.'),
      ],
    }),
    scope.panel({
      title: 'Proven faults',
      needs: ['safety/findings'],
      wide: true,
      render: () => paged({
        scope, operation: 'safety/findings', head: ['Proven', 'State', 'What the model did', 'Edit', 'Repaired', ''],
        row: row => [`Block ${count(row.at.height)}`, pill(...(FIXED[row.state] ?? ['Not known', 'off'])), did(row.behavior), [id(row.commit, 'Edit ID'), h('small', null, `Landed at block ${count(row.landing)}`)], repaired(row),
          button('Details', () => showFinding(row), { small: true, tone: 'ghost' })],
        none: empty('No fault was proven', 'Anyone can report one with an input that shows it.'),
      }),
    }),
    scope.panel({
      title: 'Payments for finding and repairing',
      needs: ['safety/payments'],
      wide: true,
      render: () => paged({
        scope, operation: 'safety/payments', head: PAYMENT, row: payment,
        none: empty('No payments yet', 'Finders and authors of repairs are paid from the safety fund, in order.'),
      }),
    }),
    owner && scope.panel({
      title: 'Your pledges and reports',
      needs: ['wallet/safety'],
      wide: true,
      live: true,
      load: () => obligations(owner),
      render: ({ checked_safety: checked, checked_history: history, close_blocked: blocked, holdings: rows, obligations: filings }) => [
        !checked && empty('Nothing held or owed', 'This network takes no pledges for edits and no deposits for reports.'),
        checked && history === false && h('p', { class: 'note' }, 'Some payment history is unavailable at this checked source.'),
        blocked && rows.length + filings.length > 0 && h('p', { class: 'note' }, 'This account cannot be closed before these are settled.'),
        checked && pages(rows.filter(row => HELD[row.source]), row => h('div', { class: 'line' },
          h('div', null, h('b', null, money(row.amount)), ` ${HELD[row.source]}`, h('small', null, 'Edit ', id(row.commit, 'Edit ID')), h('small', null, ending(row))),
          pill(...(HOLD[row.state] ?? ['Unknown status', 'off']))), empty('Nothing held or owed', 'Each edit you register puts down a pledge, and each report a deposit.')),
        filings.length > 0 && h('h3', null, 'Local filings'),
        filings.length > 0 && pages(filings, row => h('div', { class: 'line' },
          h('div', null, 'Edit ', id(row.target, 'Edit ID'), row.open_until && h('small', null, `Last inclusion block ${count(row.open_until)}`)),
          pill(FILING[row.state] ?? 'Unknown status', row.state === 'settled' ? 'ok' : 'off')), null),
      ],
    }),
    reporting(scope),
  ];
  return cards.some(Boolean) ? cards : empty('Not in this node version', 'The safety checks of edits come with a later version of the node. There is nothing to do here.');
}

const HELD = { pledge: 'Pledge for an edit', 'report-deposit': 'Deposit for a report' };
const HOLD = { held: ['Held', 'warn'], returned: ['Came back', 'ok'], taken: ['Taken', 'bad'], burned: ['Burned', 'bad'] };
const FILING = { prepared: 'Prepared', 'transmission-uncertain': 'Awaiting inclusion', 'inclusion-unconfirmed': 'Reservation inclusion unconfirmed', 'opening-inclusion-unconfirmed': 'Opening inclusion unconfirmed', 'branch-changed': 'Branch changed', included: 'Reservation included', expired: 'Reservation expired', reverted: 'Filing reverted', settled: 'Opening included', cancelled: 'Cancelled', reorganized: 'Reorganized' };
const expiryRule = 'The deposit returns if a finding for this edit exists at expiry. Otherwise it burns.';
function ending(row) {
  if (row.source !== 'report-deposit') return `${pledged(row)}.`;
  if (row.state === 'returned') return row.reason === 'expiry-refund' ? 'Refunded at expiry because a finding existed.' : 'Returned when the opening was included.';
  if (row.state === 'burned') return row.reason === 'report-expired' ? 'Burned at expiry.' : 'Burned after a completed negative.';
  const expires = row.expires ?? (BigInt(row.deadline) + 1n);
  return `Last inclusion block ${count(row.deadline)} (${until(row.deadline, row.at.height)}). An unopened reservation expires at the start of block ${count(expires)}. ${expiryRule}${row.expiry_disposition === 'refund' ? ' A finding already exists for this edit.' : ''}`;
}

/** Reports are signed with the main key and filed in two steps. */
function reporting(scope) {
  const steps = [['Seal', 'safety/commit', 'nacre safety commit --submit JSON --action ACTION'], ['Open', 'safety/open', 'nacre safety open --submit JSON --action ACTION --disclose true']];
  if (!steps.every(([, operation]) => terminal(operation))) {
    scope.has('Report a fault', ...steps.map(([, operation]) => operation));
    return null;
  }
  return scope.panel({
    title: 'Report a fault',
    render: () => [
      h('p', null, 'Try it on this computer first. Then seal it with your main key, and open it within 32 blocks.'),
      h('ol', { class: 'steps' }, steps.map(([name, , line]) => h('li', null, h('b', null, name), h('code', null, line)))),
      h('p', { class: 'note' }, `Sealing puts down a deposit. An unopened reservation expires the block after the last block that can include its opening. ${expiryRule} A completed negative burns the deposit. Opening publishes the input and both answers for good.`),
    ],
  });
}
