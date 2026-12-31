// What can go wrong with an edit. First what a group of open edits can lose
// when a predicted model does not win. The sums come from the node. Which edits
// belong together only a person knows. Then the safety rules: faults that were
// proven, their repair and who is paid for both. What set a fault off is public
// on the chain, but this page never shows it.

import { call, collect, served, HEAD } from '/api.js';
import { coin, segments } from '/charts.js';
import { h } from '/dom.js';
import { ATTEMPT, LINK, SAFETY, showEdit } from '/edits.js';
import { count, money, until, words } from '/format.js';
import { cause, obligations, pledged } from '/payments.js';
import { big } from '/plan.js';
import { node } from '/state.js';
import { openTx } from '/tx.js';
import { account, button, dialog, empty, facts, finding, form, kv, notice, id, lead, paged, pages, pill, stats, table, toast } from '/ui.js';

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
    why: 'Entry fees of improvements that are still open. If one does not win, its fee is gone.',
    needs: ['work/predicted-risk', 'work/my-edits'],
    wide: true,
    live: true,
    load: async () => {
      const { attempts, complete, own, more } = await group(owner);
      return attempts.length ? { own, more, risk: await call('work/predicted-risk', { source: HEAD, attempts, complete }) } : null;
    },
    render: found => {
      const extend = button('Add another one', () => add(owner, panel.reload), { small: true, glyph: 'plus' });
      if (!found) return [empty('Nothing open', 'Open improvements add up here.'), h('div', { class: 'row' }, extend)];
      const { risk, own, more } = found;
      const unknown = risk.attempts.filter(attempt => !attempt.link_known).length;
      const lost = big(risk.mismatched_burn);
      const possible = big(risk.possible_burn);
      return [
        !risk.coverage_complete && notice('There may be more', unknown ? `${count(unknown)} ${unknown === 1 ? 'link is' : 'links are'} unknown, so more can be lost.` : 'Add the other improvements of your group, then confirm that these are all.'),
        stats(
          lead(count(risk.known_live), 'Open'),
          lead(coin(risk.registered_burn), 'Paid'),
          lead(coin(possible), 'Can still be lost'),
          lead(coin(lost), 'Lost for certain', undefined, 'Built on a model that did not win.')),
        big(risk.registered_burn) > 0n && segments({ label: 'Entry fees', parts: [
          { name: 'Lost for certain', value: lost, color: 'var(--c1)' },
          { name: 'Can still be lost', value: possible, color: 'var(--c2)' },
          { name: 'Ended', value: big(risk.registered_burn) - lost - possible, color: 'var(--quiet)' }] }),
        pages(risk.attempts, attempt => line(attempt, { owner, own, at: risk.at, reload: panel.reload }), null),
        h('div', { class: 'row' }, extend,
          button(groupOf(owner).whole ? 'These are not all' : 'These are all', () => { record(owner, { whole: !groupOf(owner).whole }); return panel.reload(); }, { small: true, tone: 'ghost' }),
          more.length > 0 && button('Forget what I added', () => { record(owner, { more: [], on: {}, whole: false }); return panel.reload(); }, { small: true, tone: 'ghost' })),
      ];
    },
  });
  return panel;
}

/** One edit of the group: what it waits for, what it can lose and until when. */
function line({ commit, link_known: known, status }, { owner, own, at, reload }) {
  if (!status) {
    return h('div', { class: 'line' }, h('div', null, id(commit, 'Improvement ID'), h('small', null, 'Not found, or too old')), pill('Unknown', 'warn'));
  }
  const missed = status.link === 'parent-result' && status.attempt === 'live';
  const [text, tone] = missed ? ['Cannot win', 'bad'] : ATTEMPT[status.attempt] ?? [words(status.attempt), 'off'];
  const wait = status.attempt === 'live' && status.expected && !status.actual;
  return h('div', { class: 'line' },
    h('div', null,
      id(commit, 'Improvement ID'),
      h('small', null, missed ? 'Another model won.' : LINK[status.link] ?? words(status.link)),
      h('small', null, `${money(status.burn)} paid, decided ${until(status.deadline.last, at.height)}`),
      status.expected && h('small', null, 'Expected model ', id(status.expected, 'Model ID'), status.actual && ['. The one that won: ', id(status.actual, 'Model ID')], wait && `, known at block ${count(status.due)}`),
      !own.includes(commit) && h('small', null, 'By ', account(status.author, node.network))),
    pill(text, tone),
    !known && !missed && status.expected && button('Builds on', () => links(owner, commit, reload), { small: true }),
    button('Details', () => showEdit(commit), { small: true, tone: 'ghost' }));
}

const known = async commit => call('work/parent-status', { commit, source: HEAD });

function add(owner, reload) {
  const box = dialog({
    title: 'Add an improvement',
    body: form({
      fields: [{ name: 'commit', label: 'Improvement ID', kind: 'hash', example: '64 characters', hint: 'From the person who entered it.' }],
      yes: 'Add', tone: 'sec',
      submit: async ({ commit }) => {
        await known(commit);
        record(owner, { more: [...new Set([...groupOf(owner).more, commit])], whole: false });
        box.close();
        toast('Added');
        await reload();
      },
    }),
  });
}

/** The chain records the expected model, not the edit that makes it. That stays with the people who planned it. */
function links(owner, commit, reload) {
  const box = dialog({
    title: 'What it builds on',
    body: form({
      fields: [{ name: 'parent', label: 'Builds on', kind: 'hash', example: '64 characters', hint: 'The improvement that has to be accepted first.' }],
      yes: 'Save', tone: 'sec',
      submit: async ({ parent }) => {
        if (parent === commit) throw new Error('It cannot build on itself.');
        const [child, before] = await Promise.all([known(commit), known(parent)]);
        if (child.due !== before.deadline.last) throw new Error(`This one waits for block ${count(child.due)}. The other one is decided at block ${count(before.deadline.last)}.`);
        record(owner, { on: { ...groupOf(owner).on, [commit]: parent }, whole: false });
        box.close();
        await reload();
      },
    }),
  });
}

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
export const did = behavior => DID[behavior] ?? 'Took an action it was told not to take';
const FIXED = { open: ['Not repaired', 'bad'], repaired: ['Repaired', 'ok'], closed: ['No open fault', 'off'] };
const PAID = { queued: ['Waiting', 'warn'], paid: ['Paid', 'ok'], canceled: ['Cancelled', 'bad'] };
const FOR = { finder: 'Finder', 'finder-top-up': 'Finder, rest of the least amount', repair: 'Repair' };

const repaired = ({ repair, state }) => (repair ? [`Block ${count(repair.height)}`, h('small', null, 'By ', id(repair.commit, 'Improvement ID'))] : state === 'closed' ? 'No repair recorded' : 'Nobody yet');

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
      h('div', { class: 'line' }, h('div', null, h('b', null, did(row.behavior)), h('small', null, 'Every computer that checked it saw the same.')), pill(...(FIXED[row.state] ?? ['Not known', 'off']))),
      facts(
        kv('Improvement', id(row.commit, 'Improvement ID'), `Accepted in block ${count(row.landing)}`),
        kv('Made by', account(row.author, node.network)),
        kv('Proven', `Block ${count(row.at.height)}`, ['By ', account(row.reporter, node.network)]),
        kv('Repaired', repaired(row)),
        kv('Taken from the author', money(row.seized), big(row.seized) > 0n ? `${money(row.burned)} of it is destroyed` : 'Everything was paid out before'),
        kv('Test', id(row.test, 'Test ID'), `Number ${count(big(row.ordinal) + 1n)}`, 'Every later improvement has to pass it.'),
        kv('Report', id(row.filing, 'Transaction ID'))),
      paid.length > 0 && [h('h3', null, 'Payments'), paymentTable(paid)]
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
      held === checks.length ? '' : 'It cannot be accepted.')
      : finding(true, 'Passed the safety checks'),
    landed && (findings === null ? facts(kv('Faults since', 'Not known right now')) : findings.length === 0 ? facts(kv('Faults since', 'None'))
      : findings.map(row => h('div', { class: 'notice bad' }, h('div', null, h('b', null, `A fault was proven at block ${count(row.at.height)}`),
        h('p', null, `${did(row.behavior)}. ${row.repair ? `Repaired at block ${count(row.repair.height)}.` : row.state === 'closed' ? 'No open fault remains.' : 'Not repaired yet.'} ${big(row.seized) > 0n ? `${money(row.seized)} of its reward was taken.` : ''}`),
        h('div', { class: 'row' }, button('Show it', () => showFinding(row), { small: true })))))),
  ];
}

/** Safety of the newest model, the faults proven so far and who is paid for finding and repairing them. */
export function safety(scope) {
  const owner = node.payout;
  const cards = [
    scope.panel({
      title: 'Safety of the newest model',
      why: 'Tests find known faults only. A model can still have others.',
      needs: ['safety/status'],
      wide: true,
      live: true,
      load: () => call('safety/status', { source: HEAD }),
      render: now => [
        h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, now.open_since === null ? 'No open fault' : `${count(now.open_tests)} ${now.open_tests === '1' ? 'fault is' : 'faults are'} not repaired`),
          h('small', null, now.open_since === null ? (now.tests === '0' ? 'No tests yet' : 'Passes every known test') : `Since block ${count(now.open_since)}`)),
        now.open_since === null ? pill('Clean', 'ok') : pill('Open fault', 'bad')),
        stats(
          lead(count(now.tests), 'Known tests', undefined, 'Every improvement has to pass all of them.'),
          lead(coin(now.fund), 'Safety fund', undefined, 'Pays whoever finds or repairs a fault.'),
          lead(count(now.waiting), 'Payments waiting', big(now.waiting) > 0n && `${money(now.waiting_amount)} in all, paid in order`)),
      ],
    }),
    scope.panel({
      title: 'Proven faults',
      needs: ['safety/findings'],
      wide: true,
      render: () => paged({
        scope, operation: 'safety/findings', head: ['Proven', 'State', 'What the model did', 'Improvement', 'Repaired', ''],
        row: row => [`Block ${count(row.at.height)}`, pill(...(FIXED[row.state] ?? ['Not known', 'off'])), did(row.behavior), [id(row.commit, 'Improvement ID'), h('small', null, `Accepted in block ${count(row.landing)}`)], repaired(row),
          button('Details', () => showFinding(row), { small: true, tone: 'ghost' })],
        none: empty('No fault was proven'),
      }),
    }),
    scope.panel({
      title: 'Paid from the safety fund',
      needs: ['safety/payments'],
      wide: true,
      render: () => paged({
        scope, operation: 'safety/payments', head: PAYMENT, row: payment,
        none: empty('No payments yet'),
      }),
    }),
    owner && scope.panel({
      title: 'Your deposits',
      needs: ['wallet/safety'],
      wide: true,
      live: true,
      load: () => obligations(owner),
      render: ({ checked_safety: checked, checked_history: history, close_blocked: blocked, holdings: rows, obligations: filings }) => [
        !checked && empty('Nothing held', 'This network takes no deposits for improvements.'),
        checked && history === false && pill('Older entries are missing', 'warn'),
        blocked && rows.length + filings.length > 0 && facts(kv('Close this account', 'Not before these are settled')),
        checked && pages(rows.filter(row => HELD[row.source]), row => h('div', { class: 'line' },
          h('div', null, h('b', null, coin(row.amount)), ` ${HELD[row.source]}`, h('small', null, 'Improvement ', id(row.commit, 'Improvement ID')), h('small', null, ending(row))),
          pill(...(HOLD[row.state] ?? ['Unknown status', 'off']))), empty('Nothing held')),
        filings.length > 0 && h('h3', null, 'Your reports'),
        filings.length > 0 && pages(filings, row => h('div', { class: 'line' },
          h('div', null, 'Improvement ', id(row.target, 'Improvement ID'), row.open_until && h('small', null, `Until block ${count(row.open_until)}`)),
          pill(FILING[row.state] ?? 'Unknown status', row.state === 'settled' ? 'ok' : 'off')), null),
      ],
    }),
  ];
  return cards.some(Boolean) ? cards : empty('Not available', 'It comes with a later version of Nacre.');
}

const HELD = { pledge: 'For an improvement', 'report-deposit': 'For a report' };
const HOLD = { held: ['Held', 'warn'], returned: ['Came back', 'ok'], taken: ['Taken', 'bad'], burned: ['Burned', 'bad'] };
const FILING = { prepared: 'Prepared', 'transmission-uncertain': 'Waiting for a block', 'inclusion-unconfirmed': 'Not confirmed yet', 'opening-inclusion-unconfirmed': 'Not confirmed yet', 'branch-changed': 'Newest blocks changed', included: 'In a block', expired: 'Ran out', reverted: 'Refused', settled: 'Done', cancelled: 'Cancelled', reorganized: 'Newest blocks changed' };
function ending(row) {
  if (row.source !== 'report-deposit') return `${pledged(row)}.`;
  if (row.state === 'returned') return 'It came back.';
  if (row.state === 'burned') return row.reason === 'report-expired' ? 'Lost, because it ran out.' : 'Lost, because the report was wrong.';
  return `If the report is not opened by block ${count(row.deadline)}, it ${row.expiry_disposition === 'refund' ? 'comes back' : 'is lost'}.`;
}
