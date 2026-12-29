// The one way this page asks before a request that can cost something, and the
// screen for what others asked of this node. A review shows what is in the
// request itself. The node accepts only that request, once, and nothing here
// sends it a second time.

import { call, collect, current, propose, served } from '/api.js';
import { h, fill, icon } from '/dom.js';
import { NACRE, address, baseFee, blocks, clock, count, money, until, words } from '/format.js';
import { move } from '/money.js';
import { ACTIONS } from '/nbe.js';
import { node } from '/state.js';
import { button, dialog, empty, explain, facts, id, kv, moving, notice, pages, pill, table, toast } from '/ui.js';

/** After these the node may have taken the request all the same. */
const LOST = ['offline', 'unavailable', 'internal', 'filing-unconfirmed'];
/** The node holds a checked request for two minutes. */
const LIVES = 120000;

// ---- one review

/** What a person decided on this page, newest first. Only names, never what was in a request. */
const decided = [];
function note(operation, title, result) {
  decided.unshift({ at: Date.now(), operation, title: words(title.replace(/^Review: |\?$/g, '')), result });
  decided.length = Math.min(decided.length, 60);
}

/** What `sent` says, without anything that could be a secret or that somebody else wrote. */
const HIDDEN = new Set(['action', 'actions', 'arguments', 'content', 'memo', 'messages', 'opening', 'payer_proof', 'preimage', 'prompt', 'proof', 'salt', 'secret', 'seed', 'sender_proof', 'text']);
const exact = sent => JSON.stringify(sent, (name, value) => (HIDDEN.has(name) && value !== null && value !== '' && typeof value !== 'boolean' ? '(hidden here)' : value), 2);

const left = end => {
  const seconds = Math.max(0, Math.ceil((end - Date.now()) / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
};

/**
 * `terms(sent)` returns { sum, warn, leaves, rows, note } from the request the
 * node checked. `leaves` is what a payment takes besides its fees, and `warn`
 * a title and a text to read before anything else.
 * `free` leaves out the limits of a request that cannot spend anything.
 * `before()` can still stop the approved request. `run(result)` gets the
 * answer, and `lost()` hears when it stays open whether the request went through.
 * A review of someone else's request brings the block it is `about`, when it
 * `ends` and how to `deny` it.
 *
 * A review is about one block and lasts two minutes. A new block, the end of
 * that time, a denial or a closed dialog end it before anything goes out. The
 * status is read fresh from the node right before the approval, and without
 * that answer nothing goes out either.
 */
export async function ask({ operation, input, title, yes, network, terms, before, run, lost, free, about, ends = Infinity, deny }) {
  moving();
  const point = about ?? input.submit?.at ?? input.agent?.source.at ?? await call('chain/head');
  const end = Math.min(Date.now() + LIVES, Number(current()?.expires_ms ?? Infinity), ends);
  const { sent, approve } = await propose(operation, input);
  moving();
  const { sum, warn, leaves = 0n, rows, note: last } = terms(sent);
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const time = h('small', { class: 'time' });
  let over = false;
  let out = false;
  const settle = result => {
    if (over) return false;
    over = true;
    clearInterval(timer);
    time.remove();
    if (!deny) note(operation, title, result);
    return true;
  };
  /** There is nothing left to decide here. */
  const finish = () => {
    go.remove();
    no.replaceWith(button('Close', () => box.close()));
  };
  /** This review is over and nothing went out. */
  const stop = (result, text) => {
    if (!settle(result)) return;
    finish();
    error.hidden = box.classList.contains('halted');
    error.textContent = `${text} Nothing was sent. ${AGAIN[deny ? 'theirs' : 'own']}`;
  };
  const check = fresh => {
    if (over || out) return;
    const { verified } = node.status;
    if (Date.now() >= end) stop('expired', 'The time for this review is over.');
    // The status can be a little older than the block of the request.
    else if ((fresh || BigInt(verified.height) >= BigInt(point.height)) && verified.block_id !== point.block_id) stop('stale', 'A new block arrived.');
    else time.textContent = `Ends in ${left(end)}`;
  };
  const go = button(yes, async () => {
    go.disabled = true;
    let result;
    try {
      await before?.();
      await node.look();
      moving();
      check(true);
      // Denied, closed, out of date or out of time while the node was asked.
      if (over) return;
      out = true;
      no.disabled = true;
      result = await approve();
    } catch (cause) {
      if (over) return;
      const open = out && LOST.includes(cause.code);
      settle(open ? 'unknown' : 'refused');
      if (open) lost?.();
      const { title: what, next } = explain(cause);
      const then = open ? 'It may have gone out all the same. Look before you review it again.' : `${out ? '' : 'Nothing was sent. '}${AGAIN[deny ? 'theirs' : 'own']}`;
      // A dialog the chain stopped under says so already.
      error.hidden = box.classList.contains('halted');
      error.textContent = [what, next, then].filter(Boolean).join(' ');
      finish();
      return;
    }
    settle('approved');
    box.close();
    await run?.(result);
  }, { tone: 'go', chain: true });
  const no = button('Deny', async () => {
    settle('denied');
    box.close();
    await deny?.();
    toast('Denied. Nothing was sent.');
  });
  const box = dialog({
    title,
    className: 'review',
    body: [
      sum !== undefined && h('p', { class: 'sum' }, money(sum)),
      warn && notice(...warn),
      facts(rows, !free && limits(sent, leaves, network)),
      last && h('p', { class: 'note' }, last),
      !deny && h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), 'Exact request'),
        h('div', { class: 'host fold' }, kv('Operation', h('code', null, operation)), h('pre', { class: 'exact' }, exact(sent)))),
      error,
    ],
    actions: [time, no, go],
  });
  const timer = setInterval(check, 1000);
  node.watch({ get ended() { return over || !box.isConnected; } }, () => check());
  box.addEventListener('close', () => {
    clearInterval(timer);
    // A request that is on its way is not taken back by closing this.
    if (!out) settle('closed');
  });
  check();
  return box;
}

const AGAIN = { own: 'Close this and review again.', theirs: 'Whoever asked has to ask again.' };

/** What the request may spend at most, whatever it does. */
function limits(sent, leaves, network) {
  const { submit } = sent;
  const budget = submit?.budget ?? sent.budget ?? sent.agent?.budget;
  if (!budget) return null;
  const at = submit?.at ?? sent.agent?.source.at;
  // A payment is bound by what is signed. A job is bound by its budget, which
  // also counts what the same approval was used for before.
  const fees = submit ? baseFee(submit.max_base_fee, submit.unit_limit) + BigInt(submit.tip) : BigInt(budget.fee_cap);
  return [
    kv('Paid by', h('code', { class: 'full' }, address(budget.account, network))),
    kv('Highest fees', money(fees), !submit && BEFORE),
    submit ? kv('Most that can leave', money(fees + leaves)) : kv('Other spending', money(budget.spend_cap), BEFORE),
    !submit && kv('Requests', count(budget.requests), BEFORE),
    kv('Valid until', `Block ${count(submit?.valid_until ?? budget.expiry)}`, at && until(submit?.valid_until ?? budget.expiry, at.height)),
    at && kv('Chain', `Network ${at.network}, fork ${at.fork}`, `As of block ${count(at.height)}`),
  ];
}

const BEFORE = 'Counts earlier use of this approval too';

export const span = value => `in ${blocks(value)}`;

// ---- requests of agents and other programs

const CLIENT = { mcp: 'An agent', cli: 'A program in the terminal', dashboard: 'A dashboard' };
/** By family and name. The page only names these, so its own grant does not need them. */
const DOES = {
  wallet: { send: 'Send money', actions: 'Several payments at once', 'batch-send': 'Send to several accounts', submit: 'Send a signed transaction' },
  node: { start: 'Start a node', stop: 'Stop the node' },
  jobs: { cancel: 'Cancel a job' },
  model: { pull: 'Download a model', update: 'Install a model', export: 'Export the model' },
  work: { commit: 'Register an edit', reveal: 'Publish an edit', 'agent-start': 'Start a training run', 'training-control': 'Change the training', 'source-add': 'Add a data source', 'source-decide': 'Decide on a data source', 'my-edits': 'Read your edits', results: 'Read what became of an edit' },
  serve: { start: 'Start serving', 'set-price': 'Change your prices', request: 'Ask a provider', 'check-external': 'Show an answer to a checker' },
  chain: { 'relay-dispute': 'Report a wrong score' },
};
function does(operation) {
  const [family, name = family] = operation.split('/');
  return DOES[family]?.[name] ?? move(operation)?.title ?? words(name);
}

/** The effect of a request, in the words of the node and in ours. */
const EFFECT = {
  'protected read': 'Reads private data', 'local change': 'Changes something on this node', work: 'Starts work on this node', 'external request': 'Sends a request to someone else',
  signature: 'Signs with a key of this node', filing: 'Files something on the chain', payment: 'Pays', 'sign or queue a session transaction': 'Signs a payment and sends it',
  'use delegated service authority': 'Uses the key for serving', 'start a local node process': 'Starts a program on this computer',
};
const SEES = { agent: 'Whoever asked sees the answer', provider: 'The provider sees the question', checker: 'One checker sees the whole answer', public: 'Everyone, for good' };

const STATE = {
  pending: ['Waiting for you', 'warn'], approved: ['Approved, not used yet', 'warn'], used: ['Approved and used', 'ok'], denied: ['Denied', 'bad'],
  expired: ['Ran out', 'off'], cancelled: ['Taken back', 'off'], stale: ['Out of date', 'off'],
};
const WHY = { 'new-block': 'A new block arrived first', 'changed-limits': 'Its limits or its permission changed', restart: 'The node was restarted', denied: 'You denied it', 'not-allowed': 'Its grant does not allow this',
  superseded: 'A newer request from the same program replaced it', changed: 'It came back changed or on a new block, so the approval is used up' };
/** A request that needs more than this page may do itself. */
const CONSOLE = 'This page may not approve it. Approve it on the host console.';
/** Where whoever asked puts the reference, by the kind of program. */
const HOW = {
  mcp: 'The agent sends the same request again with it, as nacre/decision in the request metadata.',
  cli: 'The program sends the same request again with it, in the X-Nacre-Decision header.',
};

/** Requests of others that this page may know about, newest first. The node keeps out what was in them. */
export async function requests() {
  return (await collect('approval/list', {}, 100)).sort((a, b) => Number(b.created_ms) - Number(a.created_ms));
}
export const waiting = list => list.filter(item => item.state === 'pending' && Number(item.expires_ms) > Date.now());
export const canDecide = () => ['approval/list', 'approval/show', 'approval/approve', 'approval/deny'].every(served);

const whose = ({ principal, client, hosted }) => `${CLIENT[client] ?? 'A program'}${hosted ? ' from AgentHub' : ''}, signed in as ${principal}`;
const full = account => h('code', { class: 'full' }, address(account, node.network));

/** Actions that take money out of the account, by the number the chain gives them. Installments name one payment only, not how many. */
const TAKES = [9, 10, 13, 16];
const NAMES = new Map(Object.entries(ACTIONS).map(([operation, [tag]]) => [tag, operation]));

/** Everything a transaction does, one row each, and what it takes in all. Null when the node could not say. */
function effects(tx) {
  let takes = 0n;
  let known = true;
  const add = (asset, units) => { if (asset === NACRE) takes += BigInt(units); };
  const rows = tx.transfers.map(({ recipient, asset, amount }) => { add(asset, amount); return kv('Sends', money(amount, asset), ['To ', full(recipient)]); });
  for (const { tag, principal, provider, deposit, target } of tx.actions) {
    if (principal && TAKES.includes(tag)) add(principal.asset, principal.amount);
    else if (deposit) add(NACRE, deposit);
    else if (!target) known = false;
    rows.push(kv(does(NAMES.get(tag) ?? `action ${tag}`), principal ? `${money(principal.amount, principal.asset)}${tag === 19 ? ' each time' : ''}` : deposit ? money(deposit) : target ? id(target) : 'The node gives no amount',
      principal ? ['To ', full(principal.recipient)] : provider && ['Provider ', full(provider)]));
  }
  return { rows, takes: known ? takes : null };
}

/** Values that cannot carry a message: numbers, IDs, switches and short names. */
const PLAIN = /^[A-Za-z0-9._/-]{1,64}$/;

/** The arguments the node checked, one row each. It leaves private ones out, and this leaves out every free text. */
function given(value, path = []) {
  if (value !== null && typeof value === 'object') return Object.entries(value).flatMap(([name, item]) => given(item, [...path, name]));
  const text = String(value);
  return [kv(words(path.join(' ')), typeof value === 'boolean' ? (value ? 'Yes' : 'No') : value === null ? 'None' : /^[0-9a-f]{64}$/.test(text) ? id(text) : /^\d+$/.test(text) ? count(text) : PLAIN.test(text) ? text : 'Not shown')];
}

/** The review of the node, in rows. Nothing in it was written by whoever asked. */
function consequences({ actor, terms, arguments: args }) {
  const { operation, checked } = terms;
  const tx = checked.effect_details;
  const { rows = [], takes = 0n } = tx ? effects(tx) : {};
  const fees = tx ? BigInt(tx.fee_rate_cap) * BigInt(tx.unit_cap) + BigInt(tx.tip) : 0n;
  const caps = checked.charge?.effective_caps;
  const strange = takes === null || !EFFECT[checked.effect];
  return {
    sum: takes ? takes : undefined,
    warn: strange ? ['The node cannot say everything this does', 'Deny it unless you asked for exactly this.'] : undefined,
    rows: [
      kv('Asked by', whose({ ...actor, hosted: checked.hosted })),
      kv('Wants to', does(operation), h('code', null, operation)),
      kv('Effect', EFFECT[checked.effect] ?? 'Not known'),
      rows,
      !tx && args && given(args),
      checked.data && kv('Folder', h('code', { class: 'full' }, checked.data)),
      checked.disclosure && kv('Who sees it', SEES[checked.disclosure] ?? 'Not known'),
      tx && [
        kv('Paid by', full(tx.sender)),
        tx.sponsor && kv('Fees paid by', full(tx.sponsor)),
        kv('Highest fees', money(fees)),
        kv('Most that can leave', takes === null ? 'Not known' : money(fees + takes)),
        kv('Can land until', `Block ${count(tx.valid_through_height)}`, until(tx.valid_through_height, checked.point.height))],
      caps && kv('Limits it has in all', `${money(caps.amounts.spend)} spending, ${money(caps.amounts.fees)} fees`, `${count(caps.requests)} requests. Earlier use counts too`),
      checked.point && kv('Chain', `Network ${checked.point.network}, fork ${checked.point.fork}`, `As of block ${count(checked.point.height)}`),
      kv('Request', id(terms.arguments_digest, 'Request digest'), 'Only this exact request is approved'),
    ],
    note: 'The approval is good for one try. If anything in the request changes, it is worth nothing.',
  };
}

const GONE = { 'not-found': 'expired', 'stale-reference': 'stale' };

/** The node hands this page one reference for the approved request. Whoever asked needs it to send the request once. */
function handOver(item, { id: reference, expires_ms: ends }) {
  toast('Approved once', 'ok');
  const box = dialog({
    title: 'Approved once',
    body: [
      h('p', null, `Give this reference to whoever asked. It is good for one try of exactly this request until ${clock(ends)}.`),
      h('code', { class: 'full reference' }, reference),
      h('p', { class: 'note' }, HOW[item.client] ?? HOW.cli),
    ],
    actions: [button('Copy', () => navigator.clipboard.writeText(reference).then(() => toast('Copied'))), button('Close', () => box.close(), { tone: 'go' })],
  });
}

/** Read the whole request of someone else, then decide. Closing the dialog leaves it open until it runs out. */
async function decide(item, reload) {
  const found = await call('approval/show', { id: item.id });
  await ask({
    operation: 'approval/approve', input: { id: found.id, terms: found.terms }, title: 'Approve this request?', yes: 'Approve once', network: node.network, free: true,
    about: found.review.terms.checked.point ?? undefined, ends: Number(found.expires_ms),
    terms: () => consequences(found.review),
    deny: () => refuse(item, reload),
    run: decision => { handOver(item, decision); reload(); },
  });
}

/** A denial is a decision too: the node checks it and asks once, and the click here is the answer. */
const refuse = async (item, reload) => {
  try {
    const { approve } = await propose('approval/deny', { id: item.id });
    await approve();
  } catch (error) {
    if (!GONE[error.code]) throw error;
  }
  reload();
};

/** Counts down in place, so the card around it stays. */
function countdown(end, done) {
  const box = pill('', 'warn');
  const text = h('span');
  box.append(text);
  const show = () => {
    if (Date.now() >= end) { clearInterval(timer); text.textContent = 'Ran out'; done(); } else text.textContent = `${left(end)} left`;
  };
  const timer = setInterval(() => (box.isConnected ? show() : clearInterval(timer)), 1000);
  show();
  return box;
}

function open(item, reload) {
  const controls = [
    button('Deny', async () => { await refuse(item, reload); toast('Denied. Nothing was sent.'); }, { small: true, tone: 'ghost' }),
    !item.console && button('Review', () => decide(item, reload).finally(reload), { small: true, chain: true })].filter(Boolean);
  return h('div', { class: 'line tab' },
    h('div', null, h('b', null, does(item.operation)), item.amount && h('b', null, ` ${money(item.amount, item.asset ?? NACRE)}`), h('small', null, whose(item)), h('small', null, EFFECT[item.effect] ?? 'Its effect is not known'),
      item.console && h('small', { class: 'console' }, CONSOLE)),
    countdown(Number(item.expires_ms), () => controls.forEach(control => { control.disabled = true; })), controls);
}

const when = ms => clock(ms);

const RESULT = {
  approved: ['Approved', 'ok'], denied: ['Denied', 'bad'], closed: ['Closed, nothing sent', 'off'], stale: ['New block, nothing sent', 'off'], expired: ['Ran out, nothing sent', 'off'],
  refused: ['Refused', 'bad'], unknown: ['Not known whether it went out', 'warn'],
};

export default scope => {
  if (!node.status) return empty('No status yet', 'Waiting for the node to answer.');
  const grid = h('div', { class: 'grid' });
  const list = scope.panel({
    title: 'Waiting for you',
    needs: ['approval/list', 'approval/show', 'approval/approve', 'approval/deny'],
    wide: true,
    every: 3,
    live: true,
    load: async () => {
      const all = await requests();
      const now = waiting(all);
      return { now, rest: all.filter(item => !now.includes(item)) };
    },
    render: ({ now, rest }, reload) => {
      return [
        now.length ? now.map(item => open(item, reload)) : empty('Nothing waits for you', 'Requests of your agents that need a decision show up here for two minutes.'),
        rest.length > 0 && [h('h3', null, 'Earlier'), pages(rest, item => {
          const [text, tone] = item.state === 'pending' ? STATE.expired : STATE[item.state] ?? ['Not known', 'off'];
          return h('div', { class: 'line' },
            h('div', null, h('b', null, does(item.operation)), item.amount && ` ${money(item.amount, item.asset ?? NACRE)}`, h('small', null, `${when(item.settled_ms ?? item.created_ms)}, ${whose(item)}`), item.reason && WHY[item.reason] && h('small', null, `${WHY[item.reason]}.`)),
            pill(text, tone));
        }, null)],
      ];
    },
  });
  fill(grid, list, scope.panel({
    title: 'Your own reviews',
    wide: true,
    load: () => decided.slice(),
    render: rows => (rows.length ? table(['Time', 'What', 'Decision'], rows.map(row => [when(row.at), row.title, pill(...RESULT[row.result])]))
      : empty('No reviews yet', 'What you approve or deny on this page is listed here until you close it.')),
  }));
  return grid;
};
