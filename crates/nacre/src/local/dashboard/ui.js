// Shared parts of every screen.

import { ApiError, built, call, read, served } from '/api.js';
import { h, fill, icon } from '/dom.js';
import { address, amount, count, digits, money, parseAccount, parseAmount, parseName, short, until, words } from '/format.js';

// ---- small parts

export const pill = (text, tone = 'off') => h('span', { class: `pill ${tone}` }, h('i', { class: 'dot' }), text);
export const kv = (name, value, note) => h('div', { class: 'kv' }, h('span', null, name), h('div', null, value, note && h('small', null, note)));
export const facts = (...rows) => h('div', { class: 'facts' }, rows);
export const lead = (value, name, note) => h('div', { class: 'stat' }, h('b', null, value), h('span', null, name), note && h('small', null, note));
export const stats = (...items) => h('div', { class: 'stats' }, items);

/** Why the chain takes nothing right now, while it stands still. */
let halted = null;
const HALTED = {
  conflict: ['The node has stopped following the chain.', 'Two final histories disagree. Home shows both.'],
  upgrade: ['The node is read-only.', 'It does not know the new network rules. Home shows what to do.'],
};

/**
 * The screens draw themselves again when the chain stops or goes on. An open
 * dialog would not, so every control in it that writes to the chain goes off
 * for good, and the dialog says why. What it showed is about another block by
 * the time the chain goes on, so it closes then.
 */
export function halt(why) {
  if (why === halted) return;
  halted = why;
  for (const box of document.querySelectorAll('dialog[open]')) {
    const controls = box.querySelectorAll('[data-chain]');
    if (!why && box.classList.contains('halted')) box.close();
    if (!why || !controls.length) continue;
    controls.forEach(node => { node.disabled = true; });
    if (box.classList.contains('halted')) continue;
    box.classList.add('halted');
    box.querySelector('.dialog-body').prepend(notice(HALTED[why][0], `${HALTED[why][1]} Nothing more can be sent from here.`, 'bad'));
  }
}

/** Stop a request that writes to the chain once the chain stands still. */
export function moving() {
  if (halted) throw new Error(HALTED[halted].join(' '));
}

/** A control that writes to the `chain` is off while the chain stands still. */
export function button(text, onclick, { tone = 'sec', glyph, small, disabled, title, chain, type = 'button' } = {}) {
  const off = chain && halted;
  const node = h('button', { class: `btn ${tone}${small ? ' small' : ''}`, type, 'data-chain': Boolean(chain), disabled: disabled || off, title: off ? HALTED[halted].join(' ') : title }, glyph && icon(glyph, 's'), text);
  if (onclick) {
    node.addEventListener('click', async () => {
      node.disabled = true;
      try {
        await onclick();
      } catch (error) {
        failed(error);
      } finally {
        node.disabled = Boolean(disabled || (chain && halted));
      }
    });
  }
  return node;
}

export async function copy(text, name) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // A page in a frame may not use the clipboard directly.
    const box = h('textarea', { value: text, class: 'offscreen', readonly: true });
    (document.querySelector('dialog[open]') ?? document.body).append(box);
    box.select();
    const done = document.execCommand('copy');
    box.remove();
    if (!done) throw new Error('Copying is blocked here. Open the dashboard in its own tab.');
  }
  toast(`${name} copied`);
}

/** A shortened ID. The full value is in the title and goes to the clipboard. */
export const id = (value, name = 'ID') =>
  value ? h('button', { class: 'id', type: 'button', title: `${value}\nCopy ${name.toLowerCase()}`, onclick: () => copy(value, name).catch(failed) }, short(value), icon('copy', 'xs')) : 'None';

export function account(value, network) {
  const text = address(value, network);
  return h('button', { class: 'id', type: 'button', title: `${text}\nCopy address`, onclick: () => copy(text, 'Address').catch(failed) }, `${text.slice(0, 12)}…${text.slice(-6)}`, icon('copy', 'xs'));
}

/** A command that only works in the terminal, ready to copy. */
export const command = text => h('div', { class: 'command' }, h('code', null, text), h('button', { class: 'ib', type: 'button', title: 'Copy command', 'aria-label': 'Copy command', onclick: () => copy(text, 'Command').catch(failed) }, icon('copy', 's')));

// ---- messages

const toasts = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });

export function toast(text, tone = '') {
  if (!toasts.isConnected) document.body.append(toasts);
  const node = h('div', { class: `toast ${tone}` }, text);
  toasts.append(node);
  setTimeout(() => node.remove(), tone === 'bad' ? 9000 : 4000);
}

const PRIVATE = new Set(['work/my-edits', 'work/results']);

const NOTHING = {
  'invalid-argument': ['There is nothing to collect right now.', 'More is earned with every block.'],
  'not-found': ['This payment has ended.', 'It was paid out in full or cancelled.'],
  'permission-denied': ['Only the person who is paid can collect this.', ''],
};

const EARLY = { expired: ['This block is already here.', 'Choose a later one.'] };
const SETTLED = { 'not-found': ['This lock is settled already.', 'The money went out in an earlier block.'] };
const ENDED = ['This bounty is settled already.', 'Its reward went out in an earlier block.'];
const PAUSED = { unverified: ['Paused while the node checks newer blocks.', 'Prices and tabs come back when it has caught up.'] };

const WRITING = ['The training program is writing the list right now.', 'Try again in a moment.'];
const SHARED = ['The node did not take this.', 'This page needs an approval for it, and the contributor folder in the data directory has to be writable by your account only.'];
const ENDED_ASK = ['This request is over.', 'It ran out, changed or was taken back.'];
const UNLISTED = { 'permission-denied': ['This page has no approval for this account.', 'It needs a session key of this account that the operator approved for this page.'] };
const CLOSED = ['Closed on this node.', 'The network has not opened paid answers yet. Nothing was started or sent.'];
const AGREED = ['The operator has not agreed to this.', 'service/policy.json has to name this page and exactly these prices, and the provider has to be registered on the chain.'];

/** Refusals that mean one particular thing for one operation. */
const REFUSED = {
  'jobs/import': {
    'not-found': ['The file is not in the import folder.', 'Copy it there, then try again.'],
    'permission-denied': ['The node may not import this file.', 'Approve a folder with nacre approve-dir --import PATH and restart the node, or add jobs/import to the grant of the dashboard.'],
  },
  'model/release': { 'permission-denied': ['This node may not publish models for you.', 'Turn off Publish to build it for yourself, or name this dashboard in model-publishers.json.'] },
  'model/patch': { 'permission-denied': ['This node may not publish models for you.', 'Turn off Publish to build it for yourself, or name this dashboard in model-publishers.json.'] },
  'work/check-local': {
    'not-found': ['The node does not know this build any more.', 'Build the edit again.'],
    'stale-reference': ['The trial of this build no longer takes edits.', 'Build the edit again on the newest block.'],
  },
  'exam/plan': { 'not-found': ['No trial started at this block.', 'Choose a block this node has checked.'] },
  'exam/view': { 'not-found': ['The question list of this trial is not closed.', 'It closes at its draw block, unless the trial is cancelled.'] },
  'wallet/resolve': {
    'not-found': ['Nobody has this name.', 'Check the spelling. An expired name points nowhere.'],
    expired: ['This name has run out.', 'Only its owner can renew it now. Ask for an address instead.'],
  },
  'wallet/holdings': UNLISTED, 'wallet/locks': UNLISTED, 'wallet/recurring-payments': UNLISTED, 'wallet/safety': UNLISTED,
  'approval/show': { 'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK },
  'approval/approve': {
    'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK,
    'permission-denied': ['This page may not approve this request.', 'It needs more than the grant of this page. Approve it on the host console.'],
  },
  'approval/deny': { 'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK },
  'chat/complete': { 'stale-reference': ['This release is no longer used.', 'Send the message again to take the one that is used now.'] },
  'work/agent-start': {
    'permission-denied': ['This profile is not approved for you.', 'The operator lists the profiles of each name in training/profiles.json.'],
    'human-action-required': ['No training work is approved for you.', 'The operator adds a grant with your name to training/policy.json.'],
    unavailable: ['This computer cannot run it in isolation.', 'Such runs need a node on macOS that can start sandboxed processes.'],
    'limit-exceeded': ['Its limits are used up.', 'Either all requests or device time of your approval are used, or this profile already runs as often as it may.'],
    unverified: ['The list of approved profiles cannot be read.', 'The operator has to correct training/profiles.json.'],
  },
  'work/agent-status': { 'not-found': ['This run is not known here.', ''] },
  'serve/tab-key-create': { 'limit-exceeded': ['Too many keys wait for their first tab.', 'Paste one of those, or open a tab with it first.'] },
  'bounty/open': { 'invalid-argument': ['The next block would refuse this bounty.', 'Lower the most work to score it, or check both blocks.'] },
  'bounty/tokenize': {
    'too-large': ['This text is too long.', 'One text can have 16,384 bytes and 4,096 tokens.'],
    'missing-data': ['The word list of the model is not on this node yet.', 'Let the node sync, then try again.'],
  },
  'bounty/reveal': { 'invalid-argument': ['The test cannot be shown now.', 'The next block is outside its time, or this is not the test.'], 'not-found': ENDED },
  'bounty/settle': { 'invalid-argument': ['It cannot be paid out yet.', 'Wait until the test is shown or its last block has passed.'], 'not-found': ENDED },
  'wallet/session-status': { 'not-found': ['This key is not on the chain any more.', 'Approve another one.'] },
  'serve/start': {
    unsupported: CLOSED, busy: ['The node is serving already.', 'Stop it first to serve another version.'], 'human-action-required': AGREED,
    'missing-data': ['This version of the model is not installed here.', 'Install it under Model, Your copy.'], expired: ['The approval for serving has ended.', 'The operator sets a later block for it in service/policy.json.'],
  },
  'serve/set-price': { unsupported: CLOSED, 'not-found': ['The node is not serving.', 'Start it first.'], 'human-action-required': AGREED, expired: ['The approval for serving has ended.', 'The operator sets a later block for it in service/policy.json.'] },
  'serve/check-external': {
    unsupported: CLOSED, 'human-action-required': ['The operator has not agreed to this checker.', 'service/policy.json has to name this page and exactly this checker, and allow it to see answers.'],
    'invalid-argument': ['This answer cannot be reported.', 'The file has no place in the answer that could be wrong, or it is too long to be checked.'], expired: ['It is too late.', 'A wrong answer can be reported for 16 blocks after its model was released, or the approval of this checker has ended.'],
    'stale-reference': ['This answer is not about the checked chain.', 'Its model, its block or the key of its provider is another one here.'], unverified: ['The provider did not sign this answer.', 'A changed file proves nothing.'],
  },
  'serve/request': {
    unsupported: CLOSED, busy: ['This tab waits for an answer.', 'One question at a time.'], 'stale-reference': ['This question is out of date.', 'Its number, its block or its model is no longer the current one. Make a new one.'],
    'human-action-required': ['This page may not use this tab.', 'The operator names it with its tab in service/policy.json.'], 'insufficient-funds': ['The tab does not hold enough for this.', 'Add to it, or ask for a shorter answer.'],
    'limit-exceeded': ['This can cost more than allowed.', 'The price is above the highest one in the question, or the approval of this tab is too small.'],
    'invalid-argument': ['The question and the offer do not fit together.', 'Check that both files belong to the same offer and tab.'], expired: ['The offer or the tab has ended.', 'Take a newer offer.'],
  },
  'serve/status': PAUSED, 'serve/providers': PAUSED, 'serve/tabs': PAUSED,
  'serve/earnings': { ...PAUSED, 'missing-data': ['Income is not known right now.', 'A part of the history is missing on this node. Sync it, then try again.'] },
  'wallet/time-lock': EARLY, 'wallet/hash-lock': EARLY, 'wallet/escrow-open': EARLY,
  'wallet/claim': {
    ...SETTLED, busy: ['This lock is still closed.', 'It opens at its unlock block.'],
    expired: ['The time for the secret is over.', 'The money can only go back now.'], 'invalid-argument': ['The secret does not open this lock.', 'Check it and try again.'],
  },
  'wallet/refund': { ...SETTLED, busy: ['It is too early to refund this lock.', 'The recipient can still show the secret.'], 'invalid-argument': ['This lock cannot be refunded.', 'Only a lock with a secret can.'] },
  'wallet/swap-plan': { expired: ['Your refund block is too close.', 'Choose one at least two blocks ahead.'] },
  'work/training-control': { 'permission-denied': SHARED },
  'work/source-add': { 'invalid-argument': ['The node did not take this source.', 'A link is a web address that starts with https, and each version can be in the list once.'], busy: WRITING, 'stale-reference': ['The list changed just now.', 'Review it again.'], 'limit-exceeded': ['The list is full.', ''], 'permission-denied': SHARED },
  'work/source-decide': { busy: WRITING, 'stale-reference': ['This entry changed.', 'Look at it again, then decide.'], 'not-found': ['This source is not in the list any more.', ''], 'permission-denied': SHARED },
  'wallet/stream-withdraw': NOTHING, 'wallet/schedule-claim': NOTHING,
  'upgrade/set-signals': { 'stale-reference': ['The proposals changed.', 'Look at the new list and choose again.'] },
  'wallet/tab-open': { unavailable: ['This account is not an active provider.', 'Choose one under Serve.'] },
  'wallet/tab-top-up': { expired: ['This tab has ended.', 'Open a new one.'], 'not-found': ['This tab is already settled.', ''] },
  'wallet/tab-close': { busy: ['The provider can still collect from this tab.', 'You can close it 144 blocks after its end.'], 'not-found': ['This tab is already settled.', ''] },
};

/** AgentHub shows the page in a frame and keeps its own limits for the node it started. */
const HUB = window.top === window.self ? '' : ' AgentHub has its own approval and limits for this node too.';

/** What went wrong and what to do about it. */
export function explain(error) {
  if (!(error instanceof ApiError)) return { title: error.message || 'Something went wrong.', next: '' };
  const { operation, code, message, hint, deadline } = error;
  if (code === 'limit-exceeded' && message === 'The transaction work limit is too low.') return { title: message, next: hint };
  if (halted && code === { conflict: 'unverified', upgrade: 'unsupported' }[halted]) return { title: HALTED[halted][0], next: HALTED[halted][1] };
  const [known, step] = REFUSED[operation]?.[code] ?? [];
  if (known) return { title: known, next: step };
  const next = {
    offline: 'Check that the node is running, or start it with nacre node start.',
    unauthenticated: 'Run nacre dashboard and open the new link.',
    'permission-denied': PRIVATE.has(operation) ? 'Edits are private. The node shows them only for an account it holds a key for or trains for.' : `If the dashboard should do this, add ${operation} to its grant in ~/.nacre/grants.json.${HUB}`,
    'missing-data': hint || 'The node lacks the data for this. Let it sync, then try again.',
    'filing-in-progress': 'Your last filing is still being sent. Wait for the next block.',
    'filing-unconfirmed': 'It may have been sent. Check the account before you try again.',
    'human-action-required': 'No key on this node may do it for you. Sign it in the terminal on this computer.',
    'insufficient-funds': 'Lower the amount or add funds to this account.',
    'limit-exceeded': /^(wallet|work\/agent|serve)/.test(operation) ? `A limit of the session key or of this approval is used up. Raise it in the terminal, or wait for the daily limit to free up.${HUB}` : hint || 'Raise the limit or wait for running work to finish.',
    'stale-reference': 'The chain moved on. Load this again.',
    'wrong-branch': 'The chain switched branches. Load this again.',
    'not-found': 'Check the ID and the block.',
    unverified: 'The node has not checked this yet. Try again after it catches up.',
  }[code] ?? hint;
  const open = code === 'busy' && (deadline
    ? `Work you registered is open until block ${count(deadline.last)}. Stopping now would lose it.`
    : 'Work you registered is open and has no end block yet. Stopping now would lose it.');
  return { title: message, next: [open, next].filter(Boolean).join(' ') };
}

export const failed = error => {
  const { title, next } = explain(error);
  toast(`${title} ${next}`.trim(), 'bad');
};

export const problem = (error, retry) => {
  const { title, next } = explain(error);
  return h('div', { class: 'state' }, h('b', null, title), next && h('p', null, next), retry && button('Try again', retry, { small: true }));
};

/** What a check found. */
export const finding = (good, title, text) => h('div', { class: `notice ${good ? 'ok' : 'bad'}` }, icon(good ? 'check' : 'alert'), h('div', null, h('b', null, title), text && h('p', null, text)));

/** Something to know before going on. */
export const notice = (title, text, tone = '') => h('div', { class: `notice ${tone}` }, icon('alert'), h('div', null, h('b', null, title), text && h('p', null, text)));

/** An empty state names the next thing to do. */
export const empty = (title, next, action) => h('div', { class: 'state' }, h('b', null, title), next && h('p', null, next), action);

// ---- panels

const DATA = (_, value) => (typeof value === 'bigint' ? String(value) : value);

/** Everything a screen started. Leaving the screen ends all of it. */
export class Scope {
  #timers = [];
  #live = new Set();
  missing = [];
  ended = false;

  every(seconds, task) {
    this.#timers.push(setInterval(() => document.hidden || task(), seconds * 1000));
  }

  follow(task) {
    this.#live.add(task);
  }

  /** A new block arrived. Cards that follow the chain load again. */
  moved() {
    if (!document.hidden) this.#live.forEach(reload => reload());
  }

  end() {
    this.ended = true;
    this.#live.clear();
    this.#timers.forEach(clearInterval);
  }

  /** True when this build runs all of these. Otherwise the screen lists them. */
  has(title, ...operations) {
    const lacking = operations.filter(operation => !built(operation));
    if (lacking.length && !this.missing.some(item => item.title === title)) this.missing.push({ title, operations: lacking });
    return lacking.length === 0;
  }

  /**
   * One card. `load` fetches, `render(data, reload)` draws. The card redraws
   * only when its data changed, and never while someone types in it. `live`
   * cards load again with every block.
   */
  panel({ title, needs = [], load, render, every, live, tools, wide }) {
    if (!this.has(title, ...needs)) return null;
    const barred = needs.filter(operation => !served(operation));
    if (barred.length) {
      return h('section', { class: `card${wide ? ' wide' : ''}` }, h('header', null, h('h2', null, title)), h('div', { class: 'card-body' },
        empty('Not approved for this page', `Add ${barred.join(', ')} to the grant of the dashboard in ~/.nacre/grants.json. Then open a new link:`, command('nacre dashboard'))));
    }
    const body = h('div', { class: 'card-body', 'aria-busy': 'true' }, h('div', { class: 'skeleton' }), h('div', { class: 'skeleton short' }));
    let shown;
    const reload = async () => {
      try {
        const data = load ? await load() : null;
        if (this.ended) return;
        const next = JSON.stringify(data, DATA) ?? '';
        const typing = body.contains(document.activeElement) && document.activeElement.matches('input, select, textarea');
        if (next !== shown && !typing) {
          fill(body, render(data, reload));
          shown = next;
        }
      } catch (error) {
        // Keep the last good values through a short outage. The top bar says so.
        if (this.ended || (error.code === 'offline' && shown !== undefined)) return;
        fill(body, problem(error, reload));
        shown = undefined;
      }
      body.removeAttribute('aria-busy');
    };
    reload();
    if (every) this.every(every, reload);
    if (live) this.#live.add(reload);
    const node = h('section', { class: `card${wide ? ' wide' : ''}` }, h('header', null, h('h2', null, title), h('div', { class: 'tools' }, tools)), body);
    node.reload = reload;
    return node;
  }

  /** The operations this screen would use and the node does not run yet. */
  rest() {
    if (!this.missing.length) return null;
    return h('details', { class: 'rest' },
      h('summary', null, icon('chevron', 'xs'), `Not in this node version (${this.missing.length})`),
      h('ul', null, this.missing.map(({ title, operations }) => h('li', null, h('span', null, title), h('code', null, operations.join(', '))))));
  }
}

/**
 * Rows from a paged read, 20 at a time. `expand` can look rows up first. With
 * a `scope` the first page follows the chain. Other pages stay where they are.
 * `last` adds a way to the end of a list that starts with its oldest row.
 */
export function paged({ operation, input = {}, head, row, none, expand = items => items, scope, last }) {
  const body = h('div', { class: 'paged' }, h('div', { class: 'skeleton' }));
  const trail = [undefined];
  const show = async () => {
    const cursor = trail.at(-1);
    let page;
    let items;
    try {
      page = await call(operation, { ...input, ...(cursor && { cursor }) });
      items = await expand(page.items);
    } catch (error) {
      if (error.code === 'stale-cursor' && trail.length > 1) {
        trail.length = 1;
        toast('The list changed. Showing the first page.');
        return show();
      }
      fill(body, problem(error, show));
      return undefined;
    }
    const step = (text, move, off) => button(text, async () => { await move(); return show(); }, { small: true, tone: 'ghost', disabled: off });
    const end = async () => {
      for (let next = page.next_cursor; next;) {
        trail.push(next);
        ({ next_cursor: next } = await call(operation, { ...input, cursor: next }));
      }
    };
    fill(body,
      items.length ? table(head, items.map(row)) : none,
      (trail.length > 1 || page.next_cursor) && h('nav', { class: 'pager', 'aria-label': 'Pages' },
        step('Previous', () => trail.pop(), trail.length === 1),
        h('span', null, `Page ${trail.length}`),
        step('Next', () => trail.push(page.next_cursor), !page.next_cursor),
        last && step(last, end, !page.next_cursor)));
    return page;
  };
  show();
  scope?.follow(() => trail.length === 1 && body.isConnected && show());
  body.reload = show;
  /** Forget the cursors and read the list again. */
  body.restart = () => { trail.length = 1; return show(); };
  return body;
}

/** A small table of rows the page already has. */
export const table = (head, rows) => h('div', { class: 'scroll' }, h('table', null,
  h('thead', null, h('tr', null, head.map(cell => h('th', { scope: 'col' }, cell)))),
  h('tbody', null, rows.map(row => h('tr', null, row.map(cell => h('td', null, cell)))))));

/** Rows the page already has, 20 at a time. */
export function pages(rows, draw, none) {
  const body = h('div', { class: 'paged' });
  let at = 0;
  const show = () => fill(body, rows.length ? rows.slice(at, at + 20).map(draw) : none,
    rows.length > 20 && h('nav', { class: 'pager', 'aria-label': 'Pages' },
      button('Previous', () => { at -= 20; show(); }, { small: true, tone: 'ghost', disabled: at === 0 }),
      h('span', null, `${count(at + 1)} to ${count(Math.min(at + 20, rows.length))} of ${count(rows.length)}`),
      button('Next', () => { at += 20; show(); }, { small: true, tone: 'ghost', disabled: at + 20 >= rows.length })));
  show();
  return body;
}

/** Sections inside a screen. The address keeps the open one. */
export function sections(screen, open, items) {
  return h('nav', { class: 'seg', 'aria-label': 'Sections' }, items.map(([name, text]) =>
    h('a', { href: `#/${screen}/${name}`, 'aria-current': name === open ? 'page' : undefined }, text)));
}

// ---- dialogs and forms

export function dialog({ title, body, actions, className = '' }) {
  const node = h('dialog', { class: className, 'aria-label': title },
    h('header', null, h('h2', null, title), h('button', { class: 'ib', type: 'button', 'aria-label': 'Close', onclick: () => node.close() }, icon('close', 's'))),
    h('div', { class: 'dialog-body' }, body), actions && h('footer', null, actions));
  node.addEventListener('close', () => node.remove());
  node.addEventListener('click', event => event.target === node && node.close());
  document.body.append(node);
  node.tabIndex = -1;
  node.showModal();
  // Start in the first field, or on the dialog itself. Never on a button.
  (node.querySelector('.dialog-body :is(input:not([readonly]), select, textarea)') ?? node).focus();
  return node;
}

/** Ask before anything that stops work or cannot be undone. */
export function confirm({ title, body, yes, tone = 'warn', run }) {
  const box = dialog({
    title,
    body,
    actions: [
      button('Cancel', () => box.close(), { tone: 'ghost' }),
      button(yes, async () => {
        // An answer of false keeps the question open.
        if (await run() !== false) box.close();
      }, { tone }),
    ],
  });
  return box;
}

let serial = 0;

/**
 * Fields: { name, label, kind, value, hint, options, optional, when, fixed }. Kinds
 * decide how text turns into the exact value an operation takes. `when` gets
 * the inputs and returns this field's label, or nothing to leave it out. A
 * field with only a `heading` starts a group, and a `folded` one stays shut. A
 * `part` is any element that belongs between two fields. A `fixed` field shows
 * a value that cannot be changed. A `raw` field keeps spaces at its ends.
 */
export function form({ fields, submit, yes, network, tone = 'go', extra, chain }) {
  const inputs = {};
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const rows = [];
  const line = field => {
    if (field.heading) return h('h3', null, field.heading);
    if (field.part) return field.part;
    const key = `f${(serial += 1)}`;
    const shared = { id: key, name: field.name, autocomplete: 'off', spellcheck: 'false', 'aria-describedby': field.hint && `${key}h` };
    const input = field.options
      ? h('select', { ...shared }, field.options.map(([value, text]) => h('option', { value, selected: value === field.value }, text)))
      : field.kind === 'flag'
        ? h('input', { ...shared, type: 'checkbox', checked: field.value })
        : field.kind === 'long'
          ? h('textarea', { ...shared, rows: 3, placeholder: field.example }, field.value)
          : field.kind === 'file' ? h('input', { ...shared, type: 'file' })
            : field.kind === 'time' ? h('input', { ...shared, type: 'datetime-local' })
            : h('input', { ...shared, type: 'text', inputmode: ['amount', 'number'].includes(field.kind) ? 'decimal' : undefined, placeholder: field.example, value: field.value ?? '', readonly: field.fixed });
    inputs[field.name] = input;
    const hint = field.hint && h('small', { id: `${key}h` }, field.hint);
    const text = h('label', { for: key }, field.label);
    const row = field.kind === 'flag'
      ? h('div', { class: 'field flag' }, input, text, hint)
      : h('div', { class: `field${field.half ? ' half' : ''}` }, text, h('div', { class: 'control' }, input, field.unit && h('span', null, field.unit)), hint);
    if (field.when) rows.push({ field, row, text });
    return row;
  };
  const adapt = () => rows.forEach(({ field, row, text }) => {
    const label = field.when(inputs);
    row.hidden = !label;
    if (label) text.textContent = field.label = label;
  });
  const values = () => {
    const out = {};
    for (const field of fields.filter(item => item && !item.heading && !item.part)) {
      if (field.when && !field.when(inputs)) continue;
      const input = inputs[field.name];
      if (field.kind === 'flag') {
        out[field.name] = input.checked;
        continue;
      }
      const text = field.raw ? input.value : input.value.trim();
      if (!text && field.optional) continue;
      const value = field.kind === 'file' ? input.files[0] : parse(field, text, network);
      if (value === null || !text) {
        input.closest('details')?.setAttribute('open', '');
        input.focus();
        input.setAttribute('aria-invalid', 'true');
        throw new Error(text ? `${field.label}: ${WRONG[field.kind] ?? 'check this value.'}` : `${field.label} is empty.`);
      }
      input.removeAttribute('aria-invalid');
      out[field.name] = value;
    }
    return out;
  };
  const go = button(yes, null, { tone, type: 'submit', chain });
  // A folded heading starts a group that most people leave alone.
  const shown = fields.filter(Boolean);
  const fold = shown.findIndex(field => field.folded);
  const plain = fold < 0 ? shown : shown.slice(0, fold);
  const node = h('form', { class: 'form', novalidate: true },
    h('div', { class: 'fields' }, plain.map(line)), extra,
    fold >= 0 && h('details', { class: 'more-fields' }, h('summary', null, icon('chevron', 'xs'), shown[fold].heading), h('div', { class: 'fields' }, shown.slice(fold + 1).map(line))),
    h('div', { class: 'form-foot' }, go, error));
  node.addEventListener('submit', async event => {
    event.preventDefault();
    error.hidden = true;
    go.disabled = true;
    try {
      await submit(values());
    } catch (cause) {
      const { title, next } = explain(cause);
      error.textContent = `${title} ${next}`.trim();
      error.hidden = false;
    } finally {
      go.disabled = Boolean(chain && halted);
    }
  });
  node.addEventListener('change', adapt);
  adapt();
  node.inputs = inputs;
  node.values = values;
  return node;
}

const WRONG = {
  amount: 'use a number with up to 8 decimals after the point.',
  number: 'use a whole number.',
  account: 'this is not a valid address for this network.',
  payee: 'use an address of this network or a registered name.',
  hash: 'use a 64 character ID.',
};

function parse({ kind }, text, network) {
  if (kind === 'amount') return parseAmount(text);
  if (kind === 'number') return digits(text, 20)?.replace(/^0+(?=\d)/, '') ?? null;
  if (kind === 'account') return parseAccount(text, network);
  if (kind === 'payee') return parseAccount(text, network) ?? parseName(text, network);
  if (kind === 'time') return Number.isNaN(Date.parse(text)) ? null : BigInt(Math.floor(Date.parse(text) / 1000));
  if (kind === 'hash') return /^[0-9a-f]{64}$/.test(text) ? text : null;
  return text;
}

// ---- jobs

// A job names its operation. For jobs this tab started, the page keeps a closer name.
const names = new Map(JSON.parse(sessionStorage.getItem('nacre-jobs') ?? '[]'));
function remember(job, name) {
  names.set(job, name);
  sessionStorage.setItem('nacre-jobs', JSON.stringify([...names].slice(-200)));
}

const JOBS = {
  'node/sync': 'Following the network', 'jobs/import': 'Import', 'chat/complete': 'Chat answer', 'compute/benchmark': 'Speed test',
  'model/follow': 'Model updates', 'model/pull': 'Model download', 'model/update': 'Model install', 'model/verify': 'Check of model files', 'model/export': 'Model export',
  'model/release': 'Model release', 'model/patch': 'Model patch', 'model/diff': 'Comparison of versions', 'model/slices-preview': 'Export size',
  'verify/block': 'Block check', 'verify/edit': 'Edit check', 'verify/model-hash': 'Model check', 'verify/export-file': 'Check of an exported file', 'verify/dispute': 'Score check', 'chain/relay-dispute': 'Score report',
  'serve/start': 'Serving', 'serve/check': 'Paid answer check', 'serve/check-external': 'Outside check', 'work/agent-start': 'Agent run', 'work/build': 'Edit build', 'work/check-local': 'Edit check', 'work/check-trial': 'Trial check',
};
const watchers = new Set();

/** Start a background operation and point to where it shows up. */
export async function start(operation, input, name) {
  const { job_id: job } = await call(operation, input);
  remember(job, name);
  toast(`${name} started`);
  watchers.forEach(watch => watch());
  return job;
}

export const onJobs = watch => watchers.add(watch);
/** Jobs from an older version can lack their operation. */
export const jobName = job => names.get(job.job_id) ?? JOBS[job.operation] ?? job.operation ?? `Job ${short(job.job_id)}`;
/** The unfinished job of one operation, whoever started it with this approval. */
export const runningJob = (jobs, operation) => jobs.find(job => active(job) && job.operation === operation) ?? null;

// A finished job keeps its result, so its label is read once.
const labels = new Map();
async function artifact(job) {
  if (!labels.has(job.job_id)) labels.set(job.job_id, JSON.parse(decode(await read(job.result.id, 0, Math.min(Number(job.result.bytes), 1048576)))));
  return labels.get(job.job_id);
}

/** Finished jobs that made one kind of thing, with its label. */
export async function madeBy(kind, jobs) {
  const all = await Promise.all(jobs.filter(job => job.state === 'complete' && job.result).map(async job => ({ job, made: await artifact(job).catch(() => null) })));
  return all.filter(({ made }) => made?.kind === kind);
}

/** What a finished job made: its label, or with `open` the record itself. */
export async function outcome(job, open) {
  const made = await artifact(job);
  return open ? JSON.parse(decode(await read(made.digest, 0, Math.min(Number(made.bytes), 1048576)))) : made;
}

/** Wait for a short job this page needs the answer of. */
export async function finished(id, scope) {
  for (;;) {
    const job = await call('jobs/status', { job_id: id });
    if (job.state === 'complete') return job;
    if (!active(job)) throw new Error(`This stopped early. ${JOB_NEXT[job.error] ?? 'Try it again.'}`);
    if (scope.ended) throw new Error('You left this screen. The job goes on under Jobs.');
    await new Promise(resolve => setTimeout(resolve, 700));
  }
}
export const active = job => ['queued', 'running', 'paused'].includes(job.state);
const TONE = { running: 'ok', complete: 'ok', failed: 'bad', paused: 'warn', cancelled: 'off', queued: 'off' };

export const nameJob = (job, name) => remember(job.job_id, name);

export function jobRow(job, reload) {
  // A run of an agent has processes of its own. Only its own operation ends them.
  const run = job.operation === 'work/agent-start';
  const stop = run ? 'work/agent-stop' : 'jobs/cancel';
  const total = BigInt(job.total);
  const share = total > 0n ? Number((BigInt(job.done) * 1000n) / total) / 10 : 0;
  return h('div', { class: 'job' },
    h('div', { class: 'job-top' }, h('b', null, jobName(job)), pill(words(job.state), TONE[job.state]),
      active(job) && served(stop) && button(run ? 'Stop run' : 'Cancel', () => confirm({
        title: run ? 'Stop this run?' : `Cancel ${jobName(job)}?`,
        body: h('p', null, run ? 'Everything it started ends with it. What it used of your approval stays used.' : 'Work done so far is dropped. Requests already used stay used.'),
        yes: run ? 'Stop run' : 'Cancel job',
        run: async () => {
          await call(stop, { job_id: job.job_id });
          toast(run ? 'Run stopped' : 'Job cancelled');
          reload();
        },
      }), { small: true, tone: 'ghost' }),
      job.state === 'complete' && job.result && served('jobs/read') && button('View result', () => result(job), { small: true })),
    active(job) && h('div', { class: 'track', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(share), 'aria-label': jobName(job) }, h('i', { style: { width: `${share}%` } })),
    h('small', null, job.error ? `${explain(new ApiError(jobName(job), { code: job.error, message: words(job.error) })).title}. ${JOB_NEXT[job.error] ?? 'Start it again when the node is ready.'}`
      : run && job.state === 'paused' ? 'The node restarted during this run. It cannot go on. Stop it and start a new one.' : total > 0n ? `${count(job.done)} of ${count(job.total)}, block ${count(job.at.height)}` : `Block ${count(job.at.height)}`));
}

const JOB_NEXT = {
  'limit-exceeded': 'Its budget ran out. Start a new one with a higher limit.',
  expired: 'Its budget expired. Start a new one with a later block.',
  cancelled: 'It was cancelled.',
  'missing-data': 'The node lacks some history. Sync it, then try again.',
  unavailable: 'The node could not reach what it needs. Check its peers, then try again.',
  unverified: 'The node has not checked this yet. Try again after it catches up.',
  'wrong-branch': 'It belongs to another branch of the network. Start it again on this one.',
  'stale-reference': 'The release it used is no longer the one to use. Start it again.',
};

const decode = bytes => new TextDecoder().decode(bytes);

/** Show a finished job. Lists are paged and everything else is one record. */
async function result(job) {
  const kind = await artifact(job);
  const title = jobName(job);
  if (/^Page<(Metric|Entry)>$/.test(kind.kind)) {
    const metric = kind.kind.includes('Metric');
    dialog({
      title,
      className: 'big',
      body: paged({
        operation: 'jobs/page', input: { job_id: job.job_id },
        head: metric ? ['Name', 'Value'] : ['Kind', 'Amount', 'ID'],
        row: metric ? metricRow : entryRow,
        none: empty('No rows', 'The job finished with an empty list.'),
      }),
    });
    return;
  }
  const raw = await read(kind.digest, 0, Math.min(Math.max(Number(kind.bytes), 1), 1048576));
  let value;
  try {
    value = JSON.parse(decode(raw));
  } catch {
    value = null;
  }
  dialog({ title, body: value ? record(value) : facts(kv('Type', kind.kind), kv('Size', `${count(kind.bytes)} bytes`), kv('ID', id(kind.digest))) });
}

/** Any flat record as name and value rows. */
export function record(value) {
  return facts(Object.entries(value).map(([name, item]) => kv(words(name), plain(item))));
}

function plain(item) {
  if (item === null) return 'None';
  if (typeof item === 'boolean') return item ? 'Yes' : 'No';
  if (typeof item === 'object') return item.height && item.block_id ? `Block ${count(item.height)}` : h('code', null, JSON.stringify(item));
  if (/^[0-9a-f]{64}$/.test(item)) return id(item);
  return /^\d+$/.test(item) ? count(item) : String(item);
}

/** Metric rows by name, for the few a card needs. */
export const named = rows => Object.fromEntries(rows.map(row => [row.name, row.value]));

export const metricRow = metric => [words(metric.name.replaceAll('.', ' ')), unitValue(metric.value, metric.unit)];

export function unitValue(value, unit) {
  if (unit === 'boolean') return value === '1' ? 'Yes' : 'No';
  if (unit === 'base-units') return money(value);
  return `${count(value)} ${unit === 'score' ? 'ticks' : unit.replaceAll('-', ' ')}`;
}

const KINDS = {
  'block-pay': 'Block pay', 'producer-cut': 'Producer share', tips: 'Tips', author: 'Author reward', reporter: 'Report reward',
  'exam-return': 'Exam deposit back', 'pending-seal': 'Exam deposit held', fee: 'Fee', 'transfer-in': 'Received', 'transfer-out': 'Sent',
  deposit: 'Storage deposit', 'deposit-return': 'Storage deposit back', 'grant-fund': 'Mining stake funded', 'grant-lock': 'Mining stake locked',
  'author-lot': 'Edit award in installments', installment: 'Edit installment',
  'grant-release': 'Mining stake unlocked', 'grant-return': 'Mining stake back', 'grant-loss': 'Mining stake lost',
  bounty: 'Open', 'bounty-revealed': 'Test shown', 'tab-open': 'Put into a new tab', 'tab-top-up': 'Added to a tab',
  'stream-open': 'Put into a payment over time', 'schedule-open': 'Put into installments',
  'grant-free': 'Mining stake, free now', 'grant-locked': 'Mining stake, locked now',
};
export const kindName = kind => KINDS[kind] ?? words(kind);

export const entryRow = entry => [kindName(entry.kind), `${amount(entry.amount, entry.asset)}`, id(entry.id)];

/** Only rewards and returns unlock. A fee or a payment has nothing to wait for. */
export function unlock(entry, head) {
  if (entry.kind === 'author-lot') {
    const due = entry.first_installment ?? entry.unlock;
    if (entry.paid === undefined) return due == null ? 'Paid in installments' : `First installment at block ${count(due)}`;
    return [
      `${money(entry.paid, entry.asset)} paid`,
      BigInt(entry.unpaid) > 0n && `${money(entry.unpaid, entry.asset)} revocable`,
      BigInt(entry.canceled) > 0n && `${money(entry.canceled, entry.asset)} cancelled`,
    ].filter(Boolean).join(', ');
  }
  if (entry.kind === 'installment') return 'Credited to spendable';
  return entry.unlock === null ? '' : BigInt(entry.unlock) <= BigInt(head) ? 'Unlocked' : `Unlocks ${until(entry.unlock, head)}`;
}
