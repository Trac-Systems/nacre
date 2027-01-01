// Shared parts of every screen.

import { ApiError, built, call, read, served } from '/api.js';
import { coin, info } from '/charts.js';
import { h, fill, icon } from '/dom.js';
import { address, count, digits, endOfDay, parseAccount, parseAmount, parseName, short, until, words } from '/format.js';

// ---- small parts

export const pill = (text, tone = 'off') => h('span', { class: `pill ${tone}` }, h('i', { class: 'dot' }), text);
/** A short name. What it means is behind the icon next to it. */
export const named = (name, why) => (why ? [name, ' ', info(why)] : name);
/** One row of a list of facts. `note` is one more value, `why` explains the name. */
export const kv = (name, value, note, why) => h('div', { class: 'kv' }, h('span', null, named(name, why)), h('div', null, value, note && h('small', null, note)));
export const facts = (...rows) => h('div', { class: 'facts' }, rows);
export const lead = (value, name, note, why) => h('div', { class: 'stat' }, h('b', null, value), h('span', null, named(name, why)), note && h('small', null, note));
export const stats = (...items) => h('div', { class: 'stats' }, items);

/** Why the chain takes nothing right now, while it stands still. */
let halted = null;
const HALTED = {
  conflict: ['The node has stopped.', 'Two versions of the past disagree. Home shows both.'],
  upgrade: ['Nacre needs an update.', 'Home shows what to do.'],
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
export function button(text, onclick, { tone = 'sec', glyph, small, disabled, chain, type = 'button' } = {}) {
  const off = chain && halted;
  const node = h('button', { class: `btn ${tone}${small ? ' small' : ''}`, type, 'data-chain': Boolean(chain), disabled: disabled || off }, glyph && icon(glyph, 's'), text);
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

/** A shortened ID. The full value goes to the clipboard. */
export const id = (value, name = 'ID') =>
  value ? h('button', { class: 'id', type: 'button', 'data-value': value, 'aria-label': `Copy ${name.toLowerCase()} ${short(value)}`, onclick: () => copy(value, name).catch(failed) }, short(value), icon('copy', 'xs')) : 'None';

export function account(value, network) {
  const text = address(value, network);
  return h('button', { class: 'id', type: 'button', 'data-value': text, 'aria-label': `Copy address ${text.slice(0, 12)}…${text.slice(-6)}`, onclick: () => copy(text, 'Address').catch(failed) }, `${text.slice(0, 12)}…${text.slice(-6)}`, icon('copy', 'xs'));
}

/** A value to take somewhere else, ready to copy. */
export const copyBox = (text, name) => h('div', { class: 'copybox' }, h('code', null, text), h('button', { class: 'ib', type: 'button', 'aria-label': `Copy ${name.toLowerCase()}`, onclick: () => copy(text, name).catch(failed) }, icon('copy', 's')));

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
  'not-found': ['This payment has ended.', ''],
  'permission-denied': ['Only the person who is paid can collect this.', ''],
};

const EARLY = { expired: ['This block is already here.', 'Choose a later one.'] };
const SETTLED = { 'not-found': ['This is settled already.', ''] };
const ENDED = ['This bounty is settled already.', ''];
const PAUSED = { unverified: ['Paused while the node catches up.', ''] };

const WRITING = ['The list is being written right now.', 'Try again in a moment.'];
const SHARED = ['The node did not take this.', 'This page may not change it.'];
const ENDED_ASK = ['This request is over.', 'It ran out, changed or was taken back.'];
const UNLISTED = { 'permission-denied': ['This page may not read this account.', ''] };
const NOKEY = ['The key of this computer is not made yet.', 'Run the command first.'];
const CLOSED = ['Paid answers are not open yet.', 'Nothing was started or sent.'];
const AGREED = ['This price or account is not agreed for this node.', ''];
const OVER = ['The approval for serving has ended.', ''];

/** Refusals that mean one particular thing for one operation. */
const REFUSED = {
  'jobs/import': {
    'not-found': ['The file is not in the import folder.', 'Copy it there, then try again.'],
    'permission-denied': ['This node has no import folder for files.', ''],
  },
  'model/release': { 'permission-denied': ['This node may not publish models.', 'Turn off Publish to build it for yourself.'] },
  'model/patch': { 'permission-denied': ['This node may not publish models.', 'Turn off Publish to build it for yourself.'] },
  'work/check-local': {
    'not-found': ['The node does not know this build any more.', 'Build it again.'],
    'stale-reference': ['The round of this build is closed.', 'Build it again on the newest block.'],
  },
  'exam/plan': { 'not-found': ['No round started at this block.', 'Choose another block.'] },
  'exam/view': { 'not-found': ['The questions of this round are not known yet.', ''] },
  'wallet/resolve': {
    'not-found': ['Nobody has this name.', 'Check the spelling.'],
    expired: ['This name has run out.', 'Ask for an address instead.'],
  },
  'wallet/holdings': UNLISTED, 'wallet/locks': UNLISTED, 'wallet/recurring-payments': UNLISTED, 'wallet/safety': UNLISTED,
  'approval/show': { 'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK },
  'approval/approve': {
    'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK,
    'permission-denied': ['This page may not approve this request.', ''],
  },
  'approval/deny': { 'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, expired: ENDED_ASK },
  'chat/complete': { 'stale-reference': ['A newer version is in use now.', 'Send the message again.'] },
  'work/agent-start': {
    'permission-denied': ['This profile is not approved for you.', ''],
    'human-action-required': ['No training work is approved for you.', ''],
    unavailable: ['This computer cannot run it in isolation.', ''],
    'limit-exceeded': ['Its limits are used up.', ''],
    unverified: ['The list of approved profiles is damaged.', ''],
  },
  'work/agent-status': { 'not-found': ['This run is not known here.', ''] },
  'serve/tab-key-create': { 'limit-exceeded': ['Too many keys wait for their first use.', 'Paste one of those instead.'] },
  'bounty/open': { 'invalid-argument': ['The next block would refuse this bounty.', 'Lower the most work to score it, or check both blocks.'] },
  'bounty/tokenize': {
    'too-large': ['This text is too long.', 'Use at most 16,384 UTF-8 bytes.'],
    'missing-data': ['The word list of the model is not here yet.', 'Let the node catch up, then try again.'],
  },
  'bounty/reveal': { 'invalid-argument': ['The test cannot be shown now.', 'It is outside its time, or this is another test.'], 'not-found': ENDED },
  'bounty/settle': { 'invalid-argument': ['It cannot be paid out yet.', 'Wait until the test is shown or its last block has passed.'], 'not-found': ENDED },
  'wallet/session-status': { 'not-found': ['This key has ended.', ''] },
  'serve/start': {
    unsupported: CLOSED, busy: ['The node is serving already.', 'Stop it first.'], 'human-action-required': AGREED,
    'missing-data': ['This version of the model is not installed here.', 'Install it first.'], expired: OVER,
  },
  'serve/set-price': { unsupported: CLOSED, 'not-found': ['The node is not serving.', 'Start it first.'], 'human-action-required': AGREED, expired: OVER },
  'serve/check-external': {
    unsupported: CLOSED, 'human-action-required': ['This checker is not agreed for this node.', ''],
    'invalid-argument': ['This answer cannot be reported.', ''], expired: ['It is too late to report this.', ''],
    'stale-reference': ['This answer is not about this network.', ''], unverified: ['The provider did not sign this answer.', ''],
  },
  'serve/request': {
    unsupported: CLOSED, busy: ['One question at a time.', 'Wait for the last answer.'], 'stale-reference': ['This question is out of date.', 'Make a new one.'],
    'human-action-required': ['This page may not use this prepaid balance.', ''], 'insufficient-funds': ['The prepaid balance is too small.', 'Add to it, or ask for a shorter answer.'],
    'limit-exceeded': ['This can cost more than allowed.', ''],
    'invalid-argument': ['The question and the offer do not fit together.', ''], expired: ['The offer has ended.', 'Take a newer one.'],
  },
  'serve/status': PAUSED, 'serve/providers': PAUSED, 'serve/tabs': PAUSED,
  'serve/earnings': { ...PAUSED, 'missing-data': ['Income is not known right now.', 'Let the node catch up, then try again.'] },
  'wallet/time-lock': EARLY, 'wallet/hash-lock': EARLY, 'wallet/escrow-open': EARLY,
  'wallet/claim': {
    ...SETTLED, busy: ['This lock is still closed.', ''],
    expired: ['The time for the secret is over.', 'The money can only go back now.'], 'invalid-argument': ['The secret does not open this lock.', 'Check it and try again.'],
  },
  'wallet/refund': { ...SETTLED, busy: ['It is too early to refund this lock.', ''], 'invalid-argument': ['This lock cannot be refunded.', ''] },
  'wallet/training-machines': { unverified: ['The node is still catching up.', 'Try again once it is in sync.'] },
  'wallet/training-request': {
    'stale-reference': ['A new block arrived.', 'Choose Prepare for review again.'], 'not-found': ['There is no such account or key any more.', 'A new account needs some money first.'], busy: ['This was added already, or another request is under way.', 'Look at the list of keys first.'],
    'insufficient-funds': ['This account has not enough money for it.', 'Add money or lower the daily limit.'], 'limit-exceeded': ['Too many keys or requests at once.', 'Cancel a request or remove a key that has ended.'],
    'invalid-argument': ['The node did not take this.', 'Check the limit, the end and the files.'], expired: ['The end is too early, or a join file is too old.', 'Choose a later end or save the file again.'],
  },
  'wallet/training-join': { 'not-found': NOKEY, busy: NOKEY, unavailable: NOKEY, 'human-action-required': NOKEY, expired: ['This request has run out.', 'Prepare a new one.'] },
  'wallet/training-cancel': { 'not-found': ENDED_ASK, 'stale-reference': ENDED_ASK, busy: ['It is approved already.', 'Revoke the key instead.'] },
  'wallet/swap-plan': { expired: ['Your refund block is too close.', 'Choose one at least two blocks ahead.'] },
  'work/training-control': { 'permission-denied': SHARED },
  'work/source-add': { 'invalid-argument': ['The node did not take this source.', 'Check the link and the version.'], busy: WRITING, 'stale-reference': ['The list changed just now.', 'Review it again.'], 'limit-exceeded': ['The list is full.', ''], 'permission-denied': SHARED },
  'work/source-decide': { busy: WRITING, 'stale-reference': ['This entry changed.', 'Look at it again, then decide.'], 'not-found': ['This source is not in the list any more.', ''], 'permission-denied': SHARED },
  'wallet/stream-withdraw': NOTHING, 'wallet/schedule-claim': NOTHING,
  'upgrade/set-signals': { 'stale-reference': ['The proposals changed.', 'Look at the new list and choose again.'] },
  'wallet/tab-open': { unavailable: ['This account is not an active provider.', 'Choose another one.'] },
  'wallet/tab-top-up': { expired: ['This prepaid balance has ended.', 'Open a new one.'], 'not-found': ['It is settled already.', ''] },
  'wallet/tab-close': { busy: ['The provider can still collect from it.', 'Close it 144 blocks after its end.'], 'not-found': ['It is settled already.', ''] },
};

/** What went wrong and what to do about it. */
export function explain(error) {
  if (!(error instanceof ApiError)) return { title: error.message || 'Something went wrong.', next: '' };
  const { operation, code, message, deadline } = error;
  // A hint of the node can name a command. A person never needs one here.
  const hint = /nacre |--|\.json/.test(error.hint) ? '' : error.hint;
  if (code === 'limit-exceeded' && message === 'The transaction work limit is too low.') return { title: 'The work limit is too low.', next: hint };
  if (halted && code === { conflict: 'unverified', upgrade: 'unsupported' }[halted]) return { title: HALTED[halted][0], next: HALTED[halted][1] };
  const [known, step] = REFUSED[operation]?.[code] ?? [];
  if (known) return { title: known, next: step };
  const next = {
    offline: 'Check that Nacre is running on this computer.',
    unauthenticated: 'Open the dashboard again.',
    'permission-denied': PRIVATE.has(operation) ? 'Only the owner of an account sees this.' : 'This page is not allowed to do that on this node.',
    'missing-data': 'Let the node catch up, then try again.',
    'filing-in-progress': 'Your last request is still being sent. Wait for the next block.',
    'filing-unconfirmed': 'It may have been sent. Look at your activity before you try again.',
    'human-action-required': 'It needs the main key of the account, which this page never holds.',
    'insufficient-funds': 'Lower the amount or add money to this account.',
    'limit-exceeded': /^(wallet|work\/agent|serve)/.test(operation) ? 'A spending limit is used up. The daily limit frees up by itself.' : 'Wait for running tasks to finish.',
    'stale-reference': 'A new block arrived. Load this again.',
    'wrong-branch': 'The chain changed. Load this again.',
    'not-found': 'Check what you typed.',
    unverified: 'The node has not checked this yet. Try again after it catches up.',
  }[code] ?? hint;
  const open = code === 'busy' && (deadline
    ? `Training work is open until block ${count(deadline.last)}. Stopping now would lose it.`
    : 'Training work is still open. Stopping now would lose it.');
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

  /** True when this build runs all of these. A card without them is not there. */
  has(...operations) {
    return operations.every(built);
  }

  /**
   * One card. `why` explains its title. `load` fetches, `render(data, reload)`
   * draws. The card redraws only when its data changed, and never while someone
   * types in it. `live` cards load again with every block.
   */
  panel({ title, why, needs = [], load, render, every, live, tools, wide }) {
    if (!this.has(...needs)) return null;
    const kind = `card${wide ? ' wide' : ''}`;
    const barred = needs.filter(operation => !served(operation));
    if (barred.length) {
      return h('section', { class: kind }, h('header', null, h('h2', null, named(title, why))), h('div', { class: 'card-body' }, empty(named('Not allowed on this page', `Missing in the permissions of this page: ${barred.join(', ')}.`), 'Whoever set up this node left this out.')));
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
    const node = h('section', { class: kind }, h('header', null, h('h2', null, named(title, why)), h('div', { class: 'tools' }, tools)), body);
    node.reload = reload;
    return node;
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
/** On a narrow screen every cell carries the title of its column, and a row wraps instead of scrolling. */
export const table = (head, rows) => h('div', { class: 'scroll' }, h('table', { class: 'rows' },
  h('thead', null, h('tr', null, head.map(cell => h('th', { scope: 'col' }, cell)))),
  h('tbody', null, rows.map(row => h('tr', null, row.map((cell, i) => h('td', { 'data-label': typeof head[i] === 'string' && head[i] ? head[i] : undefined }, cell)))))));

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
  const bar = h('nav', { class: 'seg', 'aria-label': 'Sections' }, items.map(([name, text]) =>
    h('a', { href: `#/${screen}/${name}`, 'aria-current': name === open ? 'page' : undefined }, text)));
  // A very narrow screen shows only some of them.
  requestAnimationFrame(() => bar.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' }));
  return bar;
}

// ---- dialogs and forms

/** `why` explains the title. */
export function dialog({ title, why, body, actions, className = '' }) {
  const node = h('dialog', { class: className, 'aria-label': title },
    h('header', null, h('h2', null, named(title, why)), h('button', { class: 'ib', type: 'button', 'aria-label': 'Close', onclick: () => node.close() }, icon('close', 's'))),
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
export function confirm({ title, why, body, yes, tone = 'warn', run }) {
  const box = dialog({
    title,
    why,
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
 * a value that cannot be changed. A `date` is the end of that day here, with
 * `min` as the first one to choose. A `raw` field keeps spaces at its ends. A
 * `hint` is behind the icon next to the label.
 */
export function form({ fields, submit, yes, network, tone = 'go', extra, chain }) {
  const inputs = {};
  const error = h('p', { class: 'form-error', role: 'alert', hidden: true });
  const rows = [];
  const line = field => {
    if (field.heading) return h('h3', null, field.heading);
    if (field.part) return field.part;
    const key = `f${(serial += 1)}`;
    const shared = { id: key, name: field.name, autocomplete: 'off', spellcheck: 'false' };
    const input = field.options
      ? h('select', { ...shared }, field.options.map(([value, text]) => h('option', { value, selected: value === field.value }, text)))
      : field.kind === 'flag'
        ? h('input', { ...shared, type: 'checkbox', checked: field.value })
        : field.kind === 'long'
          ? h('textarea', { ...shared, rows: 3, placeholder: field.example }, field.value)
          : field.kind === 'file' ? h('input', { ...shared, type: 'file' })
            : field.kind === 'time' ? h('input', { ...shared, type: 'datetime-local' })
              : field.kind === 'date' ? h('input', { ...shared, type: 'date', value: field.value, min: field.min })
            : h('input', { ...shared, type: 'text', inputmode: ['amount', 'number', 'gb'].includes(field.kind) ? 'decimal' : undefined, placeholder: field.example, value: field.value ?? '', readonly: field.fixed });
    inputs[field.name] = input;
    const text = h('label', { for: key }, field.label);
    const name = h('div', { class: 'label' }, text, field.hint && info(field.hint));
    const row = field.kind === 'flag'
      ? h('div', { class: 'field flag' }, input, name)
      : h('div', { class: `field${field.half ? ' half' : ''}` }, name, h('div', { class: 'control' }, input, field.unit && h('span', null, field.unit)));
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
  gb: 'use a positive number of GB with up to 9 decimal places.',
  account: 'this is not a valid address for this network.',
  payee: 'use an address of this network or a registered name.',
  hash: 'use a 64 character ID.',
  date: 'choose a day.',
};

function parse({ kind }, text, network) {
  if (kind === 'amount') return parseAmount(text);
  if (kind === 'number') return digits(text, 20)?.replace(/^0+(?=\d)/, '') ?? null;
  if (kind === 'gb') {
    const match = /^([\d,]+)(?:\.(\d{1,9}))?$/.exec(text);
    const whole = match && digits(match[1], 11);
    if (whole === null) return null;
    const bytes = BigInt(whole + (match[2] ?? '').padEnd(9, '0'));
    return bytes > 0n && bytes < (1n << 64n) ? String(bytes) : null;
  }
  if (kind === 'account') return parseAccount(text, network);
  if (kind === 'payee') return parseAccount(text, network) ?? parseName(text, network);
  if (kind === 'time') return Number.isNaN(Date.parse(text)) ? null : BigInt(Math.floor(Date.parse(text) / 1000));
  if (kind === 'date') return endOfDay(text);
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
  'node/sync': 'Keeping in sync', 'jobs/import': 'Import', 'chat/complete': 'Chat answer', 'compute/benchmark': 'Speed test',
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
export const jobName = job => names.get(job.job_id) ?? JOBS[job.operation] ?? job.operation ?? `Task ${short(job.job_id)}`;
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
    if (scope.ended) throw new Error('You left this screen. It goes on under Tasks.');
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
        body: h('p', { class: 'say' }, run ? 'Everything it started ends with it.' : 'Work done so far is lost.'),
        yes: run ? 'Stop run' : 'Cancel task',
        run: async () => {
          await call(stop, { job_id: job.job_id });
          toast(run ? 'Run stopped' : 'Task cancelled');
          reload();
        },
      }), { small: true, tone: 'ghost' }),
      job.state === 'complete' && job.result && served('jobs/read') && button('View result', () => result(job), { small: true })),
    active(job) && h('div', { class: 'track', role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(share), 'aria-label': jobName(job) }, h('i', { style: { width: `${share}%` } })),
    h('small', null, job.error ? `${explain(new ApiError(jobName(job), { code: job.error, message: words(job.error) })).title}. ${JOB_NEXT[job.error] ?? 'Start it again when the node is ready.'}`
      : run && job.state === 'paused' ? 'The node restarted. Stop this run and start a new one.' : total > 0n ? `${count(job.done)} of ${count(job.total)}, block ${count(job.at.height)}` : `Block ${count(job.at.height)}`));
}

const JOB_NEXT = {
  'limit-exceeded': 'Its limit ran out. Start a new one.',
  expired: 'It ran out of time. Start a new one.',
  cancelled: 'It was cancelled.',
  'missing-data': 'Let the node catch up, then try again.',
  unavailable: 'Check the connection, then try again.',
  unverified: 'Try again after the node catches up.',
  'wrong-branch': 'The chain changed. Start it again.',
  'stale-reference': 'A newer version is in use. Start it again.',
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
        none: empty('Nothing to show', 'It finished with an empty list.'),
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
export const byName = rows => Object.fromEntries(rows.map(row => [row.name, row.value]));

export const metricRow = metric => [words(metric.name.replaceAll('.', ' ')), unitValue(metric.value, metric.unit)];

export function unitValue(value, unit) {
  if (unit === 'boolean') return value === '1' ? 'Yes' : 'No';
  if (unit === 'base-units') return coin(value);
  return `${count(value)} ${unit === 'score' ? 'points' : unit.replaceAll('-', ' ')}`;
}

const KINDS = {
  'block-pay': 'Block reward', 'producer-cut': 'Improvement share', tips: 'Tips', author: 'Training reward', reporter: 'Report reward',
  'exam-return': 'Question deposit back', 'pending-seal': 'Question deposit held', fee: 'Fee', 'transfer-in': 'Received', 'transfer-out': 'Sent',
  deposit: 'Storage deposit', 'deposit-return': 'Storage deposit back', 'grant-fund': 'Mining stake added', 'grant-lock': 'Mining stake locked',
  'author-lot': 'Training reward, in parts', installment: 'Part of a training reward',
  'grant-release': 'Mining stake unlocked', 'grant-return': 'Mining stake back', 'grant-loss': 'Mining stake lost',
  bounty: 'Open', 'bounty-revealed': 'Test shown', 'tab-open': 'Prepaid to a provider', 'tab-top-up': 'Prepaid to a provider',
  'stream-open': 'Scheduled payment', 'schedule-open': 'Installments',
  'grant-free': 'Mining stake, free now', 'grant-locked': 'Mining stake, locked now',
};
export const kindName = kind => KINDS[kind] ?? words(kind);

export const entryRow = entry => [kindName(entry.kind), coin(entry.amount, entry.asset), id(entry.id)];

/** Only rewards and returns unlock. A fee or a payment has nothing to wait for. */
export function unlock(entry, head) {
  if (entry.kind === 'author-lot') {
    const due = entry.first_installment ?? entry.unlock;
    if (entry.paid === undefined) return due == null ? 'Paid in parts' : `First part at block ${count(due)}`;
    return [
      [coin(entry.paid, entry.asset), ' paid'],
      BigInt(entry.unpaid) > 0n && [', ', coin(entry.unpaid, entry.asset), ' still to come'],
      BigInt(entry.canceled) > 0n && [', ', coin(entry.canceled, entry.asset), ' cancelled'],
    ];
  }
  if (entry.kind === 'installment') return 'Ready to spend';
  return entry.unlock === null ? '' : BigInt(entry.unlock) <= BigInt(head) ? 'Ready to spend' : `Ready ${until(entry.unlock, head)}`;
}
