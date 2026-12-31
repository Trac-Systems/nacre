// Keys that work for an account within limits: one for each computer that
// trains, and one this page pays with. The page only prepares a request. A
// person approves it outside of the page with one fixed command, so no password
// and no key is ever typed or shown here.

import { built, call, learn, propose, served } from '/api.js';
import { coin, info, limits } from '/charts.js';
import { fill, h } from '/dom.js';
import { save } from '/files.js';
import { address, amount, big, count, date, dayOf, money, parseAccount, until } from '/format.js';
import { derive } from '/hash.js';
import { base64, unbase64 } from '/nbe.js';
import { learnAccounts, node } from '/state.js';
import { runs } from '/training.js';
import { button, confirm, copy, copyBox, dialog, empty, facts, failed, finding, form, kv, lead, notice, pill, stats, toast } from '/ui.js';

const MACHINES = 'wallet/training-machines';
const REQUEST = 'wallet/training-request';
const JOIN = 'wallet/training-join';
const CANCEL = 'wallet/training-cancel';

/** The only commands this page ever shows. Nothing but a checked ID goes into one. */
const COMMANDS = {
  approve: id => `nacre wallet approve-request --id ${id}`,
  join: id => `nacre wallet join-request --id ${id}`,
  access: () => 'nacre wallet training-access',
};
const ID = /^[0-9a-f]{64}$/;

/** The most a join file can hold, and the most computers in one request. */
const FILE_BYTES = 16384;
const MOST = 16;
const DAY = 86400000;

/** Whether this build has these requests, and whether this page may make them. */
const known = () => built(MACHINES) && built(REQUEST);
const allowed = () => [MACHINES, REQUEST, CANCEL].every(served);
/** Whether the wallet of an account is on this computer. Only there can a person approve something for it. */
const here = account => node.own.has(account);
/** Whether this page can ask for a key to pay with. */
export const canSetUp = account => known() && here(account);

/** Every key of an account with its state, and what a new one should allow. */
export async function machines(account) {
  const { next_cursor: more, ...found } = await call(MACHINES, { account, limit: 100 });
  for (let cursor = more; cursor;) {
    const page = await call(MACHINES, { account, limit: 100, cursor });
    found.items.push(...page.items);
    cursor = page.next_cursor;
  }
  return found;
}
/** The same for a card that can do without it. */
export const machinesIfAllowed = async account => (known() && allowed() ? (await machines(account).catch(() => null))?.items ?? [] : []);

// ---- requests that wait for a person

/** Requests of this browser tab, so that one can be opened again. The node forgets them with the session. */
const KEPT = 'nacre-key-requests';
const requests = () => JSON.parse(sessionStorage.getItem(KEPT) ?? '[]').filter(item => ID.test(item.id) && item.expires > Date.now() - DAY);
function remember(request) {
  sessionStorage.setItem(KEPT, JSON.stringify([request, ...requests().filter(item => item.id !== request.id)].slice(0, 20)));
}

/** Requests of an account that still wait for a person. The node lists a key only once somebody approved it. */
export const openRequests = (account, items) => requests().filter(item => item.account === account && item.expires > Date.now() && phaseOf(item, about(item, items)) === 'waiting' && !items.some(({ id }) => id === item.id));

/** Save a request on the node. The click on the form is the answer to its one question, because nothing is signed yet. */
async function prepare({ account, items, ...rest }) {
  // The form can be open for a while, and the node takes only a request about its newest block.
  const { at, items: before } = await machines(account);
  const { approve } = await propose(REQUEST, { at, account, items });
  const { id, expires_ms: expires } = await approve();
  if (!ID.test(id)) throw new Error('The node answered with something else. Update Nacre and try again.');
  const request = { id, account, expires: Number(expires), before: before.map(item => item.fingerprint), ...rest };
  remember(request);
  return request;
}

/** Take a request back that nobody approved. */
async function cancel(id) {
  const { approve } = await propose(CANCEL, { id });
  await approve();
  sessionStorage.setItem(KEPT, JSON.stringify(requests().filter(item => item.id !== id)));
  toast('Request cancelled');
}

// ---- the one command

/** What to do outside of the page, in order, with the command to copy in the first step. */
const steps = (command, ...rest) => h('ol', { class: 'dots steps' },
  h('li', null, 'Open the terminal on this computer and paste this command.', copyBox(command, 'Command')), rest.map(text => h('li', null, text)));
const WORDS = () => notice('Never type your recovery words', 'This does not need them. Stop if anything asks for them.');
const copyCommand = command => button('Copy command', () => copy(command, 'Command'), { tone: 'go', glyph: 'copy' });

/** Set once this page got more permissions. The cards from before that still show what was missing. */
let widened = false;
const redraw = () => dispatchEvent(new HashChangeEvent('hashchange'));

/** The permissions of this computer come first. One command shows the list and asks once. */
function access(missing, again, tried = false) {
  const command = COMMANDS.access();
  const box = dialog({
    title: 'One step first',
    why: missing.length ? `Missing here: ${missing.join(', ')}.` : 'This page may not prepare keys yet.',
    body: [
      tried && notice('Something is still missing', 'Run the command and answer yes, then check again.'),
      h('p', { class: 'say' }, 'Nacre needs your permission for this on this computer.'),
      steps(command, 'Check the list it shows.', 'Type yes once, then come back here.'),
    ],
    actions: [button('Check again', async () => {
      if (await learn()) { widened = true; redraw(); }
      box.close();
      await again?.();
    }), copyCommand(command)],
  });
}

/** What the approval of any key needs on this computer, besides what this page asks for by itself. */
const WALLET = ['cli', 'training-access', 'chain/block', 'chain/tx'];
const PAGE = [MACHINES, REQUEST, CANCEL, 'wallet/send', 'wallet/session-status', 'wallet/session-keys', 'wallet/balance', 'jobs/read'];
/** What keeps a request from being approved. The training program has more needs, and only a key of this computer waits for those. It can be set up later. */
const blocks = (missing, trains) => missing.filter(name => (trains ? name !== 'service-setup' : WALLET.includes(name) || (PAGE.includes(name) && !served(name))));

/** Continue with what the node says about an account, or show what is missing first. */
async function ready(account, go, trains = false, tried = false) {
  const again = () => ready(account, go, trains, true);
  if (!allowed()) { access([], again, tried); return; }
  const found = await machines(account);
  const missing = blocks(found.prerequisites, trains);
  if (missing.length) access(missing, again, tried);
  else await go(found);
}

// ---- where a request stands

/** An approved key that no block has. */
const unlisted = item => item.state === 'incomplete' && /No matching live key/.test(item.blocker ?? '');
const LIVE = ['active', 'limit-reached', 'expiring'];
const STUCK = ['incomplete', 'displaced', 'expired', 'revoked'];

/** The keys a request is about. Before a person approves it there is none, or one that waits. */
function about({ id, kind, target, codes = [], before }, items) {
  if (target) return items.filter(item => item.fingerprint === target);
  // Once a key is on the chain, its row may not name the request any more. It is the one that was not there before.
  const added = item => item.state !== 'waiting' && !before.includes(item.fingerprint)
    && (kind === 'payments' ? item.kind === 'payments' : item.kind === 'training' && item.local === (kind !== 'import'));
  return items.filter(item => item.id === id || codes.includes(item.comparison) || added(item));
}

function phaseOf({ target }, rows) {
  const states = rows.map(row => row.state);
  if (target) return !rows.length || states.every(state => state === 'revoked') ? 'active' : states.includes('revoking') ? 'queued' : 'waiting';
  if (states.every(state => state === 'waiting')) return 'waiting';
  if (states.some(state => STUCK.includes(state))) return 'stuck';
  return states.every(state => LIVE.includes(state)) ? 'active' : 'queued';
}

async function stand(request) {
  const rows = about(request, (await machines(request.account)).items);
  const phase = phaseOf(request, rows);
  const late = Date.now() > request.expires;
  // The computer that joins sees an approval only on the chain. Until then the node calls it unfinished.
  if (late && request.kind === 'join' && rows.length && rows.every(unlisted)) return { phase: 'waiting', rows: [], code: null, over: true, training: null };
  return {
    phase, rows: rows.map(({ label, state, blocker }) => ({ label, state, blocker })),
    code: request.code ?? (request.kind === 'join' ? rows.find(row => row.comparison)?.comparison : null) ?? null,
    over: phase === 'waiting' && late,
    training: phase === 'active' && ['local', 'join'].includes(request.kind) ? await runs() : null,
  };
}

const MARK = { done: ['Done', 'ok'], now: ['Now', 'warn'], next: ['Next', 'off'], stuck: ['Stopped', 'bad'] };
const stage = ([name, state, note]) => h('div', { class: 'line' }, h('div', null, name, note && h('small', null, note)), pill(...MARK[state]));

/** The way from an approval to a computer that trains, or to a page that pays. */
function stages({ kind }, { phase, training }) {
  const [queued, active] = { waiting: ['next', 'next'], queued: ['now', 'next'], stuck: ['stuck', 'next'], active: ['done', 'done'] }[phase];
  return h('div', { class: 'job-list' }, [
    ['Queued', queued, phase === 'queued' && 'Approved. The next block takes it.'],
    [kind === 'revoke' ? 'Key ended' : 'Key active', active],
    ['local', 'join'].includes(kind) && ['Training', training?.on ? 'done' : phase === 'active' ? 'now' : 'next', phase === 'active' && !training?.on && training?.text],
    kind === 'payments' && ['Payments from this page', phase === 'active' ? 'done' : 'next'],
  ].filter(Boolean).map(stage));
}

const TITLES = { local: 'Approve this computer', join: 'Join with this computer', import: 'Approve the other computers', payments: 'Approve payments from this page', revoke: 'Approve the end of this key' };
const CHECKS = {
  import: ['Compare each code with the one in the terminal of that computer. Stop if one is different.', 'Check the terms, then type yes once.'],
  revoke: ['Check which key ends, then type yes once.'],
};
const DONE = { local: 'This computer has its key', join: 'This computer has its key', import: 'The other computers have their keys', payments: 'You can pay from this page now', revoke: 'The key has ended' };

/** What a request asks for, as the terminal has to repeat it. */
const terms = ({ kind, account, limit, end, recipients, name }) => facts(
  kv('Account', h('code', { class: 'full' }, address(account, node.network))),
  name && kv(kind === 'revoke' ? 'Key' : 'Computer', name),
  limit && kv('Daily limit', money(limit)),
  end && kv('Ends', date(end)),
  recipients !== undefined && kv('Can pay', recipients === null ? 'Anyone' : recipients.map(who => h('code', { class: 'full' }, address(who, node.network)))));

/** The comparison code of a computer: the start of the digest of its whole join file, in five groups. */
const spaced = code => code.slice(0, 20).match(/.{4}/g).join(' ');
const largeCode = code => h('div', { class: 'host' }, h('div', { class: 'label' }, 'Code of this computer'), h('p', { class: 'sum code' }, spaced(code)));

/** The command of a request, then what becomes of it. It can be closed and opened again. */
function follow(request, done) {
  const { kind, id } = request;
  const joining = kind === 'join';
  const command = COMMANDS[joining ? 'join' : 'approve'](id);
  const host = h('div', { class: 'host wide', 'aria-live': 'polite' });
  const box = dialog({ title: TITLES[kind], body: host, actions: [h('span')] });
  const foot = box.querySelector('footer');
  const time = h('small', { class: 'time' });
  const close = (text = 'Close', tone = 'sec') => button(text, () => box.close(), { tone });
  const back = button('Cancel request', async () => { await cancel(id); box.close(); }, { tone: 'ghost' });
  const keepFile = button('Save join file', async () => {
    const { approve } = await propose(JOIN, { id });
    const { file, fingerprint } = await approve();
    save(unbase64(file), `nacre-join-${request.name.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-').replaceAll(/^-|-$/g, '') || 'computer'}.bin`);
    request.code = fingerprint;
    remember(request);
    toast('Join file saved', 'ok');
    await look();
  }, { tone: 'go', glyph: 'receive' });

  const draw = now => {
    const { phase, code, over, rows, training } = now;
    // Nobody can approve it any more. An approval just before the end can still show up, for a join only with a block.
    if (over) {
      fill(host, empty('The time for this request is over', joining ? 'If you approved it on the other computer, it shows up here with the next block.' : 'No approval came in time. Prepare a new one.'));
      fill(foot, close());
      return;
    }
    const waits = phase === 'waiting';
    const blocker = rows.map(row => row.blocker).find(Boolean);
    fill(host,
      phase === 'active' && finding(true, DONE[kind]),
      phase === 'stuck' && notice('It did not work', plain(blocker) ?? 'Close this and prepare it again.', 'bad'),
      joining && code && phase !== 'active' && largeCode(code),
      waits && (!joining ? steps(command, 'Wait for the password prompt. It can take 30 seconds.', 'Enter your wallet password, and your passphrase if it asks for one.', ...CHECKS[kind] ?? ['Check the terms, then type yes once.'])
        : !code ? steps(command, 'It makes a key for this computer and shows a code. It needs no password.', 'Come back here and save the join file.')
          : h('ol', { class: 'dots steps' }, ['Save the join file and take it to the computer with your wallet.', 'There, open Wallet, then Security, and choose Add another computer.', 'Compare this code with the ones in both terminals before you type yes there.'].map(text => h('li', null, text)))),
      waits && !joining && WORDS(),
      waits && terms(request),
      kind === 'import' && rows.length > 0 && !waits && h('div', { class: 'job-list' }, rows.map(row => h('div', { class: 'line' }, h('div', null, row.label ?? 'Another computer'), pill(...STATES[row.state])))),
      stages(request, now));
    fill(foot,
      waits && time, (waits || (joining && phase === 'queued')) && back,
      waits && !joining && copyCommand(command),
      waits && joining && !code && copyCommand(command),
      waits && joining && keepFile,
      !waits && (phase === 'active' && training && !training.on ? h('a', { class: 'btn go', href: '#/training', onclick: () => box.close() }, 'Open training') : close(phase === 'active' ? 'Done' : 'Close', phase === 'active' ? 'go' : 'sec')));
  };

  let shown;
  let asking = false;
  let stuck = null;
  const look = async () => {
    if (asking || !box.isConnected) return;
    asking = true;
    try {
      const now = await stand(request);
      // A new key reads as unfinished for a moment, while this computer puts it in place.
      stuck = now.phase === 'stuck' ? stuck ?? Date.now() : null;
      if (stuck !== null && Date.now() - stuck < 10000) now.phase = 'queued';
      const next = JSON.stringify(now);
      if (next !== shown) draw(now);
      shown = next;
      // The next step can still take days, so the dialog only says so once.
      if (now.phase === 'active' && (now.training === null || now.training.on)) clearInterval(timer);
    } catch {
      // The steps stay where they are. The next look asks again.
    } finally {
      asking = false;
    }
  };
  const tick = () => {
    const seconds = Math.max(0, Math.ceil((request.expires - Date.now()) / 1000));
    time.textContent = `Ends in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
  };
  const clock = setInterval(tick, 1000);
  const timer = setInterval(look, 2500);
  tick();
  // The steps are there at once. The node adds what it knows.
  draw({ phase: 'waiting', code: request.code ?? null, over: false, rows: [], training: null });
  look();
  box.addEventListener('close', () => { clearInterval(clock); clearInterval(timer); done?.(request.account); if (widened) redraw(); });
}

// ---- forms

const MONTH = 30 * DAY;
const checked = 'Compare it with the address you know. Everything here is about this account.';
const addressOf = account => h('div', { class: 'field' }, h('div', { class: 'label' }, 'Address ', info(checked)), h('code', { class: 'address' }, address(account, node.network)));

/** Which account a form is about. A person with several picks one, and the form is drawn again for it. */
function accountField(account, change) {
  const own = [...node.own];
  if (own.length < 2 || !here(account) || !change) return null;
  const select = h('select', { id: 'key-account', name: 'account', onchange: event => change(event.target.value).catch(failed) }, own.map(([value, label]) => h('option', { value, selected: value === account }, label || `${address(value, node.network).slice(0, 14)}…`)));
  return h('div', { class: 'field' }, h('div', { class: 'label' }, h('label', { for: 'key-account' }, 'Account')), h('div', { class: 'control' }, select));
}

/** The new form has a new list of accounts. The keyboard stays on it. */
const refocus = host => host.querySelector('#key-account')?.focus();

const LIMIT = 'Everything this key locks or pays within about a day counts. Money that comes back does not free the limit up.';

/** How much a limit is good for, while a person types it. */
function worth(inputs, each) {
  const out = h('p', { class: 'wait', 'aria-live': 'polite' });
  const show = () => {
    const text = /^([\d,]+)(?:\.(\d{1,8}))?$/.exec(inputs().limit.value.trim());
    const units = text && big(text[1].replaceAll(',', '')) * 100000000n + big((text[2] ?? '').padEnd(8, '0'));
    const times = units && each > 0n ? units / each : null;
    out.textContent = times === null ? '' : times === 0n ? `Too low. One improvement needs ${money(each)}.` : `Enough for ${count(times)} ${times === 1n ? 'improvement' : 'improvements'} a day.`;
  };
  queueMicrotask(() => { inputs().limit.addEventListener('input', show); show(); });
  return out;
}

const endField = (value, least, why) => ({ name: 'end', label: 'Ends on', kind: 'date', half: true, value: dayOf(value), min: dayOf(least), hint: why });
function readEnd(end, least, why = '') {
  if (end < BigInt(least)) throw new Error(`Ends on: choose ${new Date(Number(least)).toLocaleDateString([], { dateStyle: 'medium' })} or later.${why}`);
  return String(end);
}

/** The key of this computer: how much it may lock in a day and until when. */
function keyForm({ account, found, kind, old = null, change, done, box }) {
  const { pledge, registration_fee: fee, spendable, suggested_limit: limit, suggested_end_ms: end, minimum_end_ms: least } = found;
  const each = big(pledge) + big(fee);
  const elsewhere = kind === 'join';
  const plan = form({
    network: node.network,
    chain: true,
    fields: [
      { part: accountField(account, change) }, { part: addressOf(account) },
      { name: 'label', label: 'Name of this computer', value: old?.label ?? found.machine ?? '', example: 'Studio', hint: 'You see it in the list of your training machines.' },
      { name: 'limit', label: 'Daily limit', kind: 'amount', unit: 'NACRE', half: true, value: amount(old?.limit ?? limit), hint: LIMIT },
      endField(end, least, 'The key stops working around this day. You can renew it before.'),
      { part: worth(() => plan.inputs, each) },
    ].filter(field => field.part !== null),
    extra: [
      facts(
        kv('Locked each time', money(pledge), undefined, 'Each improvement locks this much. It comes back later. You can lose it if someone proves a fault in your improvement.'),
        big(fee) > 0n && kv('Fee for each', money(fee), undefined, 'An estimate. It does not come back.'),
        !elsewhere && kv('Ready to spend', coin(spendable))),
      notice('What this key can do', 'It can lock money, send in improvements and publish them. It cannot send payments. A proven fault can cost you the locked money.'),
      big(spendable) < each && notice('Not enough money yet', `One improvement needs ${money(each)}. Add money to this account first.`),
    ],
    yes: 'Prepare for review',
    submit: async values => {
      if (new TextEncoder().encode(values.label).length > 128) throw new Error('Name of this computer: use a shorter one.');
      const item = { kind, label: values.label, limit: String(values.limit), end_ms: readEnd(values.end, least, ' An attempt that starts now needs that long.'), ...(old && { replace: old.fingerprint }) };
      if (values.limit === 0n) throw new Error('Daily limit: use more than zero.');
      const request = await prepare({ account, items: [item], kind, name: values.label, limit: item.limit, end: item.end_ms });
      box().close();
      follow(request, done);
    },
  });
  return plan;
}

/** The name the training program gives this computer. */
const machineName = () => (served('work/training-status') ? call('work/training-status').then(({ loop }) => loop?.machine ?? null, () => null) : null);

async function openKeyForm({ account, kind, old, done }) {
  await ready(account, async found => {
    const machine = old ? null : await machineName();
    const host = h('div');
    let box = null;
    const show = (who, what) => fill(host, keyForm({ account: who, found: { ...what, machine }, kind, old, done, box: () => box, change: old ? null : async next => { show(next, await machines(next)); refocus(host); } }));
    show(account, found);
    box = dialog({
      title: old ? 'Renew this key' : 'Train with this machine',
      why: old ? 'This computer gets a new key and the old one ends. Training can pause for a few blocks in between.' : 'This computer gets a key of its own. It works only within the limit and only until the end.',
      body: [host, !old && kind === 'local' && h('div', { class: 'row' }, button('My wallet is on another computer', () => { box.close(); elsewhere(done); }, { small: true, tone: 'ghost' }))],
    });
  }, true);
}

/** Without the wallet here, a person names the account by its address. */
function elsewhere(done, account = null) {
  const box = dialog({
    title: 'My wallet is on another computer',
    why: 'This computer makes its own key. You take a small file to the computer with your wallet and approve it there. Your wallet stays where it is.',
    body: form({
      network: node.network,
      fields: [
        { name: 'account', label: 'Address of your account', kind: 'account', value: account ? address(account, node.network) : '', example: 'Address', hint: 'Copy it on the computer with your wallet. Open Wallet there and choose Receive.' },
        served('wallet/watch-add') && { name: 'watch', label: 'Show this account in the wallet here', kind: 'flag', value: true, hint: 'You find the key of this computer there again. Nobody can spend from the account here.' },
      ],
      yes: 'Next',
      submit: async ({ account: who, watch }) => {
        await openKeyForm({ account: who, kind: 'join', done });
        box.close();
        if (!watch || node.own.has(who) || node.watched.has(who)) return;
        await call('wallet/watch-add', { account: who, label: 'Training account' });
        await learnAccounts();
      },
    }),
  });
}

/** The way in from Training and from the wallet. */
export async function trainHere({ account = node.payout, done } = {}) {
  if (!allowed()) { access([], () => trainHere({ account, done })); return; }
  const own = here(account) ? account : [...node.own.keys()][0];
  if (own) await openKeyForm({ account: own, kind: 'local', done });
  else elsewhere(done, account);
}

/** The files of other computers. Each has a code that its own terminal shows too. */
function addComputers(account, done) {
  const files = new Map();
  const list = h('div', { class: 'job-list' });
  const input = h('input', { type: 'file', id: 'join-files', multiple: true, onchange: () => add([...input.files]).catch(failed) });
  const show = () => fill(list, [...files].map(([code, { name }]) => h('div', { class: 'line' },
    h('div', null, h('b', { class: 'code' }, spaced(code)), h('small', null, name)), button('Remove', () => { files.delete(code); show(); }, { small: true, tone: 'ghost' }))));
  const add = async chosen => {
    for (const file of chosen) {
      if (!file.size || file.size > FILE_BYTES) throw new Error(`${file.name}: this is not a join file.`);
      const bytes = new Uint8Array(await file.arrayBuffer());
      files.set(codeOf(bytes), { name: file.name, bytes });
    }
    input.value = '';
    if (files.size > MOST) throw new Error(`Use at most ${MOST} files at once.`);
    show();
  };
  const place = h('div', { class: 'field', ondragover: event => event.preventDefault(), ondrop: event => { event.preventDefault(); add([...event.dataTransfer.files]).catch(failed); } },
    h('div', { class: 'label' }, h('label', { for: 'join-files' }, 'Join files'), info('Each other computer saved one. Drop them here or choose them.')), h('div', { class: 'control drop' }, input));
  ready(account, () => {
    const box = dialog({
      title: 'Add another computer',
      why: 'Do this on the computer with your wallet. One approval can cover several computers.',
      body: form({
        chain: true,
        fields: [{ part: addressOf(account) }, { part: place }],
        extra: list,
        yes: 'Prepare for review',
        submit: async () => {
          if (!files.size) throw new Error('Choose at least one join file.');
          const request = await prepare({ account, items: [...files.values()].map(({ bytes }) => ({ kind: 'import', file: base64(bytes) })), kind: 'import', codes: [...files.keys()] });
          box.close();
          follow(request, done);
        },
      }),
    });
  }).catch(failed);
}
/** The same digest both terminals show. */
export const codeOf = bytes => derive('nacre/local/training-join/v1', bytes);

/** Accounts as a person pastes them, one in each line. */
function readAccounts(text) {
  const rows = text.split(/[\s,]+/).filter(Boolean);
  const found = rows.map((row, i) => {
    const account = parseAccount(row, node.network);
    if (!account) throw new Error(`Accounts: number ${i + 1} is not a valid address for this network.`);
    return account;
  });
  if (new Set(found).size !== found.length) throw new Error('Accounts: one address is in the list twice.');
  if (found.length > 64) throw new Error('Accounts: use at most 64.');
  return found;
}

/** A key this page pays with. Every payment is still confirmed on the page. */
export async function setUpPayments({ account, old = null, done } = {}) {
  const from = here(account) ? account : [...node.own.keys()][0];
  if (!from) throw new Error('Open this page on the computer with your wallet.');
  await ready(from, found => {
    const host = h('div');
    let box = null;
    const show = (who, { spendable }) => {
      const plan = form({
        network: node.network,
        chain: true,
        fields: [
          { part: account || old ? null : accountField(who, async next => { show(next, await machines(next)); refocus(host); }) }, { part: addressOf(who) },
          { name: 'limit', label: 'Daily limit', kind: 'amount', unit: 'NACRE', half: true, value: old ? amount(old.limit) : '', example: '10', hint: 'The most this page can pay within about a day, fees included.' },
          endField(Date.now() + MONTH, Date.now() + DAY, 'Payments from this page stop around this day. You can renew the key before.'),
          { name: 'reach', label: 'Can pay', options: [['any', 'Anyone'], ['list', 'Only accounts I choose']], value: old?.recipients ? 'list' : 'any' },
          { name: 'accounts', label: 'Accounts', kind: 'long', value: old?.recipients?.map(who => address(who, node.network)).join('\n') ?? '', example: 'One address in each line', when: inputs => inputs.reach.value === 'list' && 'Accounts' },
        ].filter(field => field.part !== null),
        extra: [facts(kv('Ready to spend', coin(spendable))), big(spendable) === 0n && notice('This account is empty', 'Add money to it first. A key costs a small deposit.'), notice('What this key can do', 'This page can send payments up to the daily limit. You still confirm every payment here.')],
        yes: 'Prepare for review',
        submit: async values => {
          if (values.limit === 0n) throw new Error('Daily limit: use more than zero.');
          const recipients = values.reach === 'any' ? null : readAccounts(values.accounts);
          const item = { kind: 'payments', label: old?.label ?? 'This page', limit: String(values.limit), end_ms: readEnd(values.end, Date.now() + DAY), recipients, ...(old && { replace: old.fingerprint }) };
          const request = await prepare({ account: who, items: [item], kind: 'payments', limit: item.limit, end: item.end_ms, recipients });
          box.close();
          follow(request, done);
        },
      });
      fill(host, plan);
    };
    show(from, found);
    box = dialog({ title: old ? 'Renew payments from this page' : 'Set up payments from this page', why: 'This page gets a key of its own to pay with. Your main key stays in your wallet.', body: host });
  });
}

/** End a key for good. The computer that uses it does not have to be there. */
export function revoke(account, item, done) {
  const trains = item.kind === 'training';
  const over = item.state === 'expired';
  return ready(account, () => { confirm({
    title: over ? 'Remove this key?' : !trains ? 'Revoke this key?' : item.local ? 'Revoke the key of this computer?' : `Revoke the key of ${item.label ?? 'another computer'}?`,
    body: [
      facts(kv(trains ? 'Computer' : 'Key', item.label ?? 'Without a name'), kv('Daily limit', money(item.limit))),
      !over && notice('It cannot be undone', trains ? 'An improvement that is under way with this key can be lost.' : item.kind === 'payments' && item.local ? 'This page cannot pay any more until you set it up again.' : 'Whatever uses this key cannot pay with it any more.'),
    ],
    yes: 'Prepare for review', tone: over ? 'go' : 'warn',
    run: async () => {
      const request = await prepare({ account, items: [{ kind: 'revoke', fingerprint: item.fingerprint }], kind: 'revoke', target: item.fingerprint, name: item.label });
      follow(request, done);
    },
  }); });
}

// ---- the list

export const STATES = {
  waiting: ['Waiting for you', 'warn', 'It still needs your approval.'],
  queued: ['Queued', 'warn', 'It waits for the next block.'],
  active: ['Active', 'ok'],
  'limit-reached': ['Limit reached', 'warn', 'It goes on by itself within a day.'],
  expiring: ['Ends soon', 'warn', 'Renew it now so that no attempt is lost.'],
  expired: ['Ended', 'off', 'It does nothing any more. Remove it to get its deposit back.'],
  revoking: ['Being revoked', 'warn', 'It ends with the next block.'],
  revoked: ['Revoked', 'off'],
  displaced: ['Undone', 'warn', 'The newest blocks changed and took this key out.'],
  incomplete: ['Not finished', 'bad', 'It cannot be used. Revoke it and start again.'],
};
/** What the node says about a key, word by word, and the same for a person. */
const SAYS = [
  [/No matching live key/, 'No block took it. Prepare a new one.'],
  [/Local installation is disabled/, 'This computer cannot use it yet. If that stays so, revoke it.'],
  [/Multiple entries use this/, 'It is there twice. Revoke it and start again.'],
  [/computer is filing/, 'Another computer sends something in right now. This one waits.'],
];
const stateOf = item => STATES[item.state] ?? ['Not known', 'off'];

/** A sentence of the node, unless it is about commands, files or numbers a person has no use for. */
const plain = text => SAYS.find(([pattern]) => pattern.test(text ?? ''))?.[1] ?? (text && !/nacre |--|\.json|\/|[0-9a-f]{16}/.test(text) ? text : null);

/** What is left of a limit today, on the chain and under the limits of this computer. */
function use(item) {
  const [limit, used, left, local] = [big(item.limit), big(item.used), big(item.remaining), item.local_remaining === null ? null : big(item.local_remaining)];
  return [
    limits({ label: 'Used today', show: units => coin(units), rows: [{ name: 'Used today', used, limit }] }),
    local !== null && local < left && facts(kv('Left until it ends', coin(local), undefined, 'This computer also has a limit for the whole time of the key. It does not come back.')),
  ];
}

/** One key: what it used today, when it ends and what a person can do about it. */
export function machineRow(account, item, head, reload) {
  const [text, tone, usual] = stateOf(item);
  // Only the computer that has a key can make the next one.
  const next = item.state === 'expiring' && !item.local ? 'Renew it on that computer, so that no attempt is lost.'
    : item.state === 'limit-reached' && item.local_remaining === '0' ? 'Its limit until the end is used up. Renew it.' : usual;
  const mine = here(account);
  const request = item.id && requests().find(({ id }) => id === item.id);
  const live = LIVE.includes(item.state);
  const pays = item.kind === 'payments';
  const renew = () => (pays ? setUpPayments({ account, old: item, done: reload }) : openKeyForm({ account, kind: mine ? 'local' : 'join', old: item, done: reload }));
  return h('div', { class: 'host key-row' },
    h('div', { class: 'line' },
      h('div', null, h('b', null, item.label ?? (pays ? 'Payments' : 'Without a name')), h('small', null, pays ? 'For payments from this page' : item.local ? 'This computer' : 'Another computer')), pill(text, tone)),
    live && use(item),
    facts(
      item.state !== 'waiting' && kv(item.state === 'expired' ? 'Ended' : 'Ends', date(item.end_ms), until(item.expiry, head), 'An estimate. The network counts blocks, about 144 a day.'),
      pays && kv('Can pay', item.recipients === null ? 'Anyone' : `${count(item.recipients.length)} chosen ${item.recipients.length === 1 ? 'account' : 'accounts'}`)),
    (plain(item.blocker) ?? next) && h('p', { class: 'wait' }, plain(item.blocker) ?? next),
    h('div', { class: 'row' },
      request && item.state === 'waiting' && button('Continue', () => follow(request, reload), { small: true, tone: 'go' }),
      item.id && ['waiting', ...mine ? [] : ['queued']].includes(item.state) && button('Cancel request', async () => { await cancel(item.id); reload(); }, { small: true, tone: 'ghost' }),
      (item.local || pays) && (live || item.state === 'expired') && button('Renew', renew, { small: true, tone: item.state === 'expiring' ? 'go' : 'sec', chain: true }),
      unlisted(item) && item.id && button('Remove', async () => { await cancel(item.id); reload(); }, { small: true, tone: 'ghost' }),
      mine && !unlisted(item) && (live || ['expired', 'incomplete'].includes(item.state)) && button(item.state === 'expired' ? 'Remove' : 'Revoke', () => revoke(account, item, reload), { small: true, tone: 'ghost', chain: true })));
}

const WAITING_FOR = { local: 'This computer', join: 'This computer', import: 'Other computers', payments: 'For payments from this page', revoke: 'A key that ends' };
/** A request of this browser tab that nobody approved yet. */
export const requestRow = (request, reload) => h('div', { class: 'host key-row' },
  h('div', { class: 'line' }, h('div', null, h('b', null, request.name ?? (request.kind === 'payments' ? 'Payments' : 'Join files')), h('small', null, WAITING_FOR[request.kind])), pill(...STATES.waiting.slice(0, 2))),
  h('div', { class: 'row' },
    button('Continue', () => follow(request, reload), { small: true, tone: 'go' }),
    button('Cancel request', async () => { await cancel(request.id); reload(); }, { small: true, tone: 'ghost' })));

/** A row nobody can use any more goes to the end. */
const gone = item => ['expired', 'revoked', 'displaced'].includes(item.state);
const sorted = items => [...items.filter(item => !gone(item)), ...items.filter(gone)];

/** A page that was approved before these requests existed lacks them. The way to them is one step, not a dead end. */
const locked = () => empty('This page needs your permission first', 'It takes one step on this computer.', button('Show how', () => access([]), { small: true }));

/** Every computer that may train for an account. */
export function machineCard(scope, item) {
  if (!known()) return null;
  const { account } = item;
  const mine = here(account);
  const card = scope.panel({
    title: 'Training machines',
    why: 'Computers that may send in improvements for this account. Each has a key of its own with a daily limit and an end. None of them can send payments.',
    wide: true,
    live: true,
    every: 15,
    load: async () => {
      if (!allowed()) return { locked: true };
      const found = await machines(account);
      return { ...found, open: openRequests(account, found.items).filter(({ kind }) => kind !== 'payments') };
    },
    render: (found, reload) => {
      if (found.locked) return locked();
      const rows = sorted(found.items.filter(row => row.kind === 'training'));
      const { at, open, combined_limit: together, pending_exposure: pending } = found;
      return [
        rows.length > 1 && stats(
          lead(coin(together), 'A day, all together', undefined, 'The limits of all computers added up. They use the same money.'),
          big(pending) > 0n && lead(coin(pending), 'Not active yet', undefined, 'The daily limits of keys that wait for you or for a block.')),
        open.map(request => requestRow(request, reload)),
        rows.length || open.length ? rows.map(row => machineRow(account, row, at.height, reload)) : empty('No computer trains for this account yet', 'You approve each one once.'),
        h('div', { class: 'row' },
          !rows.some(row => row.local && LIVE.includes(row.state)) && button('Train with this machine', () => trainHere({ account, done: reload }), { small: true, tone: rows.length ? 'sec' : 'go', glyph: 'train', chain: true }),
          mine && button('Add another computer', () => addComputers(account, reload), { small: true, glyph: 'plus', chain: true })),
      ];
    },
  });
  return card;
}

/** The key of this computer, for the training screens: its card, how many keys there are and whether one works. Null when there is nothing to say. */
export async function thisComputer(scope) {
  if (!known()) return null;
  if (!allowed()) return { card: scope.panel({ title: 'Key of this computer', wide: true, render: locked }), rows: 0, live: false };
  const read = async account => {
    const { items, at } = await machines(account);
    return { rows: sorted(items.filter(item => item.local && item.kind === 'training' && item.state !== 'revoked')), open: openRequests(account, items).filter(({ kind }) => ['local', 'join'].includes(kind)), height: at.height };
  };
  // The account of these screens first. A computer without the wallet can train for one it only watches, or does not even list.
  const accounts = [...new Set([node.payout, ...requests().map(item => item.account), ...node.own.keys(), ...node.watched.keys()].filter(Boolean))].slice(0, 8);
  const all = await Promise.all(accounts.map(who => read(who).catch(() => null)));
  const place = all.findIndex(found => found?.rows.length || found?.open.length);
  const account = accounts[place < 0 ? all.findIndex(Boolean) : place];
  if (!account) return null;
  const { rows: keys, open: asked } = all[accounts.indexOf(account)];
  const card = scope.panel({
    title: 'Key of this computer',
    tools: here(account) && h('a', { class: 'btn ghost small', href: '#/wallet/security' }, 'All training machines'),
    why: 'With it this computer can lock money and send in improvements by itself. It cannot send payments.',
    wide: true,
    live: true,
    every: 15,
    load: () => read(account),
    render: ({ rows, open, height }, reload) => [
      open.map(request => requestRow(request, reload)),
      rows.length || open.length ? rows.map(row => machineRow(account, row, height, reload)) : empty('This computer has no key yet', 'It can send in improvements once it has one.', button('Train with this machine', () => trainHere({ done: reload }), { small: true, tone: 'go', glyph: 'train', chain: true })),
    ],
  });
  return { card, rows: keys.length + asked.length, live: keys.some(item => LIVE.includes(item.state)) };
}

/** Whether a person can start from here at all. An older node does not know these requests. */
export const canTrain = () => known();
/** What this computer needs before its training can go on, from the reason the training program gave. */
export const mend = (what, missing, done) => (known() ? button(what === 'key' ? 'Train with this machine' : 'Show how', () => (what === 'key' ? trainHere({ done }) : access(missing, done)), { small: true }) : null);
