import { call, collect, current, onSignedOut, served, start, version } from '/api.js';
import { hideTip } from '/charts.js';
import approvals, { canDecide, requests, waiting } from '/consent.js';
import { h, fill, icon, logo } from '/dom.js';
import { count, words } from '/format.js';
import { compare, learnAccounts, learnNewest, learnPayout, miningSetup, node, standstill, synced, upgrade, warnings } from '/state.js';
import { showTheme } from '/theme.js';
import { Scope, active, halt, jobRow, onJobs, pill, toast } from '/ui.js';
import advanced from '/views/advanced.js';
import blocks from '/views/blocks.js';
import home from '/views/home.js';
import mining from '/views/mining.js';
import settings from '/views/settings.js';
import training from '/views/training.js';
import wallet from '/views/wallet.js';

/** The six places a person goes to: the title, the picture and what draws it. */
const SCREENS = {
  home: ['Home', 'home', home],
  training: ['Training', 'train', training],
  wallet: ['Wallet', 'wallet', wallet],
  blocks: ['Blocks', 'blocks', blocks],
  mining: ['Mining', 'mine', mining],
  settings: ['Settings', 'settings', settings],
};
/** Screens that are opened from another one: the title, where they belong and what draws them. */
const INNER = { advanced: ['Advanced', 'settings', advanced], approvals: ['Approvals', null, approvals] };

showTheme();
const root = document.getElementById('app');
if (window.top !== window.self) document.documentElement.classList.add('framed');

let scope;

/** The poll and a payment about to go out can ask at once. An answer older than the last one is dropped. */
let asked = 0;
let known = 0;

/** Read the status. The poll goes on after a failure, so that is returned and not thrown. */
async function refresh() {
  let moved = false;
  let failure = null;
  const mine = (asked += 1);
  try {
    const status = await call('node/status');
    if (mine < known) return null;
    known = mine;
    const before = standstill();
    moved = node.status !== null && node.status.head.block_id !== status.head.block_id;
    compare(node.status, status);
    if (node.offline) node.note('The node is answering again', 'ok');
    Object.assign(node, { status, offline: false, error: null });
    node.measure(status);
    halt(standstill());
    await learnNewest();
    // Every control that writes to the chain goes off or on with it.
    if (before !== standstill() && scope) dispatchEvent(new HashChangeEvent('hashchange'));
  } catch (error) {
    failure = error;
    if (error.code === 'offline') {
      if (!node.offline) node.note('The node stopped answering', 'bad');
      node.offline = true;
    } else node.error = error;
  }
  if (!current()) return failure;
  node.tell();
  if (moved) scope?.moved();
  return failure;
}

async function refreshJobs() {
  if (!served('jobs/list')) return;
  try {
    const jobs = await collect('jobs/list', {}, 100);
    const before = new Map(node.jobs.map(job => [job.job_id, job.state]));
    for (const job of jobs) {
      const old = before.get(job.job_id);
      if (old && old !== job.state && !active(job)) node.note(`Task ${words(job.state).toLowerCase()}`, job.state === 'failed' ? 'bad' : 'ok');
    }
    node.jobs = jobs;
    node.tell();
  } catch {
    // The status poll reports an outage. A missing grant leaves the list empty.
  }
}

/** Requests of agents end after two minutes, so every screen says that one waits. */
let pending = [];
async function refreshRequests() {
  if (!canDecide()) return;
  try {
    const now = waiting(await requests());
    const fresh = now.filter(item => !pending.some(({ id }) => id === item.id));
    pending = now;
    if (fresh.length && !location.hash.startsWith('#/approvals')) toast('An agent waits for your approval');
    node.tell();
  } catch {
    // The status poll reports an outage.
  }
}

/** The way to the requests of agents, with how many wait. */
function requestsLink() {
  const number = h('em', { hidden: true });
  const link = h('a', { class: 'btn ghost small', href: '#/approvals', 'aria-label': 'Approvals' }, icon('approvals', 's'), h('span', null, 'Approvals'), number);
  node.listeners.add(() => {
    number.hidden = pending.length === 0;
    number.textContent = pending.length;
    link.setAttribute('aria-label', pending.length ? `Approvals, ${pending.length} waiting` : 'Approvals');
  });
  return link;
}

let ended = false;

function message(title, text) {
  ended = true;
  document.querySelectorAll('dialog').forEach(box => box.remove());
  fill(root, h('main', { class: 'gate' }, logo(), h('h1', null, title), h('p', null, text)));
}

node.look = async () => {
  const failure = await refresh();
  if (failure) throw failure;
};
node.stopped = () => message('Nacre is stopped', 'Start it again on this computer, then open the dashboard.');
const signedOut = () => ended || message('You are signed out', 'Open the dashboard again from Nacre on this computer.');

function chain() {
  const box = h('a', { class: 'chain', href: '#/blocks' });
  node.listeners.add(() => {
    const { status, offline } = node;
    const waits = status && (warnings(status.warning).some(({ calm }) => !calm) || upgrade(status)?.state === 'lacking');
    fill(box, offline ? pill('Not answering', 'bad') : !status ? pill('Loading') : [
      standstill() ? pill('Stopped', 'bad')
        : waits ? pill('Needs attention', 'warn') : pill(...synced(status)),
      h('span', null, `Block ${count(status.head.height)}`),
    ]);
  });
  return box;
}

function jobsButton() {
  const number = h('em', { hidden: true });
  const box = h('button', { class: 'btn ghost small', type: 'button', 'aria-label': 'Tasks' }, icon('jobs', 's'), h('span', null, 'Tasks'), number);
  const list = h('div', { class: 'job-list' });
  const sheet = h('dialog', { class: 'sheet', 'aria-label': 'Tasks' },
    h('header', null, h('h2', null, 'Tasks'), h('button', { class: 'ib', type: 'button', 'aria-label': 'Close', onclick: () => sheet.close() }, icon('close', 's'))), list);
  sheet.addEventListener('click', event => event.target === sheet && sheet.close());
  box.addEventListener('click', () => {
    refreshJobs();
    sheet.showModal();
  });
  document.body.append(sheet);
  let shown;
  node.listeners.add(() => {
    const running = node.jobs.filter(active).length;
    number.hidden = running === 0;
    number.textContent = running;
    const next = JSON.stringify(node.jobs);
    if (next === shown) return;
    shown = next;
    fill(list, node.jobs.length ? node.jobs.map(job => jobRow(job, refreshJobs))
      : h('div', { class: 'state' }, h('b', null, 'No tasks'), h('p', null, 'Downloads, checks and training runs show up here.')));
  });
  return box;
}

function shell() {
  const links = Object.entries(SCREENS).map(([name, [text, glyph]]) => h('a', { href: `#/${name}`, 'data-screen': name }, icon(glyph), h('span', null, text)));
  const title = h('h1', { tabindex: '-1' });
  const main = h('main', { id: 'main' });
  fill(root,
    h('a', { class: 'skip', href: '#main', onclick: event => { event.preventDefault(); title.focus(); } }, 'Skip to content'),
    h('div', { class: 'shell' },
      h('aside', null, h('div', { class: 'brand' }, logo(), 'Nacre'), h('nav', { 'aria-label': 'Screens' }, links), h('small', null, `Nacre ${version()}`)),
      h('div', { class: 'body' }, h('div', { class: 'top' }, title, h('div', { class: 'tools' }, chain(), canDecide() && requestsLink(), served('jobs/list') && jobsButton())), h('div', { class: 'scroller' }, main))));

  const open = async () => {
    const [, name, section] = location.hash.split('/');
    const [text, place, draw] = SCREENS[name] ? [SCREENS[name][0], name, SCREENS[name][2]] : INNER[name] ?? [SCREENS.home[0], 'home', home];
    scope?.end();
    hideTip();
    scope = new Scope();
    title.textContent = text;
    document.title = `${text} - Nacre`;
    for (const link of links) {
      if (link.dataset.screen === place) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    main.setAttribute('aria-busy', 'true');
    const mine = scope;
    // These screens capture the payout when they build their cards.
    const tracksPayout = place === 'home' || place === 'mining' || (place === 'wallet' && node.accountsDenied);
    node.miningChanged = () => { if (tracksPayout && !ended && !mine.ended) open(); };
    if (tracksPayout && served('work/mining-setup')) {
      const check = () => ended || miningSetup().catch(() => null);
      check();
      mine.every(5, check);
    }
    const parts = await draw(scope, section && decodeURIComponent(section));
    if (mine.ended) return;
    main.parentElement.scrollTop = 0;
    fill(main, parts);
    main.removeAttribute('aria-busy');
  };
  addEventListener('hashchange', open);
  open();
}

onSignedOut(signedOut);
try {
  if (await start()) {
    await refresh();
    if (current()) {
      await learnAccounts();
      await learnPayout();
      shell();
      node.tell();
      refreshJobs();
      refreshRequests();
      onJobs(refreshJobs);
      setInterval(() => ended || refreshRequests(), 5000);
      setInterval(() => ended || document.hidden || refresh(), 5000);
      setInterval(() => ended || document.hidden || refreshJobs(), 6000);
      document.addEventListener('visibilitychange', () => document.hidden || ended || refresh());
    }
  } else signedOut();
} catch (error) {
  if (error.code === 'unauthenticated') message('This link was already used', 'A link works once. Open the dashboard again from Nacre on this computer.');
  else message('Nacre is not answering', 'Check that it is running on this computer, then open the dashboard again.');
}
