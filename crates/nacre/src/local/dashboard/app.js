import { call, collect, current, onSignedOut, served, start, version } from '/api.js';
import { hideTip } from '/charts.js';
import approvals, { canDecide, requests, waiting } from '/consent.js';
import { h, fill, icon, logo } from '/dom.js';
import { count, words } from '/format.js';
import { compare, node, standstill, upgrade, warnings } from '/state.js';
import { explainTerms } from '/terms.js';
import { Scope, active, command, halt, jobRow, onJobs, pill, toast } from '/ui.js';
import contribute from '/views/contribute.js';
import home from '/views/home.js';
import model from '/views/model.js';
import network from '/views/network.js';
import serve from '/views/serve.js';
import settings from '/views/settings.js';
import wallet from '/views/wallet.js';

const SCREENS = {
  home: ['Home', home],
  wallet: ['Wallet', wallet],
  model: ['Model', model],
  contribute: ['Contribute', contribute],
  serve: ['Serve', serve],
  network: ['Network', network],
  approvals: ['Approvals', approvals],
  settings: ['Settings', settings],
};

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
      if (old && old !== job.state && !active(job)) node.note(`Job ${words(job.state).toLowerCase()}`, job.state === 'failed' ? 'bad' : 'ok');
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

/** The number of waiting requests, on a link to them. */
function asking(link) {
  const number = h('em', { hidden: true });
  link.append(number);
  node.listeners.add(() => {
    number.hidden = pending.length === 0;
    number.textContent = pending.length;
    link.setAttribute('aria-label', pending.length ? `Approvals, ${pending.length} waiting` : 'Approvals');
  });
  return link;
}

let ended = false;

function message(title, text, line) {
  ended = true;
  document.querySelectorAll('dialog').forEach(box => box.remove());
  fill(root, h('main', { class: 'gate' }, logo(), h('h1', null, title), h('p', null, text), command(line)));
}

node.look = async () => {
  const failure = await refresh();
  if (failure) throw failure;
};
node.stopped = () => message('The node is stopped', 'Start it again on this computer, then open a new link.', 'nacre node start');
const signedOut = () => ended || message('Open the dashboard from your computer', 'Run this command, then open the link it prints. A link works once.', 'nacre dashboard');

function chain() {
  const box = h('a', { class: 'chain', href: '#/network/chain' });
  node.listeners.add(() => {
    const { status, offline } = node;
    const waits = status && (warnings(status.warning).length > 0 || upgrade(status)?.state === 'lacking');
    fill(box, offline ? pill('Not answering', 'bad') : !status ? pill('Loading') : [
      standstill() ? pill(standstill() === 'conflict' ? 'Stopped' : 'Read-only', 'bad')
        : waits ? pill('Needs attention', 'warn') : BigInt(status.lag) > 0n ? pill(`${count(status.lag)} to check`, 'warn') : pill('Up to date', 'ok'),
      h('span', null, `Block ${count(status.head.height)}`),
    ]);
  });
  return box;
}

function jobsButton() {
  const number = h('em', { hidden: true });
  const box = h('button', { class: 'btn ghost small', type: 'button', 'aria-label': 'Jobs' }, icon('jobs', 's'), h('span', null, 'Jobs'), number);
  const list = h('div', { class: 'job-list' });
  const sheet = h('dialog', { class: 'sheet', 'aria-label': 'Jobs' },
    h('header', null, h('h2', null, 'Jobs'), h('button', { class: 'ib', type: 'button', 'aria-label': 'Close', onclick: () => sheet.close() }, icon('close', 's'))), list);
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
      : h('div', { class: 'state' }, h('b', null, 'No jobs'), h('p', null, 'Checks, exports and training runs show up here while they work.')));
  });
  return box;
}

function shell() {
  const links = Object.entries(SCREENS).map(([name, [text]]) => h('a', { href: `#/${name}`, 'data-screen': name }, icon(name), h('span', null, text)));
  asking(links.find(link => link.dataset.screen === 'approvals'));
  // A phone has no room for another screen in its bar.
  const small = asking(h('a', { class: 'btn ghost small only-phone', href: '#/approvals' }, icon('approvals', 's')));
  const title = h('h1', { tabindex: '-1' });
  const main = h('main', { id: 'main' });
  fill(root,
    h('a', { class: 'skip', href: '#main', onclick: event => { event.preventDefault(); title.focus(); } }, 'Skip to content'),
    h('div', { class: 'shell' },
      h('aside', null, h('div', { class: 'brand' }, logo(), 'Nacre'), h('nav', { 'aria-label': 'Screens' }, links), h('small', null, `Nacre ${version()}`)),
      h('div', { class: 'body' }, h('div', { class: 'top' }, title, h('div', { class: 'tools' }, chain(), small, served('jobs/list') && jobsButton())), h('div', { class: 'scroller' }, main))));

  const open = async () => {
    const [, name, section] = location.hash.split('/');
    const [text, draw] = SCREENS[name] ?? SCREENS.home;
    scope?.end();
    hideTip();
    scope = new Scope();
    title.textContent = text;
    document.title = `${text} - Nacre`;
    for (const link of links) {
      if (link.dataset.screen === (SCREENS[name] ? name : 'home')) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    main.parentElement.scrollTop = 0;
    main.setAttribute('aria-busy', 'true');
    const mine = scope;
    const parts = await draw(scope, section);
    if (mine.ended) return;
    fill(main, parts, scope.rest());
    main.removeAttribute('aria-busy');
  };
  addEventListener('hashchange', open);
  explainTerms(main);
  open();
}

onSignedOut(signedOut);
try {
  if (await start()) {
    await refresh();
    if (current()) {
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
  if (error.code === 'unauthenticated') message('This link was already used', 'Links work once and expire after 2 minutes. Get a new one:', 'nacre dashboard');
  else message('The node is not answering', 'Check that it is running, then open a new link.', 'nacre dashboard');
}
