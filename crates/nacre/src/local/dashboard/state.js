// What the page knows about the node, shared by every screen.

import { ApiError, call, everything, read, served } from '/api.js';
import { h, icon } from '/dom.js';
import { count, words } from '/format.js';
import { header } from '/nbe.js';
import { button, confirm, explain, start } from '/ui.js';

/** What a chart of the last 20 minutes keeps: one value every few seconds, however often the page asks. */
export function sample(list, item) {
  const now = Date.now();
  if (now - (list.at(-1)?.at ?? 0) < 4000) return;
  list.push({ at: now, ...item });
  if (list.length > 240) list.shift();
}

/**
 * What every screen reads. The page polls the node's status once for all of
 * them, and keeps the events it saw while it was open.
 */
export const node = {
  status: null,
  offline: false,
  jobs: [],
  events: [],
  use: [],
  /** The account that mining and training on these screens are about. */
  payout: sessionStorage.getItem('nacre-payout'),
  /** A running miner can pay a different account from the one selected for training. */
  livePayout: null,
  miningChanged() {},
  get miningPayout() {
    return this.livePayout ?? this.payout;
  },
  /** The accounts of this node with their names, and those it only watches. */
  own: new Map(),
  watched: new Map(),
  accountsDenied: false,
  /** While no sync job runs: the newest block, and when this page last saw one arrive. */
  newest: null,
  grew: 0,
  listeners: new Set(),
  stopped() {},
  /** Read the status of the node again, now. It fails when the node does not answer. */
  async look() {},
  watch(scope, listener) {
    const run = () => (scope.ended ? this.listeners.delete(run) : listener(this));
    this.listeners.add(run);
    run();
  },
  tell() {
    this.listeners.forEach(listener => listener());
  },
  note(text, tone = 'off') {
    this.events.unshift({ at: Date.now(), text, tone });
    this.events.length = Math.min(this.events.length, 60);
  },
  measure({ resources }) {
    if (resources) sample(this.use, resources);
  },
  setPayout(account) {
    this.payout = account;
    if (account) sessionStorage.setItem('nacre-payout', account);
    else sessionStorage.removeItem('nacre-payout');
  },
  /** Whether an account is this person's: one of this node, or the one its miner pays. That one can keep its key elsewhere. */
  mine(account) {
    return this.own.has(account) || account === this.miningPayout;
  },
  get network() {
    return this.status?.head.network ?? 1;
  },
};

/** What the accounts of this node are called. */
export async function learnAccounts() {
  // Without wallet/session-status the page learns the grant from the read itself.
  node.accountsDenied = !served('wallet/accounts');
  if (node.accountsDenied) return;
  const all = await everything('wallet/accounts').catch(error => {
    node.accountsDenied = error.code === 'permission-denied';
    return null;
  });
  if (!all) return;
  const [own, watched] = [false, true].map(kind => new Map(all.filter(item => item.watch_only === kind).map(item => [item.account, item.label])));
  Object.assign(node, { own, watched });
}

// The status poll and the Mining card can ask together. Share the read so an
// older reply cannot switch the page back to a previous miner.
let pendingSetup;
export async function miningSetup() {
  if (!served('work/mining-setup')) return null;
  pendingSetup ??= call('work/mining-setup').finally(() => { pendingSetup = null; });
  const setup = await pendingSetup;
  const before = node.miningPayout;
  node.livePayout = setup.state === 'mining-run' || setup.running || setup.start ? setup.payout : null;
  if (before !== node.miningPayout) node.miningChanged();
  return setup;
}

/**
 * Which account this node mines for: the one a person chose here, the one the
 * node was told, the one a running miner pays, or else the first account.
 */
export async function learnPayout() {
  const setup = await miningSetup().catch(() => null);
  if (node.payout) return;
  if (setup?.payout) { node.setPayout(setup.payout); return; }
  const own = [...node.own.keys()];
  if (own.length > 1 && served('work/mining-status')) {
    for (const account of own.slice(0, 8)) {
      const found = await call('work/mining-status', { payout: account }).catch(() => null);
      if (found && miner(found).state !== 'off') { node.setPayout(account); return; }
    }
  }
  // Not kept, so an account made or chosen later can take its place.
  node.payout = own[0] ?? null;
}

export function compare(before, after) {
  if (!before) return;
  const [old, now] = [before.head, after.head];
  const grown = BigInt(now.height) - BigInt(old.height);
  if (grown > 0n) node.grew = Date.now();
  if (grown > 0n) node.note(grown === 1n ? `Block ${count(now.height)} arrived` : `${count(grown)} blocks arrived, now at ${count(now.height)}`);
  else if (old.block_id !== now.block_id) node.note(`The newest blocks changed at block ${count(now.height)}`, 'warn');
  const better = BigInt(after.improvements) - BigInt(before.improvements);
  if (better > 0n) node.note(better === 1n ? 'The model got better' : `The model got better ${count(better)} times`, 'ok');
  const known = new Set(warnings(before.warning).map(({ title }) => title));
  const said = warnings(after.warning);
  said.filter(({ title }) => !known.has(title)).forEach(({ title, calm }) => node.note(title, calm ? 'ok' : 'warn'));
  if (!said.length && known.size) node.note('The warning cleared', 'ok');
  const rules = upgrade(after);
  if (rules && upgrade(before)?.state !== rules.state) node.note(UPGRADE[rules.state](rules), rules.state === 'coming' ? 'ok' : 'warn');
  if (chosenSplit(after) && chosenSplit(before) !== chosenSplit(after)) node.note('This node went on by itself', 'warn');
}

// Headers by block ID never change. Which block a height has holds only on one branch.
const byId = new Map();
const onBranch = new Map();
let era = 0;
let tip = null;
let moved = Promise.resolve();

function forgetBranch() {
  onBranch.clear();
  era += 1;
}

/**
 * Keep the heights the page knows only while the head grew on the same
 * branch. The block at the last head's height tells: after a switch from A100
 * to B101 that left at block 99, block 100 is B100.
 */
function follow(head) {
  if (tip?.block_id === head.block_id) return moved;
  const before = tip;
  tip = head;
  moved = (async () => {
    if (!before) return;
    try {
      if (BigInt(head.height) > BigInt(before.height) && (await call('chain/block', { source: { height: before.height } })).id === before.block_id) return;
    } catch {
      // Not known, so not kept.
    }
    forgetBranch();
  })();
  return moved;
}

async function one(wanted) {
  const at = typeof wanted === 'object' ? wanted : null;
  const height = String(at ? at.height : wanted);
  if (height === '0') return null;
  const known = byId.get(at ? at.block_id : onBranch.get(height));
  if (known) return at ? { ...known, at } : known;
  const born = era;
  // A block named by its ID is that block or an error, on any branch.
  const reference = await call('chain/block', { source: at ? { at } : { height } });
  const row = { ...header(await read(reference.id, 0, 574)), id: reference.id };
  if (byId.size >= 4096) {
    byId.clear();
    forgetBranch();
  }
  byId.set(row.id, row);
  if (!at && born === era) onBranch.set(height, row.id);
  return at ? { ...row, at } : row;
}

/**
 * Checked headers, oldest first. Ask by height for the head's branch, or by
 * a point from a list to get exactly that block. Rows of a point carry it as
 * `at`, so what is read about the block later is about the same one.
 */
export async function headers(wanted) {
  await follow(node.status.head);
  const unique = [...new Map(wanted.map(item => [typeof item === 'object' ? item.block_id : String(item), item])).values()];
  const rows = await Promise.all(unique.map(one));
  return rows.filter(Boolean).sort((a, b) => Number(a.height) - Number(b.height));
}

/**
 * Which release chat and serving on this page ask for. It is the stable one
 * until a person chooses the newest, and again after the page is loaded anew.
 */
export const release = { latest: false };
/** Whether this node can tell the stable release from the newest. */
export const selects = () => served('model/selection');
export const selection = (latest = release.latest) => call('model/selection', { source: latest ? { latest: true } : { stable: true } });

export const canReadHeaders = () => served('chain/block') && served('jobs/read');

export const CONFLICT = 'Two versions of the past disagree';
/** What the node writes, word by word, with a title and the next step, and whether it asks nothing of anyone. The sample file holds its own sentences. */
const WARNINGS = [
  ['Moved to the new network. Your old chain is saved separately. Balances do not carry over.', 'Moved to the new network', 'Your old chain is saved separately. Balances do not carry over.', true],
  ['Finality conflict. Advancement is stopped pending explicit recovery.', CONFLICT, 'Do not start anything new.'],
  ['RandomX VM preparation is in progress.', 'Getting ready to check blocks', 'This takes a few minutes.'],
  ['RandomX VM preparation failed.', 'Block checks could not start', 'Free some memory and restart Nacre.'],
  ['Local score-check coverage is unavailable.', 'The record of checks could not be read', 'Restart Nacre.'],
  ['Protected work storage needs to be reopened.', 'Saved training work is locked', 'Restart Nacre to open it again.'],
  ['Protected work needs review after a branch change.', 'The chain changed while your training work was open', 'Look at your improvements before you go on.'],
  ['Protected work remains pending. Review it before resuming.', 'Training work is still open', 'Keep Nacre running until it is decided.'],
  ['No usable direct peer. Showing the last checked tip until a peer reconnects.', 'Not connected', 'It goes on by itself once another computer connects.'],
  ['Waiting for data that no connected peer has supplied. The suffix stays unchecked.', 'Waiting for data', 'Nobody connected has it yet.'],
  ['A peer branch failed its checks and was excluded.', 'Another computer sent wrong blocks', 'They were left out.'],
  ['A peer sent a copy that failed its digest. It was requested again.', 'Another computer sent damaged data', 'It was asked for again.'],
  ['A peer branch forks at an interior checked block. Following it needs a checked parent export.', 'There is another version of the chain', 'This node stays on its own.'],
];

/** Set while the node stands between two final histories. It then answers little besides its status. */
export const conflict = () => node.status?.finality_conflict ?? null;

/** The node tells about an accepted upgrade in one sentence. The sample file holds one of each. */
const ACCEPTED = [
  ['stopped', /Stopped before activation (?<at>\d+): missing rules for upgrade [0-9a-f]{8} \((?<missing>.*?)\)\..*? nacre upgrade reject (?<id>[0-9a-f]{64})\./],
  ['lacking', /Upgrade (?<id>[0-9a-f]{8}) is locked in for activation at (?<at>\d+), but this software lacks support for (?<missing>.*?)\. Upgrade before \d+ or decide on rejection\./],
  ['refused', /Upgrade (?<id>[0-9a-f]{8}) is rejected locally at (?<at>\d+)\. This node follows the split domain from that height\./],
  ['coming', /Upgrade (?<id>[0-9a-f]{8}) is locked in\. Activation at (?<at>\d+)\./],
];

/** The accepted upgrade and what it means here: coming, lacking its rules, stopped before it, or refused. */
export function upgrade({ warning }) {
  for (const [state, pattern] of ACCEPTED) {
    const found = pattern.exec(warning);
    if (found) return { state, text: found[0], ...found.groups };
  }
  return null;
}

const UPGRADE = {
  coming: ({ at }) => `New network rules apply from block ${count(at)}`,
  lacking: ({ at }) => `Nacre needs an update before block ${count(at)}`,
  stopped: () => 'The node stopped. Nacre needs an update',
  refused: ({ at }) => `This node goes its own way from block ${count(at)}`,
};

/** Why nothing can be written to the chain right now, or null. Reading goes on. */
export const standstill = () => (conflict() ? 'conflict' : node.status && upgrade(node.status)?.state === 'stopped' ? 'upgrade' : null);

/** Whether the node follows the network, in a few words with the next step. `start` says when starting it helps. */
export function follows({ following, follow_reason: reason }) {
  if (following) return { text: 'On', tone: 'ok', next: '' };
  const [text, tone, next, start = false] = FOLLOW[reason] ?? ['Off', 'off', reason ? words(reason) : '', true];
  return { text, tone, next, start };
}

/** Whose the newest block is matters only while no sync job runs. */
export async function learnNewest() {
  if (!follows(node.status).start || !canReadHeaders()) node.newest = null;
  else [node.newest = null] = await headers([node.status.verified]).catch(() => []);
}

/** Blocks count as coming in for this long after the last one. */
const LATELY = 3600000;

/** What a node without a sync job does all the same: it makes blocks, or it gets some. Null when none came lately. */
export function unsynced() {
  const { status, newest, grew } = node;
  if (!follows(status).start || BigInt(status.lag) > 0n || Date.now() - Math.max(grew, Number(newest?.time ?? 0)) > LATELY) return null;
  return newest && node.mine(newest.producer) ? 'Making blocks' : 'Getting blocks';
}

/**
 * What a light node checks, when it does not check blocks itself: the name of the block it shows, the way it checks,
 * and why. Its checked block stays the first one, so the gap to that block is no work left to do. A header-only node
 * shows the header its trusted pin selects. Its warning names any later linked header. A sampler shows the candidate
 * it asks its archives about, if it has one.
 */
export const LIGHT = {
  'headers-only': ['Selected header', 'Block headers only', 'This node takes block headers from a source it trusts and checks only that they link up. It does not check the blocks themselves.'],
  'archive-sampler': ['Candidate block', 'Answers from three archives', 'This node asks three archives whether each checked the same block and can share it. It does not check the blocks themselves.'],
};

/** Whether this node is where the network is, in one word for the top bar and for Home. */
export function synced(status) {
  // A light node takes its blocks from another one and never follows by itself.
  if (Object.hasOwn(LIGHT, status.follow_reason)) return ['In sync', 'ok'];
  if (BigInt(status.lag) > 0n) return ['Catching up', 'warn'];
  const doing = unsynced();
  if (doing) return [doing, 'warn'];
  const { text, tone } = follows(status);
  if (tone === 'ok') return ['In sync', 'ok'];
  return [tone === 'warn' ? text : 'Not in sync', 'warn'];
}

const FOLLOW = {
  'not-started': ['Off', 'off', '', true],
  cancelled: ['Off', 'off', '', true],
  failed: ['Failed', 'bad', 'Start it again.', true],
  starting: ['Starting', 'warn', ''],
  'waiting-for-peer': ['Connecting', 'warn', 'It goes on by itself once another computer connects.'],
  stopping: ['Stopping', 'off', ''],
  'finality-conflict': ['Stopped', 'bad', 'Home shows why.'],
  'headers-only': ['Light', 'off', ''],
  'archive-sampler': ['Asks archives', 'off', ''],
};

/** Following is one job for the whole node, whatever screen starts it. */
export const startFollowing = (reload, small) => button('Start syncing', async () => { await start('node/sync', {}, 'Keeping in sync'); reload(); }, { tone: 'go', glyph: 'play', chain: true, small });

/** What the miner reports about its stake and its block, with the next step. */
const MINER = {
  'missing-grant': ['The mining stake is not on the chain', 'Mining goes on without it.'],
  'wrong-grant': ['Mining uses another stake', ''],
  'stale-epoch': ['The mining stake is out of date', ''],
  revoked: ['The mining stake was closed', ''],
  unavailable: ['Mining without the stake', 'Its key is locked.'],
  'short-grant': ['Not enough free stake for the next block', 'Wait until locked stake returns.'],
  'stale-template': ['The miner works on an old block', 'Stop mining, then start it again.'],
};

/** Why a running miner holds its work, with the next step and the screen that shows more. */
const WAITS = {
  'no-transport': ['The connection is not running', 'If it stays down, restart Nacre.', ['#/advanced/log', 'Open the log']],
  'no-peer': ['Not connected yet', 'Mining goes on by itself.', ['#/settings/connection', 'See connection']],
  'not-following': ['The node is not in sync', 'Mining goes on by itself once it is.', ['#/settings/connection', 'See connection']],
  'catching-up': ['The node is catching up', 'Mining goes on by itself.', ['#/blocks', 'See blocks']],
  'resource-limit': ['This computer is busy', 'Mining goes on by itself once memory or processor use drops.', ['#/settings', 'See usage']],
};

/** A label the miner reported, in plain words. */
export const minerSays = label => (WAITS[label] ?? MINER[label])?.[0] ?? words(label);

/** Whether the miner is on, waiting or off, with its problem, the next step and where to look. A waiting miner reads as not active. */
export function miner({ active, warning }) {
  if (!active && Object.hasOwn(WAITS, warning)) {
    const [problem, next, more] = WAITS[warning];
    return { state: 'waiting', problem, next, more };
  }
  const state = active ? 'on' : 'off';
  // A stopped miner has no stake problem.
  if (!warning || (!active && warning === 'unavailable')) return { state };
  return { state, problem: minerSays(warning), next: MINER[warning]?.[1] ?? '' };
}

// The headline and the block strip already show unchecked blocks. A chosen split has its own notice.
// Without a block to check yet, nothing has prepared the checks: the next block does.
const SHOWN = ['RandomX VM readiness is unavailable for the next key.', 'Head work and improvements include claims beyond the verified boundary.', 'Peers advertise descendants beyond the checked tip. They remain unchecked claims.', /Selected split [0-9a-f]{64}\./];

/** The full digest of the split this node follows after it refused an upgrade. */
export const chosenSplit = ({ warning }) => /Selected split ([0-9a-f]{64})\./.exec(warning)?.[1] ?? null;

/** The work of this person that is not settled, as the node lists it after its warning. */
const YOURS = /Yours: (\d+) pending\.((?: (?:edit|exam) [0-9a-f]{8} [^;.]+[;.])*)(?: \+(\d+) more\.)? Do not resend\. An unsent record can be closed by its owner\. Others settle only at a finalized checked outcome, and stop stays busy until then\./;
const PROGRESS = { 'prepared, not sent': 'not sent yet', 'sent, unconfirmed': 'sent, not in a block yet', included: 'in a block', 'cancelled, still occupied': 'cancelled', 'needs review after a branch change': 'look at it again' };

function yours([, total, items, more]) {
  const rows = [...items.matchAll(/(edit|exam) ([0-9a-f]{8}) ([^;.]+), (?:unassigned|(?:last|draw_height) (\d+))[;.]/g)].map(([, kind, name, progress, block]) =>
    `${kind === 'edit' ? 'Improvement' : 'Question'} ${name}: ${PROGRESS[progress] ?? progress}${block ? `, block ${count(block)}` : ''}.`);
  return { title: `${count(total)} of your requests ${total === '1' ? 'is' : 'are'} not settled yet`, next: [...rows, more && `And ${count(more)} more.`, 'Keep Nacre running until then.'].filter(Boolean).join(' ') };
}

/**
 * Turn the node's warning into titles and next steps. The node joins all it has
 * to say into one text. Whatever is not recognized stays, in its own words.
 */
export function warnings(status) {
  const found = [];
  // An accepted upgrade and a chosen split have their own places.
  let rest = [...SHOWN, upgrade({ warning: status })?.text ?? ''].reduce((text, part) => text.replace(part, ''), status);
  for (const [sentence, title, next, calm = false] of WARNINGS) {
    if (!rest.includes(sentence)) continue;
    found.push({ title, next, calm });
    rest = rest.replace(sentence, '');
  }
  const mine = YOURS.exec(rest);
  if (mine) {
    found.push(yours(mine));
    rest = rest.replace(mine[0], '');
  }
  // A sentence that names a command has nothing to say to a person here.
  rest = rest.split(/(?<=\.)\s+/).filter(sentence => !/\bnacre [a-z]/.test(sentence)).join(' ').replace(/\s+/g, ' ').trim();
  return rest ? [...found, { title: rest, next: '' }] : found;
}

/** Stop is the one control that ends this page too. */
export function stopNode() {
  const held = h('div', { class: 'notice', role: 'alert', hidden: true });
  confirm({
    title: 'Stop the node?',
    why: 'To use it again, start Nacre on this computer.',
    body: [h('p', { class: 'say' }, 'Mining and training stop too, and this page closes.'), held],
    yes: 'Stop node',
    run: async () => {
      try {
        await call('node/stop');
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== 'busy') throw error;
        held.hidden = false;
        held.replaceChildren(icon('alert'), h('div', null, h('b', null, 'The node keeps running'), h('p', null, explain(error).next)));
        return false;
      }
      node.stopped();
      return true;
    },
  });
}
