// What the page knows about the node, shared by every screen.

import { ApiError, call, read, served } from '/api.js';
import { h, icon } from '/dom.js';
import { count, words } from '/format.js';
import { header } from '/nbe.js';
import { button, command, confirm, explain, start } from '/ui.js';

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
  payout: sessionStorage.getItem('nacre-payout'),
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
  get network() {
    return this.status?.head.network ?? 1;
  },
};

export function compare(before, after) {
  if (!before) return;
  const [old, now] = [before.head, after.head];
  const grown = BigInt(now.height) - BigInt(old.height);
  if (grown > 0n) node.note(grown === 1n ? `Block ${count(now.height)} arrived` : `${count(grown)} blocks arrived, now at ${count(now.height)}`);
  else if (old.block_id !== now.block_id) node.note(`The chain switched to another branch at block ${count(now.height)}`, 'warn');
  const better = BigInt(after.improvements) - BigInt(before.improvements);
  if (better > 0n) node.note(better === 1n ? `Improvement ${count(after.improvements)} accepted` : `${count(better)} improvements accepted`, 'ok');
  if (after.finalized.height !== before.finalized.height) node.note(`Final through block ${count(after.finalized.height)}`);
  const known = new Set(warnings(before.warning).map(({ title }) => title));
  const said = warnings(after.warning);
  said.filter(({ title }) => !known.has(title)).forEach(({ title }) => node.note(title, 'warn'));
  if (!said.length && known.size) node.note('The warning cleared', 'ok');
  const rules = upgrade(after);
  if (rules && upgrade(before)?.state !== rules.state) node.note(UPGRADE[rules.state](rules), rules.state === 'coming' ? 'ok' : 'warn');
  if (chosenSplit(after) && chosenSplit(before) !== chosenSplit(after)) node.note('This node went on with its own branch', 'warn');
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

const SKIPS = { 'all-item-score-audit': 'Full score audit. A sample is checked instead' };

/** The device of the last scoring run. The node reports no workers before the first one. */
function scorer({ backend, workers, fallback }) {
  const idle = workers === '0';
  const device = backend === 'cpu' ? 'This CPU' : backend.toUpperCase();
  return [
    idle || backend !== 'cpu' ? device : `${device}, ${count(workers)} ${workers === '1' ? 'thread' : 'threads'}`,
    fallback ? `The graphics card was not used: ${fallback}` : idle && 'Nothing scored since the node started',
  ];
}

/** What this node took from someone else, for every screen that shows it. */
export function trust(status) {
  const { work, scoring } = status;
  return [
    ['Started from', status.checkpoint ? 'A checkpoint you chose' : 'The first block', status.checkpoint ? `ID ${status.checkpoint.id}` : 'Every block was replayed here'],
    ['Skipped checks', status.skipped.length ? status.skipped.map(name => SKIPS[name] ?? name).join('. ') : 'None'],
    ['Block work', { cache: 'Checked, light memory (256 MB)', full: 'Checked, full dataset (2 GB)', skipped: 'Not checked' }[work.mode] ?? work.mode, work.trust === 'local replay' ? 'On this computer' : work.trust],
    ...(scoring ? [['Scores checked on', ...scorer(scoring)]] : []),
  ];
}

export const CONFLICT = 'Two final histories disagree';
/** What the node writes, word by word, with a title and the next step. The sample file holds its own sentences. */
const WARNINGS = [
  ['Finality conflict. Advancement is stopped pending explicit recovery.', CONFLICT, 'Do not start new work. Keep this data directory.'],
  ['RandomX VM preparation is in progress.', 'Preparing the work check', 'This takes a few minutes. Block checks go on by themselves.'],
  ['RandomX VM preparation failed.', 'The work check could not start', 'Free some memory and restart the node.'],
  ['RandomX VM readiness is unavailable for the next key.', 'The work check is not ready for the next key', 'Restart the node if this stays for more than one block.'],
  ['Local score-check coverage is unavailable.', 'The record of score checks could not be read', 'Restart the node to read it again.'],
  ['Protected work storage needs to be reopened.', 'Saved training work is locked', 'Restart the node to open it again.'],
  ['Protected work needs review after a branch change.', 'The chain switched while your work was open', 'Review your edits under Contribute before you go on.'],
  ['Protected work remains pending. Review it before resuming.', 'Training work is still open', 'Keep the node running until it lands.'],
  ['No usable direct peer. Showing the last checked tip until a peer reconnects.', 'No peer is connected', 'This is the last block that was checked. It goes on when a peer connects.'],
  ['Waiting for data that no connected peer has supplied. The suffix stays unchecked.', 'Waiting for data', 'No connected peer has it. Add another peer under Network if this stays.'],
  ['A peer branch failed its checks and was excluded.', 'A peer sent a wrong history', 'It was left out. There is nothing to do.'],
  ['A peer sent a copy that failed its digest. It was requested again.', 'A peer sent a damaged copy', 'It was asked for again. There is nothing to do.'],
  ['A peer branch forks at an interior checked block. Following it needs a checked parent export.', 'Another branch needs an older state', 'This node cannot check it from here. It stays on its own branch.'],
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
  lacking: ({ at }) => `This version does not know the network rules from block ${count(at)}`,
  stopped: ({ at }) => `The node stopped before block ${count(at)}, because it does not know its rules`,
  refused: ({ at }) => `This node leaves the others at block ${count(at)}`,
};

/** Why nothing can be written to the chain right now, or null. Reading goes on. */
export const standstill = () => (conflict() ? 'conflict' : node.status && upgrade(node.status)?.state === 'stopped' ? 'upgrade' : null);

/** Whether the node follows the network, in a few words with the next step. `start` says when starting it helps. */
export function follows({ following, follow_reason: reason }) {
  if (following) return { text: 'On', tone: 'ok', next: '' };
  const [text, tone, next, start = false] = FOLLOW[reason] ?? ['Off', 'off', reason ? words(reason) : '', true];
  return { text, tone, next, start };
}

const FOLLOW = {
  'not-started': ['Off', 'off', 'New blocks arrive once you start it.', true],
  cancelled: ['Off', 'off', 'It was stopped here.', true],
  failed: ['Failed', 'bad', 'Its job under Jobs says why. Start it again.', true],
  starting: ['Starting', 'warn', ''],
  'waiting-for-peer': ['No peer yet', 'warn', 'It goes on by itself as soon as a peer connects.'],
  stopping: ['Stopping', 'off', ''],
  'finality-conflict': ['Stopped', 'bad', 'Two final histories disagree. Home shows both.'],
  'headers-only': ['Headers only', 'off', 'This kind of node checks headers and trusts another node for the rest.'],
  'archive-sampler': ['Asks archives', 'off', 'This kind of node samples blocks from its archive sources.'],
};

/** Following is one job for the whole node, whatever screen starts it. */
export const startFollowing = reload => button('Start following', async () => { await start('node/sync', {}, 'Following the network'); reload(); }, { tone: 'go', glyph: 'play', chain: true });

/** What the miner reports about its stake and its block, with the next step. */
const MINER = {
  'missing-grant': ['The stake in the mining file is not on the chain', 'Mining goes on without it. Correct the file, or remove the stake from it.'],
  'wrong-grant': ['The mining file names another stake', 'Put the stake below into the file, then start mining again.'],
  'stale-epoch': ['The stake is from before a change of this account', 'Close it and set up a new one.'],
  revoked: ['The stake was closed', 'Remove it from the mining file, or set up a new one.'],
  unavailable: ['Mining without the stake', 'Its key is not unlocked. Start mining again and enter the password of the stake key.'],
  'short-grant': ['Not enough free stake for the next block', 'Wait until locked stake returns, or set up a new one.'],
  'stale-template': ['The miner works on an old block', 'Stop mining, then start it again.'],
};

/** Why a running miner holds its work, with the next step and the screen that shows more. */
const WAITS = {
  'no-transport': ['The network link is not running', 'If it stays down for two minutes, the node stops. Then start mining again.', ['#/network/logs', 'Open the log']],
  'no-peer': ['No connected peer yet', 'Mining goes on by itself as soon as a peer connects.', ['#/network/peers', 'See peers']],
  'not-following': ['The node is not following the network', 'Mining goes on by itself once it does.', ['#/network/chain', 'Open network']],
  'catching-up': ['The node is fetching newer blocks', 'Mining goes on by itself once they are checked.', ['#/network/chain', 'Open network']],
  'resource-limit': ['The node is at its memory or processor limit', 'Mining goes on by itself once the use drops. The log shows the limits, and limits.json in the .nacre folder sets them.', ['#/network/logs', 'Open the log']],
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
const SHOWN = ['Head work and improvements include claims beyond the verified boundary.', 'Peers advertise descendants beyond the checked tip. They remain unchecked claims.', /Selected split [0-9a-f]{64}\./];

/** The full digest of the split this node follows after it refused an upgrade. */
export const chosenSplit = ({ warning }) => /Selected split ([0-9a-f]{64})\./.exec(warning)?.[1] ?? null;

/** The work of this person that is not settled, as the node lists it after its warning. */
const YOURS = /Yours: (\d+) pending\.((?: (?:edit|exam) [0-9a-f]{8} [^;.]+[;.])*)(?: \+(\d+) more\.)? Do not resend\. An unsent record can be closed by its owner\. Others settle only at a finalized checked outcome, and stop stays busy until then\./;
const PROGRESS = { 'prepared, not sent': 'not sent yet', 'sent, unconfirmed': 'sent, not on the chain yet', included: 'on the chain', 'cancelled, still occupied': 'cancelled, its place is still taken', 'needs review after a branch change': 'review it, the chain switched' };

function yours([, total, items, more]) {
  const rows = [...items.matchAll(/(edit|exam) ([0-9a-f]{8}) ([^;.]+), (?:unassigned|(?:last|draw_height) (\d+))[;.]/g)].map(([, kind, name, progress, block]) =>
    `${kind === 'edit' ? 'Edit' : 'Exam post'} ${name}: ${PROGRESS[progress] ?? progress}${block ? `, ${kind === 'edit' ? 'lands by' : 'drawn at'} block ${count(block)}` : ''}.`);
  return { title: `${count(total)} of your filings ${total === '1' ? 'is' : 'are'} not settled`, next: [...rows, more && `And ${count(more)} more.`, 'Do not send them again. The node can be stopped once they are settled.'].filter(Boolean).join(' ') };
}

/**
 * Turn the node's warning into titles and next steps. The node joins all it has
 * to say into one text. Whatever is not recognized stays, in its own words.
 */
export function warnings(status) {
  const found = [];
  // An accepted upgrade and a chosen split have their own places.
  let rest = [...SHOWN, upgrade({ warning: status })?.text ?? ''].reduce((text, part) => text.replace(part, ''), status);
  for (const [sentence, title, next] of WARNINGS) {
    if (!rest.includes(sentence)) continue;
    found.push({ title, next });
    rest = rest.replace(sentence, '');
  }
  const mine = YOURS.exec(rest);
  if (mine) {
    found.push(yours(mine));
    rest = rest.replace(mine[0], '');
  }
  rest = rest.replace(/\s+/g, ' ').trim();
  return rest ? [...found, { title: rest, next: '' }] : found;
}

/** Stop is the one control that ends this page too. */
export function stopNode() {
  const held = h('div', { class: 'notice', role: 'alert', hidden: true });
  confirm({
    title: 'Stop the node?',
    body: [
      h('p', null, 'Following the chain, mining, training and serving all stop. This page closes with it.'),
      h('p', null, 'To start it again, run:'),
      command('nacre node start'),
      held,
    ],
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
