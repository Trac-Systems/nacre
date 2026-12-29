// Files a person got from someone else. The node reads them from its approved
// import folder. The page works out the size and the ID the node asks for.

import { call } from '/api.js';
import { h } from '/dom.js';
import { derive, requestId } from '/hash.js';
import { blockOf } from '/nbe.js';
import { finished, nameJob, outcome } from '/ui.js';

/** What each kind of file is called and its number on the network. */
export const FILES = {
  BalanceProof: ['Balance', 54, 'verify/state'],
  TxProof: ['Transaction', 67, 'verify/transaction'],
  ReceiptProof: ['Receipt', 55, 'verify/receipt'],
  Ancestry: ['Chain of blocks', 56, 'verify/ancestry'],
  ItemDispute: ['Wrong score', 70, 'verify/dispute'],
  DisputeEvidence: ['Paid answer', 64, 'serve/check'],
  Announcement: ['Offer', 58, 'serve/request'],
};

export function fileId(type, bytes) {
  // A question goes by the ID its answer names.
  if (type === 'Request') return requestId(bytes);
  const all = new Uint8Array(3 + bytes.length);
  all.set([1, 0, FILES[type][1]]);
  all.set(bytes, 3);
  return derive('nacre/v1/transport-object', all);
}

const MOST = 16 * 1024 * 1024;

/** The two fields that name a file for the node. */
export const FILE = [
  { name: 'file', label: 'File', kind: 'file', hint: 'Copy it into the import folder of this node first.' },
  { name: 'path', label: 'Path in that folder', optional: true, example: 'Same as the file name' },
];

export async function load(file) {
  if (file.size > MOST) throw new Error('This file is too large. Choose the file you were sent.');
  return new Uint8Array(await file.arrayBuffer());
}

/** Hand a chosen file to the node. Resolves to the reference other requests take. */
export async function bring(type, { file, path = file.name }, scope) {
  const bytes = await load(file);
  const reference = { id: fileId(type, bytes), bytes: String(bytes.length), type };
  const { job_id: job } = await call('jobs/import', { path, type, bytes: reference.bytes, digest: reference.id });
  nameJob({ job_id: job }, `Import of ${path}`);
  await outcome(await finished(job, scope));
  return reference;
}

/** Give a person bytes this page made as a file. */
export function save(bytes, name) {
  const link = h('a', { href: URL.createObjectURL(new Blob([bytes])), download: name, hidden: true });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

/** Check a proof file against the chain this node checked itself. */
export async function prove(type, given, scope) {
  const at = await pointOf(type, await load(given.file));
  return call(FILES[type][2], { proof: await bring(type, given, scope), at });
}

/** The checked block a proof is about. */
async function pointOf(type, bytes) {
  const named = blockOf(type, bytes);
  const found = named && (await call('chain/search', { id: named.block })).items.find(item => item.kind === 'block');
  if (!found) throw new Error('This file is not about a block this node has checked.');
  if (!named.after) return found.at;
  const page = await call('chain/blocks', { source: { height: String(BigInt(found.at.height) + BigInt(named.after)) }, limit: 1 });
  return page.items[0];
}
