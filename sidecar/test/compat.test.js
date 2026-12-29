import { ManagedSidechannel } from '../vendor/intercom-sidechannel/managed.js';
import BlindRelay from '../vendor/intercom-blind-relay/index.js';
import { SeenCache } from '../vendor/intercom-sidechannel/seen.js';
import PeerWallet from '../src/peer-wallet.js';
import { loadTransportKeys } from '../src/keys.js';
import crypto from 'bare-crypto';
import EventEmitter from 'bare-events';
import fs from 'bare-fs';
import os from 'bare-os';
import path from 'bare-path';
import process from 'bare-process';
import b4a from 'b4a';
import { windowsSeenFixture } from './seen-storage-fixture.js';

function check(condition, name) { if (!condition) throw new Error(name); }
const windows = process.platform === 'win32';

export function fixtureDirectory(prefix) {
  const root = windows ? process.env.NACRE_TEST_FIXTURE_ROOT : fs.realpathSync(os.tmpdir());
  if (!root || !path.isAbsolute(root)) throw new Error('Set NACRE_TEST_FIXTURE_ROOT to the protected Windows fixture directory');
  if (!fs.lstatSync(root).isDirectory()) throw new Error('Expected a plain fixture directory');
  return fs.mkdtempSync(path.join(root, prefix));
}

// Disposable JS fixtures under the owner-only root created by the native test
// setup. The native child exercises provisioning and file pinning.
export function provisionFixtureKeys(dir) {
  if (!windows) return;
  const keys = path.join(dir, 'keys');
  fs.mkdirSync(keys);
  for (const name of ['peer.key', 'swarm.key']) {
    const seed = crypto.randomBytes(32);
    try { fs.writeFileSync(path.join(keys, name), seed, { flag: 'wx' }); }
    finally { seed.fill(0); }
  }
}

async function checkRejectedChannelLeave() {
  const swarm = new EventEmitter();
  let leaves = 0;
  let flushes = 0;
  swarm.join = () => {};
  swarm.leave = async () => { leaves++; throw new Error('Rejected swarm.leave'); };
  swarm.flush = () => { flushes++; };
  const sidechannel = new ManagedSidechannel({ swarm });
  const unhandled = [];
  const recordRejection = error => unhandled.push(error);
  Bare.on('unhandledRejection', recordRejection);
  try {
    await sidechannel.start();
    const channel = 'leave-regression';
    for (const [options, expectedFlushes] of [[undefined, 1], [{ flush: false }, 0]]) {
      check(await sidechannel.addChannel(channel), 'Announce channel before rejected leave');
      leaves = flushes = 0;
      check(await sidechannel.removeChannel(channel, options), 'Remove channel despite rejected leave');
      check(!sidechannel.channels.has(channel) && leaves === 1, 'Drop channel and attempt swarm.leave');
      await new Promise(resolve => setTimeout(resolve, 0));
      check(unhandled.length === 0, 'swarm.leave caused an unhandled rejection');
      check(flushes === expectedFlushes, 'Respect removeChannel flush option');
    }
  } finally {
    Bare.removeListener('unhandledRejection', recordRejection);
    await sidechannel.stop();
  }
}

async function compatibility() {
  const dir = fixtureDirectory('nacre-b6-');
  let first, second, cache;
  try {
    check(typeof ManagedSidechannel === 'function' && typeof BlindRelay === 'function', 'Vendor imports');
    provisionFixtureKeys(dir);
    first = loadTransportKeys(dir);
    second = loadTransportKeys(dir);
    check(b4a.equals(first.peer.publicKey, second.peer.publicKey) && b4a.equals(first.swarm.publicKey, second.swarm.publicKey), 'Persisted identities changed');
    check(!b4a.equals(first.peer.publicKey, first.swarm.publicKey), 'Identities overlap');
    if (!windows) {
      for (const name of ['peer.key', 'swarm.key']) check((fs.statSync(path.join(dir, 'keys', name)).mode & 0o777) === 0o600, 'Key file mode');
      check((fs.statSync(path.join(dir, 'keys')).mode & 0o777) === 0o700, 'Key directory mode');
    }

    const wallet = new PeerWallet(first.peer);
    const message = b4a.from('B6 signed sidechannel payload');
    const signature = wallet.sign(message);
    check(PeerWallet.verify(signature, message, wallet.publicKey), 'Signing and verification');
    check(!PeerWallet.verify(signature, b4a.from('different payload'), wallet.publicKey), 'Modified payload verification');
    check(!PeerWallet.verify(signature, message, first.swarm.publicKey), 'Wrong transport identity verification');
    check(!PeerWallet.verify(b4a.alloc(63), message, wallet.publicKey), 'Invalid signature length');

    // Exercise the real persistent seen implementation under Bare without any
    // socket or UDP access. Its storage is used by managed Intercom.
    const seen = { directory: path.join(dir, 'seen'), hours: 3, native: windowsSeenFixture() };
    const key = crypto.createHash('sha256').update('receipt').digest('hex');
    const now = Date.now();
    cache = new SeenCache(100, 3 * 3_600_000, seen);
    check(!cache.has(key, now), 'New receipt');
    cache.remember(key, now);
    check(cache.has(key, now), 'Remembered receipt');
    cache.close();
    cache = new SeenCache(100, 3 * 3_600_000, seen);
    check(cache.has(key, now), 'Persisted receipt');
    cache.close();
    cache = null;
    console.log('Bare vendor imports, signing, key files, and persistent seen cache passed');
    await checkRejectedChannelLeave();
    console.log('Bare managed channel leave handles rejected promises and respects the flush option');
  } finally {
    cache?.close();
    for (const pair of [first, second]) {
      pair?.peer.secretKey.fill(0);
      pair?.swarm.secretKey.fill(0);
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (import.meta.main) await compatibility();
