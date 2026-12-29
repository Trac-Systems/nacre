import fs from 'bare-fs';
import b4a from 'b4a';
import os from 'bare-os';
import path from 'bare-path';
import { SeenCache } from '../vendor/intercom-sidechannel/seen.js';
import { WindowsSeenFiles } from '../src/windows-seen.js';
import { Transport } from '../src/transport.js';
import { startSidecar } from '../main.js';
import { fixtureDirectory } from './compat.test.js';
import { SeenStorageFixture } from './seen-storage-fixture.js';

const hour = 3_600_000;
const now = 100 * hour;
const receipt = byte => byte.repeat(64);
const root = fixtureDirectory('nacre-seen-recovery-');

function fixture(name) {
  const directory = path.join(root, name);
  fs.mkdirSync(directory, { mode: 0o700 });
  return directory;
}

const probes = {
  read() {
    const directory = fixture('read');
    const cache = new SeenCache(100, 3 * hour, { directory, native: new SeenStorageFixture() });
    try {
      cache.prepare(now);
      const fstat = cache.files.fstat;
      cache.files.fstat = () => { throw Object.assign(new Error('fixture read sharing conflict'), { code: 'EBUSY' }); };
      try {
        try { cache.files.readLock(cache.files.lockPath); }
        catch (error) { if (error.code === 'EBUSY') return; throw error; }
        throw new Error('Owner I/O failure was treated as unidentified ownership');
      } finally { cache.files.fstat = fstat; }
    } finally { cache.close(); }
  },
  nativeLock() {
    // The supervised Windows path creates and reopens its own lock record
    // with the runtime's file calls while buckets use supervisor identities.
    const directory = fixture('native-lock');
    const native = new SeenStorageFixture();
    const cache = new SeenCache(1, 3 * hour, { directory, native });
    cache.files.windows = true;
    const lstat = fs.lstatSync;
    const fstat = fs.fstatSync;
    // The record is checked by exclusive creation, type, link count and
    // token. Give path and descriptor lookups different numeric IDs.
    fs.lstatSync = (...args) => Object.assign(lstat(...args), { dev: 1, ino: 2 });
    fs.fstatSync = (...args) => Object.assign(fstat(...args), { dev: 1, ino: 2 ** 53 });
    try {
      cache.prepare(now);
      const { owner } = cache.files.readLock(cache.files.lockPath);
      if (owner?.token !== native.generation().token) throw new Error('Supervised writer lock was not published');
      const plain = { dev: 1, ino: 2 };
      const reported = { identity: b4a.alloc(24, 1) };
      if (cache.files.matchesBucket(plain, reported) || cache.files.matchesBucket(reported, plain) ||
          cache.files.matchesBucket(plain, plain)) {
        throw new Error('A bucket without a supervisor identity was accepted');
      }
    } finally {
      fs.lstatSync = lstat;
      fs.fstatSync = fstat;
      cache.close();
    }
    if (fs.readdirSync(directory).some(name => name.startsWith('.writer.lock'))) throw new Error('Writer lock was left behind');
  },
  receiptWindow() {
    const directory = fixture('window');
    const native = new SeenStorageFixture();
    const open = () => new SeenCache(1, 3 * hour, { directory, native, maxFileBytes: 32 });
    const first = open();
    const written = now + hour - 1;
    try {
      first.remember(receipt('a'), written);
      first.remember(receipt('b'), written);
      native.memory = 1;
      let refused = false;
      try { first.remember(receipt('c'), written); }
      catch (error) { refused = error.code === 'ENOMEM'; }
      if (!refused || !first.ids.has(receipt('a')) || !first.ids.has(receipt('b'))) {
        throw new Error('Memory pressure discarded live receipts');
      }
    } finally { first.close(); }
    native.memory = 1_000_000;
    const restarted = open();
    try {
      if (!restarted.has(receipt('a'), written + 3 * hour - 1) ||
          !restarted.has(receipt('b'), written + 3 * hour - 1)) throw new Error('Live bucket was pruned');
      if (restarted.has(receipt('a'), now + 4 * hour)) throw new Error('Expired bucket was retained');
    } finally { restarted.close(); }
  },
  identity() {
    const directory = fixture('identity');
    const fileNumber = 2n ** 53n + 3n;
    const native = new SeenStorageFixture(fileNumber);
    const cache = new SeenCache(100, 3 * hour, { directory, native });
    cache.files.windows = true;
    try {
      cache.remember(receipt('a'), now);
      const bucket = path.join(directory, 'seen-100.bin');
      const original = native.stat(bucket);
      native.remove(bucket, original);
      const replacement = native.append(bucket, null, b4a.alloc(32, 0xdd));
      if (original.size !== replacement.size || Number(fileNumber) !== Number(fileNumber + 1n) ||
          !b4a.equals(original.identity.subarray(0, 8), replacement.identity.subarray(0, 8)) ||
          original.identity[8] + 1 !== replacement.identity[8] ||
          !b4a.equals(original.identity.subarray(9), replacement.identity.subarray(9))) {
        throw new Error('Fixture identities must differ only in the low file-number bits');
      }
      let refused = false;
      try { cache.has(receipt('a'), now + hour); }
      catch (error) { if (error.code !== 'ESTALE') throw error; refused = true; }
      if (!refused || !cache.ids.has(receipt('a'))) throw new Error('Same-size replacement dropped a live receipt');
    } finally { cache.close(); }
  },
  withoutStorage() {
    const platform = os.platform;
    const lstat = fs.lstatSync;
    try {
      os.platform = () => 'win32';
      for (const ino of [7, Number(2n ** 53n + 3n)]) {
        const directory = path.join(root, 'absent-' + ino);
        let touched = false;
        fs.lstatSync = (...args) => {
          touched = true;
          return Object.assign(lstat(...args), { dev: 1, ino });
        };
        const env = { NACRE_SIDECAR_SOCKET: 'fixture', NACRE_SIDECAR_SECRET: '12'.repeat(32) };
        for (const start of [
          () => new SeenCache(100, 3 * hour, { directory }).prepare(now),
          () => new Transport({
            dataDir: directory,
            nativeSeen: { generation() { throw new Error('Storage pipe closed'); } },
          }, () => {}),
          () => startSidecar({
            env, unsetEnv: key => { delete env[key]; },
            connect() { throw new Error('Connection attempted without native storage'); },
          }),
        ]) {
          try { start(); }
          catch (error) {
            if (error.code === 'ENOTSUP' && error.message === 'Windows seen storage requires the native supervisor') continue;
            throw error;
          }
          throw new Error('Windows started without native storage');
        }
        if (touched || fs.existsSync(directory)) throw new Error('Windows checked or created storage before refusing');
      }
    } finally {
      os.platform = platform;
      fs.lstatSync = lstat;
    }
  },
  entries() {
    const directory = fixture('entries');
    const cache = new SeenCache(100, 3 * hour, { directory, native: new SeenStorageFixture() });
    try {
      for (let i = 0; i < 65; i++) fs.writeFileSync(path.join(directory, `unrelated-${i}`), '');
      cache.prepare(now);
      if (fs.readdirSync(directory).filter(name => name.startsWith('unrelated-')).length !== 65) {
        throw new Error('Unknown entry removed');
      }
    } finally { cache.close(); }
  },

};
try {
  const selected = Bare.argv.at(-1);
  if (selected === '--pipe') {
    const native = new WindowsSeenFiles(1_000_000);
    const generation = native.generation();
    if (generation.pid !== 9001 || generation.created !== 'fedcba9876543210' || generation.token !== 'fe'.repeat(16) ||
        native.generation() !== generation) {
      throw new Error('Native launch identity was narrowed');
    }
    const original = native.stat('seen-100.bin');
    if (original.size !== 32 || b4a.toString(original.identity, 'hex') !== 'ef'.repeat(24)) {
      throw new Error('Native bucket identity was narrowed');
    }
    let busy = false;
    try { native.append('seen-100.bin', original, b4a.alloc(32, 0x11)); }
    catch (error) { busy = error.code === 'EBUSY'; }
    if (!busy) throw new Error('Native refusal lost its type');
    const appended = native.append('seen-100.bin', original, b4a.alloc(32, 0x11));
    if (appended.size !== 64 || !b4a.equals(appended.identity, original.identity)) {
      throw new Error('Native append changed identity');
    }
    native.remove('seen-100.bin', appended);
  } else if (Object.hasOwn(probes, selected)) probes[selected]();
  else for (const probe of Object.values(probes)) probe();
} finally { fs.rmSync(root, { recursive: true, force: true }); }
console.log('Seen recovery tests passed');
