import crypto from 'bare-crypto';
import b4a from 'b4a';
import fs from 'bare-fs';
import path from 'bare-path';
import os from 'bare-os';
import process from 'bare-process';
import { integer } from './channel-options.js';
import { NATIVE_SEEN_REQUIRED, seenResourceError } from '../../src/windows-seen.js';
import { ensureWindowsDirectory, openPrivateRead, windowsLstat } from '../../src/private-file.js';

const HOUR = 3_600_000;
const HASH_BYTES = 32;
const MAX_IDS = 20_000;
// A regression up to this many hours keeps writing to the newer bucket.
// Beyond it, newer buckets are treated as a corrected forward clock step.
const FUTURE_HOURS = 1;

// Scope new caches to the transport channel. A public channel cannot reserve
// IDs on a channel with stronger admission requirements.
export function seenKey(payload, scope, verified) {
  const { channel, id } = payload;
  if (typeof id !== 'string' || !id || id.length > 512 || b4a.byteLength(id) > 512) return null;
  const from = payload.from;
  // Version 1 emits hex. Also accept the JSON Buffer representation recognized
  // by the legacy signer. Isolate transport handshakes from application IDs.
  let author = '';
  if (typeof from === 'string' && from.length <= 128) author = from.trim().toLowerCase();
  else if (from?.type === 'Buffer' && Array.isArray(from.data) && from.data.length === 32) {
    if (!from.data.every(byte => Number.isInteger(byte) && byte >= 0 && byte <= 255)) return null;
    author = b4a.toString(b4a.from(from.data), 'hex');
  } else if (from != null) return null;
  const control = payload.message?.control;
  const kind = control === 'auth' || control === 'welcome' ? control : '';
  return crypto.createHash('sha256').update(JSON.stringify(['receipt-v2', scope, verified, channel, author, kind, id])).digest('hex');
}

function sameFile(expected, actual) {
  return expected && actual && expected.dev === actual.dev && expected.ino === actual.ino;
}

function readRange(fd, offset, length) {
  const data = b4a.alloc(length);
  let read = 0;
  while (read < length) {
    const count = fs.readSync(fd, data, read, length - read, offset + read);
    if (!count) throw new Error('Seen file changed during read');
    read += count;
  }
  return data;
}

// Linux O_NOFOLLOW differs by architecture (asm/fcntl.h). x86, RISC-V,
// s390x and LoongArch use the generic value. ARM and PowerPC use 0100000,
// where the generic value means O_LARGEFILE (arm) or O_DIRECT (powerpc).
const LINUX_NOFOLLOW = {
  x64: 0x20000, ia32: 0x20000, riscv64: 0x20000, s390x: 0x20000, loong64: 0x20000,
  arm: 0x8000, arm64: 0x8000, ppc: 0x8000, ppc64: 0x8000
};

// The bundled Bare fs omits O_EXCL and O_NOFOLLOW from its JS constants.
// Use the platform open(2) flags there. Fail closed on unlisted platforms
// and architectures (MIPS, SPARC, Alpha and PA-RISC use other values).
export function openFlags(constants = fs.constants, platform = os.platform(), arch = os.arch()) {
  const { O_EXCL, O_NOFOLLOW, O_NONBLOCK } = constants;
  if (platform === 'win32' && O_EXCL) return { exclusive: O_EXCL, safe: 0 };
  if ((platform === 'darwin' || platform === 'linux') && O_EXCL && O_NOFOLLOW && O_NONBLOCK) {
    return { exclusive: O_EXCL, safe: O_NOFOLLOW | O_NONBLOCK };
  }
  if (platform === 'darwin') return { exclusive: 0x800, safe: 0x100 | 0x4 };
  if (platform === 'linux' && Object.hasOwn(LINUX_NOFOLLOW, arch)) {
    return { exclusive: 0x80, safe: LINUX_NOFOLLOW[arch] | 0x800 };
  }
  throw new Error('Private seen storage requires safe POSIX open flags');
}

// One random value per loaded module, i.e. per process. A lock that names
// this process ID with another value was left by an earlier process that had
// the same ID, as happens after a container restart.
const PROCESS_TOKEN = b4a.toString(crypto.randomBytes(16), 'hex');
const LOCK_LEFTOVER = /^\.writer\.lock-[0-9a-f]{32}\.(?:tmp|stale)$/;
// The map retains a hex key, timestamp, map metadata and a pending file
// record. Charge this estimate plus the actual read buffers before retaining
// the records. The native job also applies its measured commit limit.
const RECEIPT_MEMORY = 256;
const SCAN_ENTRY_MEMORY = 256;
const SCAN_SECONDS = 15;

function processId() {
  return globalThis.process?.pid ?? os.pid();
}

// Signal 0 checks for existence only. EPERM means the process exists.
function processAlive(pid) {
  try {
    if (globalThis.process?.kill) globalThis.process.kill(pid, 0);
    else os.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code !== 'ESRCH';
  }
}

function lockHeld(message) {
  const error = new Error('EEXIST: ' + message);
  error.code = 'EEXIST';
  return error;
}

function randomHex() {
  return b4a.toString(crypto.randomBytes(16), 'hex');
}

class HourFiles {
  constructor(config) {
    if (typeof config?.directory !== 'string' || !config.directory.trim()) throw new TypeError('Expected seenPersistence.directory');
    for (const key of Object.keys(config)) {
      if (!['directory', 'hours', 'maxFileBytes', 'native'].includes(key)) throw new TypeError(`Unknown seenPersistence option: ${key}`);
    }
    this.windows = os.platform() === 'win32';
    this.native = config.native ?? null;
    if (this.windows && !this.native) throw seenResourceError('ENOTSUP', NATIVE_SEEN_REQUIRED);
    this.directory = path.resolve(config.directory);
    this.hours = integer(config.hours ?? 3, 'hours', 1, 24);
    const bytes = integer(config.maxFileBytes ?? 65_536, 'maxFileBytes', HASH_BYTES, 262_144);
    this.capacity = Math.floor(bytes / HASH_BYTES) * HASH_BYTES;
    this.flags = openFlags();
    this.uid = this.windows ? null : globalThis.process?.geteuid?.() ?? os.userInfo().uid;
    this.lockPath = path.join(this.directory, '.writer.lock');
    this.lock = null;
    this.generation = null;
    this.buckets = new Map();
    this.directoryFd = null;
    this.hour = null;
    this.highWater = 0;
    this.active = null;
  }

  file(hour) { return path.join(this.directory, `seen-${hour}.bin`); }

  lstat(file) { return this.windows ? windowsLstat(file) : fs.lstatSync(file); }
  fstat(fd) { return fs.fstatSync(fd); }
  owned(stat) { return this.windows || stat.uid === this.uid; }

  checkDirectory() {
    const stat = this.lstat(this.directory);
    if (!stat.isDirectory() || (!this.windows && (stat.uid !== this.uid || (stat.mode & 0o077))) ||
        (this.directoryFd !== null && !sameFile(this.fstat(this.directoryFd), stat))) throw new Error('Expected a private, owner-only seen directory');
    if (this.lock) {
      const current = this.windows
        ? this.readLock(this.lockPath).owner?.token === this.lock.owner.token
        : sameFile(this.lock.stat, this.lstat(this.lockPath));
      if (!current) throw new Error('Seen writer lock changed');
    }
    return stat;
  }

  acquire() {
    if (this.native) {
      this.generation = this.native.generation();
      if (this.generation.pid !== processId()) throw new Error('Seen writer process differs from the launch');
    }
    if (this.windows) {
      ensureWindowsDirectory(this.directory);
    } else fs.mkdirSync(this.directory, { recursive: true, mode: 0o700 });
    const parent = this.checkDirectory();
    if (!this.windows) this.directoryFd = fs.openSync(this.directory, fs.constants.O_RDONLY | this.flags.safe);
    try {
      if (!this.windows && !sameFile(parent, this.checkDirectory())) throw new Error('Seen directory changed before locking');
      this.lock = this.takeLock();
      this.checkDirectory();
    } catch (error) {
      if (this.directoryFd !== null) fs.closeSync(this.directoryFd);
      this.directoryFd = null;
      this.lock = null;
      throw error;
    }
  }

  // The lock is a private directory holding an owner record. It is created
  // complete under a random name and renamed into place. A rename onto an
  // existing, non-empty lock fails on both supported runtimes, so the lock
  // is never visible without its owner. A lock is reclaimed only when its
  // record proves it is stale. On Windows the supervisor reconciles
  // locks from other processes under its native lease after reaping the job.
  takeLock() {
    for (let attempt = 0; attempt < 3; attempt++) {
      const token = this.generation?.token ?? randomHex();
      const owner = this.generation ?? { version: 1, pid: processId(), host: os.hostname(), process: PROCESS_TOKEN, token };
      const temp = path.join(this.directory, `.writer.lock-${token}.tmp`);
      fs.mkdirSync(temp, { mode: 0o700 });
      let created;
      try {
        if (this.windows) {
          if (!this.lstat(temp).isDirectory()) throw new Error('Expected a seen lock directory');
          this.checkDirectory();
        }
        const data = b4a.from(JSON.stringify(owner));
        const file = path.join(temp, 'owner');
        const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | this.flags.exclusive;
        const fd = fs.openSync(file, flags | this.flags.safe, 0o600);
        try {
          if (this.windows) {
            // Exclusive creation in the new lock directory, under the
            // supervisor's lease. Reopening the lock verifies its token.
            const opened = this.fstat(fd);
            if (!opened.isFile() || opened.nlink !== 1 || opened.size !== this.regular(file).size) {
              throw new Error('Expected a single-link regular seen lock record');
            }
            this.checkDirectory();
          }
          if (fs.writeSync(fd, data, 0, data.length, 0) !== data.length) throw new Error('Incomplete seen lock record');
          if (this.native) fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        if (!this.windows) created = this.lstat(temp);
        this.checkDirectory();
        if (!this.exists(this.lockPath)) {
          try {
            fs.renameSync(temp, this.lockPath);
          } catch (error) {
            if (!this.exists(this.lockPath)) throw error;
          }
        }
      } finally {
        if (this.exists(temp)) this.removeLock(temp);
      }
      let held;
      try {
        held = this.readLock(this.lockPath);
      } catch (error) {
        if (error?.code === 'ENOENT') continue; // Released meanwhile.
        throw error;
      }
      if (held.owner?.token === token && (this.windows || sameFile(held.stat, created))) return held;
      if (!this.stale(held.owner)) {
        throw lockHeld(held.owner
          ? `seen directory is locked by process ${held.owner.pid} on ${held.owner.host}`
          : 'seen directory has an unidentified writer lock');
      }
      this.reclaim(held);
    }
    throw lockHeld('seen directory lock is contended');
  }

  exists(file) {
    try {
      this.lstat(file);
      return true;
    } catch (error) {
      if (error?.code === 'ENOENT') return false;
      throw error;
    }
  }

  readLock(dir) {
    const stat = this.lstat(dir);
    if (!stat.isDirectory() || !this.owned(stat)) return { stat, owner: null };
    const file = path.join(dir, 'owner');
    let fd;
    try {
      fd = this.windows ? openPrivateRead(file, 'win32') : fs.openSync(file, fs.constants.O_RDONLY | this.flags.safe);
    } catch (error) {
      if (error?.code === 'ENOENT') return { stat, owner: null };
      throw error;
    }
    try {
      const info = this.fstat(fd);
      if (!info.isFile() || Number(info.nlink) !== 1 || !this.owned(info) || info.size > 1024) return { stat, owner: null };
      const bytes = readRange(fd, 0, Number(info.size));
      let owner;
      try { owner = JSON.parse(b4a.toString(bytes)); }
      catch (error) {
        if (error instanceof SyntaxError) return { stat, owner: null };
        throw error;
      }
      const valid = Number.isSafeInteger(owner?.pid) && owner.pid > 0 &&
        (owner.version === 1 && typeof owner.host === 'string' && typeof owner.process === 'string' && typeof owner.token === 'string' ||
         owner.version === 2 && /^[0-9a-f]{16}$/.test(owner.created) && /^[0-9a-f]{32}$/.test(owner.token));
      return { stat, owner: valid ? owner : null };
    } finally {
      fs.closeSync(fd);
    }
  }

  stale(owner) {
    if (!owner || this.native || owner.version !== 1 || owner.host !== os.hostname()) return false;
    if (owner.pid === processId()) return owner.process !== PROCESS_TOKEN;
    if (this.windows) return false;
    return !processAlive(owner.pid);
  }

  // Move the stale lock aside atomically, then confirm it is the one that was
  // inspected. If another process replaced it first, put that lock back.
  reclaim(held) {
    const trash = path.join(this.directory, `.writer.lock-${randomHex()}.stale`);
    try {
      fs.renameSync(this.lockPath, trash);
    } catch (error) {
      if (error?.code === 'ENOENT') return;
      throw error;
    }
    const moved = this.readLock(trash);
    if (moved.owner?.token !== held.owner.token || (!this.windows && !sameFile(moved.stat, held.stat))) {
      try { fs.renameSync(trash, this.lockPath); } catch { /* The displaced owner fails closed. */ }
      throw lockHeld('seen directory lock changed during recovery');
    }
    this.removeLock(trash);
  }

  removeLock(dir) {
    const stat = this.lstat(dir);
    if (!stat.isDirectory() || !this.owned(stat)) throw new Error('Expected an owned seen lock directory');
    const owner = path.join(dir, 'owner');
    if (this.exists(owner)) {
      if (!this.lstat(owner).isFile()) throw new Error('Expected a regular seen lock record');
      fs.unlinkSync(owner);
    }
    fs.rmdirSync(dir);
  }

  close() {
    try {
      if (this.lock) {
        this.checkDirectory();
        // Release by rename first. An interrupted cleanup leaves only a
        // leftover name, never an ownerless lock.
        const trash = path.join(this.directory, `.writer.lock-${this.generation?.token ?? randomHex()}.stale`);
        fs.renameSync(this.lockPath, trash);
        this.removeLock(trash);
      }
    } finally {
      if (this.directoryFd !== null) fs.closeSync(this.directoryFd);
      this.directoryFd = null;
      this.lock = this.hour = this.active = null;
      this.buckets.clear();
    }
  }

  regular(file) {
    const stat = this.lstat(file);
    if (!stat.isFile() || Number(stat.nlink) !== 1 || !this.owned(stat)) throw new Error('Expected an owned regular seen file');
    return stat;
  }

  open(file, flags, expected) {
    this.checkDirectory();
    const fd = fs.openSync(file, flags | this.flags.safe, 0o600);
    try {
      const stat = this.regular(file);
      const opened = this.fstat(fd);
      if (!opened.isFile() || opened.nlink !== 1 || !this.owned(opened) ||
          !sameFile(stat, opened) || (expected && !sameFile(stat, expected))) {
        throw new Error('Seen file identity changed');
      }
      this.checkDirectory();
      return fd;
    } catch (error) {
      fs.closeSync(fd);
      throw error;
    }
  }

  matchesBucket(stat, expected) {
    return Boolean(stat.identity && expected?.identity) && b4a.equals(stat.identity, expected.identity);
  }

  replace(file, data, expected) {
    const temp = path.join(this.directory, 'seen-compact-' + randomHex() + '.tmp');
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | this.flags.exclusive;
    const fd = this.open(temp, flags);
    let identity;
    try {
      identity = this.fstat(fd);
      if (fs.writeSync(fd, data, 0, data.length, 0) !== data.length) throw new Error('Incomplete compaction');
      identity = this.fstat(fd);
      this.checkDirectory();
      if (!sameFile(this.regular(temp), identity)) throw new Error('Seen file changed before compaction');
      const target = expected ? sameFile(this.regular(file), expected) : !this.exists(file);
      if (!target) throw new Error('Seen file changed before compaction');
      fs.renameSync(temp, file);
      return identity;
    } catch (error) {
      this.checkDirectory();
      if (this.exists(temp) && sameFile(this.regular(temp), identity)) fs.unlinkSync(temp);
      throw error;
    } finally {
      fs.closeSync(fd);
    }
  }

  rotate(observed, ids, maxIds) {
    if (this.hour !== null && observed <= this.hour && observed + FUTURE_HOURS >= this.hour) return;
    const acquiring = !this.lock;
    if (acquiring) this.acquire();
    try {
      if (this.native) return this.reloadNative(observed, ids);
      this.reload(observed, ids, maxIds);
    } catch (error) {
      if (acquiring) this.close();
      throw error;
    }
  }

  scan() {
    const files = [];
    const cleanup = [];
    const leftovers = [];
    const dir = fs.opendirSync(this.directory);
    try {
      const allowance = Math.floor(os.freemem() / 4);
      const deadline = process.uptime() + SCAN_SECONDS;
      for (let entry; (entry = dir.readSync());) {
        if (process.uptime() >= deadline) throw seenResourceError('ETIMEDOUT', 'Seen directory scan deadline');
        if ((files.length + cleanup.length + leftovers.length + 1) * SCAN_ENTRY_MEMORY > allowance) {
          throw seenResourceError('ENOMEM', 'Seen directory scan memory allowance');
        }
        const match = /^seen-(0|[1-9]\d{0,11})\.bin$/.exec(entry.name);
        const file = path.join(this.directory, entry.name);
        if (match) files.push({ hour: Number(match[1]), file, stat: this.regular(file) });
        else if (/^seen-compact(?:-[0-9a-f]{32})?\.tmp$/.test(entry.name)) cleanup.push({ file, stat: this.regular(file) });
        else if (LOCK_LEFTOVER.test(entry.name)) leftovers.push(file);
      }
    } finally {
      dir.closeSync();
    }
    files.sort((a, b) => b.hour - a.hour);
    return { files, cleanup, leftovers };
  }

  // Lock names left by an interrupted acquire, release or recovery. Remove
  // only those whose owner record names a process that has exited.
  removeLeftover(dir) {
    try {
      const { owner } = this.readLock(dir);
      if (this.stale(owner)) this.removeLock(dir);
    } catch { /* Keep it for a later scan. */ }
  }

  // Move receipts from buckets ahead of the observed hour into that hour,
  // oldest first, so the newest receipts survive the file capacity. They then
  // age out with ordinary hourly retention.
  rehome(future, current, observed) {
    const parts = [];
    for (const item of [current, ...future.sort((a, b) => a.hour - b.hour)]) {
      if (!item) continue;
      const size = Number(item.stat.size);
      const aligned = size - size % HASH_BYTES;
      const keep = Math.min(this.capacity, aligned);
      if (!keep) continue;
      const fd = this.open(item.file, fs.constants.O_RDONLY, item.stat);
      try {
        parts.push(readRange(fd, aligned - keep, keep));
      } finally {
        fs.closeSync(fd);
      }
    }
    const merged = b4a.concat(parts);
    if (merged.length) this.replace(this.file(observed), merged.subarray(Math.max(0, merged.length - this.capacity)), current?.stat);
    for (const { file, stat } of future) {
      this.checkDirectory();
      if (!sameFile(this.regular(file), stat)) throw new Error('Seen file changed before recovery');
      fs.unlinkSync(file);
    }
  }

  reload(observed, ids, maxIds) {
    this.checkDirectory();
    let { files, cleanup, leftovers } = this.scan();
    const previous = files.find(item => item.hour === this.highWater)?.stat;
    if (this.active && !sameFile(previous, this.active)) {
      throw new Error('Active seen file identity changed');
    }
    for (const dir of leftovers) this.removeLeftover(dir);
    if (Math.max(this.highWater, files[0]?.hour ?? 0) > observed + FUTURE_HOURS) {
      this.rehome(files.filter(item => item.hour > observed), files.find(item => item.hour === observed), observed);
      this.highWater = 0;
      this.active = null;
      ({ files, cleanup } = this.scan());
    }
    const hour = Math.max(observed, this.highWater, files[0]?.hour ?? 0);
    let remaining = maxIds;
    let active = null;
    const recent = [];
    for (const item of files) {
      const { file, stat } = item;
      if (item.hour <= hour - this.hours) {
        // A regressed clock may load receipts but may never prune buckets.
        if (observed >= hour) cleanup.push(item);
        continue;
      }
      const size = Number(stat.size);
      const aligned = size - size % HASH_BYTES;
      const keep = Math.min(this.capacity, aligned);
      const fd = this.open(file, fs.constants.O_RDONLY, stat);
      try {
        const length = Math.min(remaining * HASH_BYTES, keep);
        if (length) recent.push([item.hour, readRange(fd, aligned - length, length)]);
        remaining -= length / HASH_BYTES;
        if (size !== keep) {
          const compact = readRange(fd, aligned - keep, keep);
          item.stat = this.replace(file, compact, stat);
          if (item.hour === this.highWater) this.active = item.stat;
        }
      } finally {
        fs.closeSync(fd);
      }
      if (item.hour === hour) active = item.stat;
    }
    for (const { file, stat } of cleanup) {
      this.checkDirectory();
      if (!sameFile(this.regular(file), stat)) throw new Error('Seen file changed before cleanup');
      fs.unlinkSync(file);
      if (file === this.file(this.highWater)) this.active = null;
    }
    ids.clear();
    for (const [n, data] of recent.reverse()) {
      for (let i = 0; i < data.length; i += HASH_BYTES) {
        const key = b4a.toString(data, 'hex', i, i + HASH_BYTES);
        ids.delete(key);
        ids.set(key, n * HOUR);
      }
    }
    this.active = active;
    this.hour = hour;
    this.highWater = hour;
  }

  scanNative() {
    const files = [];
    const directory = fs.opendirSync(this.directory);
    try {
      const allowance = this.native.allowance();
      const deadline = process.uptime() + SCAN_SECONDS;
      for (let entry; (entry = directory.readSync());) {
        if (process.uptime() >= deadline) throw seenResourceError('ETIMEDOUT', 'Seen directory scan deadline');
        const match = /^seen-(0|[1-9]\d{0,11})\.bin$/.exec(entry.name);
        if (!match) continue;
        if ((files.length + 1) * SCAN_ENTRY_MEMORY > allowance) {
          throw seenResourceError('ENOMEM', 'Seen directory scan memory allowance');
        }
        const file = path.join(this.directory, entry.name);
        files.push({ hour: Number(match[1]), file, stat: this.native.stat(file) });
      }
    } finally { directory.closeSync(); }
    return files.sort((a, b) => a.hour - b.hour);
  }

  reloadNative(observed, ids) {
    this.checkDirectory();
    let files = this.scanNative();
    const newest = Math.max(this.highWater, files.at(-1)?.hour ?? 0);
    const regressed = newest > observed + FUTURE_HOURS;
    const hour = regressed ? observed : Math.max(observed, newest);
    const found = new Map(files.map(item => [item.hour, item.stat]));
    for (const [bucket, expected] of this.buckets) {
      const actual = found.get(bucket);
      if (!actual || !this.matchesBucket(actual, expected) || actual.size !== expected.size) {
        throw seenResourceError('ESTALE', 'Live seen bucket changed');
      }
    }
    // Retain the preceding hours as well as the current bucket. A receipt
    // written near the end of its hour must survive the entire window.
    const oldest = Math.min(observed, hour) - this.hours;
    const recent = files.filter(item => item.hour >= oldest);
    const required = recent.reduce((bytes, item) => bytes + Math.ceil(item.stat.size / HASH_BYTES)
      * (RECEIPT_MEMORY + 3 * HASH_BYTES), ids.size * RECEIPT_MEMORY + files.length * SCAN_ENTRY_MEMORY);
    if (required > this.native.allowance()) throw seenResourceError('ENOMEM', 'Seen receipt reload memory allowance');
    for (const item of recent) {
      const length = item.stat.size - item.stat.size % HASH_BYTES;
      if (length !== item.stat.size) item.stat = this.native.truncate(item.file, item.stat, length);
      item.data = this.native.read(item.file, item.stat, 0, length);
    }
    if (regressed) {
      const future = recent.filter(item => item.hour >= observed);
      const current = future.find(item => item.hour === observed);
      const file = this.file(observed);
      const seen = new Set();
      const parts = [];
      const collect = (data, adding) => {
        for (let i = 0; i < data.length; i += HASH_BYTES) {
          const receipt = data.subarray(i, i + HASH_BYTES);
          const key = b4a.toString(receipt, 'hex');
          if (adding && !seen.has(key)) parts.push(receipt);
          seen.add(key);
        }
      };
      if (current) collect(current.data, false);
      for (const item of future) if (item !== current) collect(item.data, true);
      seen.clear();
      const added = b4a.concat(parts);
      const stat = added.length ? this.native.append(file, current?.stat, added) : current?.stat;
      if (stat) this.buckets.set(observed, stat);
      for (const item of future) {
        if (item.hour === observed) continue;
        this.native.remove(item.file, item.stat);
        this.buckets.delete(item.hour);
      }
      files = files.filter(item => item.hour < observed);
      if (stat) files.push({ hour, file, stat, data: b4a.concat(current ? [current.data, added] : [added]) });
    }
    const next = new Map();
    for (const item of files) {
      if (item.hour < oldest) {
        if (observed >= hour) {
          this.native.remove(item.file, item.stat);
          this.buckets.delete(item.hour);
        }
        continue;
      }
      for (let i = 0; i < item.data.length; i += HASH_BYTES) {
        next.set(b4a.toString(item.data, 'hex', i, i + HASH_BYTES), item.hour * HOUR);
      }
    }
    // A replacement or cleanup failure leaves the existing receipt set in
    // memory. Publish the new in-memory view only after all checks succeed.
    this.buckets = new Map(files.filter(item => item.hour >= oldest).map(item => [item.hour, item.stat]));
    this.active = this.buckets.get(hour) ?? null;
    this.hour = this.highWater = hour;
    return next;
  }

  append(key) {
    const file = this.file(this.hour);
    const hash = b4a.from(key, 'hex');
    if (this.native) {
      this.active = this.native.append(file, this.active, hash);
      this.buckets.set(this.hour, this.active);
      return;
    }
    const flags = fs.constants.O_RDWR | (this.active ? 0 : fs.constants.O_CREAT | this.flags.exclusive);
    const fd = this.open(file, flags, this.active);
    try {
      const stat = this.fstat(fd);
      const size = Number(stat.size);
      if (size !== Number(this.active?.size ?? 0)) throw new Error('Seen file size changed');
      if (size + HASH_BYTES > this.capacity) {
        const keep = Math.floor(this.capacity / (2 * HASH_BYTES)) * HASH_BYTES;
        const compact = b4a.concat([readRange(fd, size - keep, keep), hash]);
        this.active = this.replace(file, compact, stat);
      } else {
        if (fs.writeSync(fd, hash, 0, HASH_BYTES, size) !== HASH_BYTES) throw new Error('Incomplete seen record');
        this.active = this.fstat(fd);
      }
    } finally {
      fs.closeSync(fd);
    }
  }
}

export class SeenCache {
  constructor(maxSeen, ttlMs, persistence) {
    this.limit = Math.min(MAX_IDS, Math.max(0, maxSeen));
    this.ttlMs = ttlMs;
    this.ids = new Map();
    this.files = persistence == null ? null : new HourFiles(persistence);
  }

  prepare(now) {
    if (this.files) {
      const reloaded = this.files.rotate(Math.floor(now / HOUR), this.ids, this.limit);
      if (reloaded) this.ids = reloaded;
    } else {
      for (const [id, time] of this.ids) {
        if (time >= now - this.ttlMs) break;
        this.ids.delete(id);
      }
    }
  }

  close() {
    this.files?.close();
    this.ids.clear();
  }

  has(key, now) {
    this.prepare(now);
    return this.ids.has(key);
  }

  remember(key, now) {
    if (!key || (!this.files?.native && !this.limit) || this.has(key, now)) return;
    if (this.files?.native && (this.ids.size + 1) * RECEIPT_MEMORY > this.files.native.allowance()) {
      throw seenResourceError('ENOMEM', 'Seen receipt memory allowance');
    }
    if (this.files) {
      try {
        this.files.append(key);
      } catch (error) {
        this.files.hour = null; // Re-scan and recover any partial append on retry.
        throw error;
      }
    }
    this.ids.set(key, now);
    if (!this.files?.native && this.ids.size > this.limit) this.ids.delete(this.ids.keys().next().value);
  }
}
