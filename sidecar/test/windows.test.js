import EventEmitter from 'bare-events';
import fs from 'bare-fs';
import os from 'bare-os';
import path from 'bare-path';
import process from 'bare-process';
import b4a from 'b4a';
import { decodeDomainEnvironment, queueHasRoom, startSidecar } from '../main.js';
import { loadTransportKeys } from '../src/keys.js';
import { FrameDecoder, MAX_FRAME, decodeSidecar, decodeStart, encodeCore, encodeReady, frame } from '../src/nbe.js';
import { openPrivateRead } from '../src/private-file.js';
import { SeenCache } from '../vendor/intercom-sidechannel/seen.js';
import { fixtureDirectory, provisionFixtureKeys } from './compat.test.js';
import { SeenStorageFixture, windowsSeenFixture } from './seen-storage-fixture.js';

function equal(name, observed, expected) {
  console.log(`${name} expected=${expected} observed=${observed}`);
  if (observed !== expected) throw new Error(name);
}

function refusal(action) {
  try { action(); }
  catch (error) { return error.code ?? error.message; }
  return 'accepted';
}

function secretConfiguration() {
  const name = 'NACRE_SIDECAR_SECRET';
  for (const [value, expected] of [['1'.repeat(63), false], ['1'.repeat(64), true],
    ['1'.repeat(65), false], ['1'.repeat(63) + 'g', false]]) {
    let connected = false;
    const env = { [name]: value, NACRE_SIDECAR_SOCKET: 'fixture', NACRE_SIDECAR_NATIVE_SEEN: '1' };
    const result = refusal(() => startSidecar({
      env, unsetEnv: key => { delete env[key]; },
      connect() { connected = true; throw new Error('test connection stopped'); },
    }));
    equal(`win_ipc_secret length=${value.length} hex=${!value.endsWith('g')}`, connected, expected);
    equal('win_ipc_secret result', result, expected ? 'test connection stopped' : 'Invalid sidecar socket configuration');
  }
  for (const [mode, unsetEnv, expected] of [
    ['unchanged', () => {}, 'Secret still in environment'],
    ['throws', () => { throw new Error('clear failed'); }, 'clear failed'],
  ]) {
    const env = { [name]: '1'.repeat(64), NACRE_SIDECAR_SOCKET: 'fixture', NACRE_SIDECAR_NATIVE_SEEN: '1' };
    const result = refusal(() => startSidecar({
      env, unsetEnv, connect() { throw new Error('unexpected connection'); },
    }));
    equal(`win_ipc_secret_clear mode=${mode}`, result, expected);
  }
}

function frameBoundaries() {
  for (const bytes of [MAX_FRAME - 1, MAX_FRAME, MAX_FRAME + 1]) {
    const accepted = bytes <= MAX_FRAME;
    const body = b4a.alloc(bytes - 4, 0x5a);
    const prefix = b4a.alloc(4);
    new DataView(prefix.buffer, prefix.byteOffset, 4).setUint32(0, body.length, true);
    equal(`win_ipc_frame encode bytes=${bytes}`,
      refusal(() => frame(body)), accepted ? 'accepted' : 'Invalid frame length');
    const decoder = new FrameDecoder();
    let received = 0;
    const deliver = decoded => {
      if (!b4a.equals(body, decoded)) throw new Error('Frame body changed');
      received++;
    };
    decoder.push(prefix.subarray(0, 3), deliver);
    const result = refusal(() => decoder.push(prefix.subarray(3), deliver));
    equal(`win_ipc_frame prefix bytes=${bytes}`, result, accepted ? 'accepted' : 'Invalid frame length');
    if (accepted) {
      decoder.push(body.subarray(0, 17), deliver);
      equal(`win_ipc_frame partial deliveries bytes=${bytes}`, received, 0);
      equal(`win_ipc_frame partial finish bytes=${bytes}`, refusal(() => decoder.finish()), 'Truncated frame');
      decoder.push(body.subarray(17), deliver);
      decoder.finish();
      equal(`win_ipc_frame complete deliveries bytes=${bytes}`, received, 1);
    }
    equal(`win_ipc_queue total bytes=${MAX_FRAME + bytes}`,
      queueHasRoom(MAX_FRAME, bytes), accepted);
  }
  for (const bytes of [0, 1, 2]) {
    equal(`win_ipc_frame minimum body bytes=${bytes}`, refusal(() => frame(b4a.alloc(bytes))),
      bytes ? 'accepted' : 'Invalid frame length');
  }
}

async function startAndQueue(accepted) {
  const pipe = new EventEmitter();
  const writes = [];
  let started = 0;
  let joined = 0;
  let unblock;
  const gate = new Promise(resolve => { unblock = resolve; });
  let ended;
  const exit = new Promise(resolve => { ended = resolve; });
  const env = {
    NACRE_SIDECAR_SOCKET: 'fixture',
    NACRE_SIDECAR_SECRET: '12'.repeat(32),
    NACRE_SIDECAR_DATA_DIR: 'fixture',
    NACRE_SIDECAR_OWNER_SID: 'S-1-5-21-1',
    NACRE_SIDECAR_NATIVE_SEEN: '1',
    NACRE_SIDECAR_SEEN_MEMORY: '1000000',
    NACRE_SIDECAR_DOMAINS_COUNT: '1',
    NACRE_SIDECAR_DOMAINS_0: '0000',
    NACRE_SIDECAR_DOMAINS_DIGEST: '96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7',
  };
  pipe.write = (bytes, done) => {
    writes.push(b4a.from(bytes.subarray(4)));
    done();
  };
  pipe.destroy = () => {};
  pipe.remoteCredentials = () => ({
    pid: process.ppid, uid: process.platform === 'win32' ? undefined : os.userInfo().uid,
    sid: env.NACRE_SIDECAR_OWNER_SID,
  });
  startSidecar({
    env, unsetEnv: name => { delete env[name]; },
    socketStat: () => ({ isSocket: () => true, uid: os.userInfo().uid, mode: 0o600 }),
    connect() {
      if ('NACRE_SIDECAR_SECRET' in env) throw new Error('Secret survived connection');
      return pipe;
    },
    createTransport() {
      started++;
      return {
        start: async () => {},
        async join() { joined++; await gate; return true; },
        close: async () => {},
      };
    },
    exit: ended,
  });
  const core = message => pipe.emit('data', frame(encodeCore(message)));
  try {
    pipe.emit('connect');
    const start = decodeStart(writes.shift());
    equal('win_ipc_ready Start carries secret', b4a.equals(start, b4a.alloc(32, 0x12)), true);
    equal('win_ipc_ready before Ready transport creations', started, 0);
    pipe.emit('data', frame(encodeReady(accepted)));
    equal(`win_ipc_ready accepted=${accepted} transport creations`, started, Number(accepted));
    if (!accepted) {
      equal('win_ipc_ready refusal output frames', writes.length, 0);
      equal('win_ipc_ready refusal exit', await exit, 1);
      return;
    }
    for (let request = 1; request <= 257; request++) {
      core({ type: 'Join', request: BigInt(request), channel: 'nacre/1/0/blocks' });
      if ([255, 256, 257].includes(request)) {
        equal(`win_ipc_command submitted=${request} immediate refusals`, writes.length, request > 256 ? 1 : 0);
      }
    }
    equal('win_ipc_command refused handle', decodeSidecar(writes.shift()).request, 257n);
    unblock();
    await new Promise(resolve => setImmediate(resolve));
    equal('win_ipc_command accepted calls', joined, 256);
    const mode = decodeSidecar(writes.shift());
    equal('win_ipc_startup mode log', mode.type === 'Log' && mode.level === 0 && mode.request === 0n && mode.text,
      'Home router mode: off');
    for (let index = 0; index < 256; index++) {
      const ack = decodeSidecar(writes[index]);
      if (ack.status !== 0 || ack.request !== BigInt(index + 1)) throw new Error('Unexpected queued acknowledgement');
    }
    core({ type: 'Join', request: 258n, channel: 'nacre/1/0/blocks' });
    await new Promise(resolve => setImmediate(resolve));
    equal('win_ipc_command after drain retry status', decodeSidecar(writes[256]).status, 0);
    core({ type: 'Shutdown', request: 259n });
    equal('win_ipc_command shutdown exit', await exit, 0);
  } finally {
    unblock();
    pipe.emit('end');
  }
}

const hour = 3_600_000;
const receipt = byte => byte.repeat(64);
const now = 100 * hour;
const base = (directory, native = windowsSeenFixture()) => new SeenCache(100, 3 * hour, { directory, hours: 3, native });

function lockLiveness() {
  // Inject the process-probe result while keeping the production stale decision.
  const platform = os.platform;
  os.platform = () => 'darwin';
  let unix;
  try { unix = base('fixture-not-opened', null); }
  finally { os.platform = platform; }
  const native = base('fixture-not-opened', new SeenStorageFixture());
  native.files.windows = true;
  const pid = process.pid === 100 ? 101 : 100;
  const kill = os.kill;
  os.kill = () => { throw Object.assign(new Error('probe failed'), { code: 'ESRCH' }); };
  try {
    const owner = { version: 1, pid, host: os.hostname(), process: 'other-process' };
    equal('win_seen_lock Unix ESRCH stale', unix.files.stale(owner), true);
    equal('win_seen_lock Windows legacy owner unverified', native.files.stale(owner), false);
    os.kill = () => {};
    equal('win_seen_lock Windows live owner still refused', native.files.stale(owner), false);
  } finally { os.kill = kill; }
}

function seedChecks(root) {
  const directory = path.join(root, 'identities');
  fs.mkdirSync(directory, { mode: 0o700 });
  provisionFixtureKeys(directory);
  const wipe = pair => {
    pair.peer.secretKey.fill(0);
    pair.swarm.secretKey.fill(0);
  };
  wipe(loadTransportKeys(directory));
  const file = path.join(directory, 'keys', 'peer.key');
  const original = fs.readFileSync(file);
  const readSync = fs.readSync;
  try {
    for (const size of [31, 32, 33]) {
      fs.writeFileSync(file, b4a.alloc(size, 0x10));
      equal(`win_seed exact length bytes=${size}`, refusal(() => wipe(loadTransportKeys(directory))),
        size === 32 ? 'accepted' : 'Invalid transport seed');
    }
    fs.writeFileSync(file, original);
    let reads = 0;
    fs.readSync = (fd, out, offset, length, position) => {
      if (out.length === 32) { reads++; length = Math.min(length, 7); }
      return readSync(fd, out, offset, length, position);
    };
    wipe(loadTransportKeys(directory));
    equal('win_seed short reads for two 32-byte seeds at 7 bytes per call', reads, 10);
    fs.readSync = (fd, out, ...args) => out.length === 32 ? 0 : readSync(fd, out, ...args);
    equal('win_seed early EOF', refusal(() => wipe(loadTransportKeys(directory))), 'Incomplete transport seed');
    fs.readSync = readSync;
    const swarm = fs.readFileSync(path.join(directory, 'keys', 'swarm.key'));
    try {
      fs.writeFileSync(file, swarm);
      equal('win_seed identical identities', refusal(() => wipe(loadTransportKeys(directory))),
        'Transport identities must be distinct');
    } finally { swarm.fill(0); }
  } finally {
    fs.readSync = readSync;
    fs.writeFileSync(file, original);
    original.fill(0);
  }
}

function rotatedSeen(root) {
  const directory = path.join(root, 'rotate');
  const native = windowsSeenFixture();
  const cache = base(directory, native);
  try {
    cache.remember(receipt('a'), now);
    const second = base(directory, native);
    try {
      const contender = base(directory);
      try { equal('win_seen_lock concurrent writer', refusal(() => contender.prepare(now)), 'EEXIST'); }
      finally { contender.close(); }
      const ownerPath = path.join(directory, '.writer.lock', 'owner');
      const owner = JSON.parse(fs.readFileSync(ownerPath, 'utf8'));
      cache.close();
      fs.mkdirSync(path.dirname(ownerPath), { mode: 0o700 });
      const previous = native ? { ...owner, token: '00'.repeat(16) } : { ...owner, process: 'earlier-owner' };
      fs.writeFileSync(ownerPath, JSON.stringify(previous), { mode: 0o600 });
      if (native) {
        equal('win_seen_lock supervised writer requires recovery', refusal(() => second.prepare(now)), 'EEXIST');
        // The native Rust test exercises recovery and verifies the owner.
        fs.rmSync(path.dirname(ownerPath), { recursive: true });
      }
      second.prepare(now);
      equal('win_seen_lock restart preserved receipt', second.has(receipt('a'), now), true);
    } finally { second.close(); }
  } finally { cache.close(); }
  for (const elapsed of [3 * hour - 1, 3 * hour, 3 * hour + 1, 4 * hour]) {
    const sample = base(path.join(root, `expiry-${elapsed}`));
    try {
      sample.remember(receipt('a'), now);
      equal(`win_seen_rotation elapsed=${elapsed} ms`, sample.has(receipt('a'), now + elapsed),
        elapsed < (native ? 4 : 3) * hour);
    } finally { sample.close(); }
  }
}

function seenBounds(root) {
  const directory = path.join(root, 'seen-bounds');
  for (const [field, values, min, max] of [
    ['hours', [0, 1, 2, 23, 24, 25], 1, 24],
    ['maxFileBytes', [31, 32, 33, 262143, 262144, 262145], 32, 262144],
  ]) {
    for (const value of values) {
      let accepted = false;
      refusal(() => {
        new SeenCache(100, 3 * hour, { directory, native: windowsSeenFixture(), [field]: value }).close();
        accepted = true;
      });
      equal(`win_seen_config ${field}=${value}`, accepted, value >= min && value <= max);
    }
  }
  for (const count of [19999, 20000, 20001]) {
    equal(`win_seen_memory requested receipts=${count}`, new SeenCache(count, 3 * hour).limit, Math.min(20000, count));
  }

  const cache = base(directory);
  const ownerDirectory = path.join(directory, 'fixture-owner');
  fs.mkdirSync(directory, { mode: 0o700 });
  fs.mkdirSync(ownerDirectory, { mode: 0o700 });
  const file = path.join(ownerDirectory, 'owner');
  const record = JSON.stringify({ version: 1, pid: process.pid, host: os.hostname(), process: 'fixture', token: 'fixture' });
  for (const size of [1023, 1024, 1025]) {
    fs.writeFileSync(file, record.padEnd(size), { mode: 0o600 });
    equal(`win_seen_owner record bytes=${size}`, Boolean(cache.files.readLock(ownerDirectory).owner), size <= 1024);
  }
  for (const count of [63, 64, 65]) {
    const bucketRoot = path.join(root, `seen-scan-${count}`);
    fs.mkdirSync(bucketRoot, { mode: 0o700 });
    // The acquired .writer.lock is one of the enumerated entries.
    for (let i = 1; i < count; i++) fs.writeFileSync(path.join(bucketRoot, `extra-${i}`), '');
    const scan = base(bucketRoot);
    try {
      equal(`win_seen_scan directory entries=${count}`, refusal(() => scan.prepare(now)),
        'accepted');
    } finally { scan.close(); }
  }
}

function compaction(root) {
  const directory = path.join(root, 'compact');
  const bucket = path.join(directory, 'seen-100.bin');
  const cache = new SeenCache(100, 3 * hour, { directory, hours: 3, maxFileBytes: 64 });
  const rename = fs.renameSync;
  try {
    cache.remember(receipt('a'), now);
    equal('win_seen_capacity one receipt bytes', fs.statSync(bucket).size, 32);
    cache.remember(receipt('b'), now);
    equal('win_seen_capacity two receipts bytes', fs.statSync(bucket).size, 64);
    const fd = fs.openSync(bucket, fs.constants.O_RDONLY);
    try {
      // Inject the sharing violation at the rename while holding a reader.
      // Windows native qualification also runs this with a real no-delete-share handle.
      fs.renameSync = (from, to) => {
        if (to === bucket) throw Object.assign(new Error('reader prevents replacement'), { code: 'EBUSY' });
        rename(from, to);
      };
      equal('win_seen_open_bucket third receipt refused', refusal(() => cache.remember(receipt('c'), now)), 'EBUSY');
      const old = b4a.alloc(64);
      equal('win_seen_open_bucket reader bytes', fs.readSync(fd, old, 0, old.length, 0), 64);
      equal('win_seen_open_bucket old bytes', b4a.toString(old, 'hex'), receipt('a') + receipt('b'));
      equal('win_seen_open_bucket temporary files', fs.readdirSync(directory).filter(name => name.endsWith('.tmp')).length, 0);
    } finally {
      fs.renameSync = rename;
      fs.closeSync(fd);
    }
    cache.remember(receipt('c'), now);
    equal('win_seen_open_bucket retry bytes', b4a.toString(fs.readFileSync(bucket), 'hex'), receipt('b') + receipt('c'));
  } finally { cache.close(); }
}

function nativeAppend(blocked) {
  const directory = path.join(process.env.NACRE_TEST_FIXTURE_ROOT, 'held-bucket');
  const bucket = path.join(directory, 'seen-100.bin');
  const cache = base(directory, new SeenStorageFixture());
  try {
    const result = refusal(() => cache.remember(receipt('c'), now));
    equal('win_seen_native_bucket append while handle held', blocked && ['EACCES', 'EBUSY', 'EPERM'].includes(result)
      ? 'sharing violation' : result, blocked ? 'sharing violation' : 'accepted');
    const bytes = fs.readFileSync(bucket);
    equal('win_seen_native_bucket rollback or retry', b4a.toString(bytes, 'hex'),
      blocked ? receipt('a') + receipt('b') : receipt('a') + receipt('b') + receipt('c'));
  } finally { cache.close(); }
}

function privateReadMetadata(root) {
  const file = path.join(root, 'identity-probe');
  const fstat = fs.fstatSync;
  const closeSync = fs.closeSync;
  let closed = 0;
  try {
    fs.fstatSync = fd => Object.assign(fstat(fd), { ino: Number.MAX_SAFE_INTEGER + 2, nlink: 2 });
    fs.closeSync = fd => { closed++; closeSync(fd); };
    equal('win_seed refuses a multi-link descriptor', refusal(() => openPrivateRead(file, 'win32')),
      'Expected a single-link regular file');
    equal('win_seed rejected descriptor closed', closed, 1);
    fs.fstatSync = fd => Object.assign(fstat(fd), { ino: Number.MAX_SAFE_INTEGER + 2 });
    equal('win_seed does not compare the runtime file ID', refusal(() => fs.closeSync(openPrivateRead(file, 'win32'))), 'accepted');
  } finally {
    fs.fstatSync = fstat;
    fs.closeSync = closeSync;
  }
}

function nativeIdentity(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY);
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    const named = fs.lstatSync(file, { bigint: true });
    console.log(`win_bare_file_identity lstat dev=${typeof named.dev} ino=${typeof named.ino} fstat dev=${typeof opened.dev} ino=${typeof opened.ino}`);
    equal('win_bare_file_identity locked runtime exposes numeric fields',
      [opened.dev, opened.ino, named.dev, named.ino].every(value => typeof value === 'number'), true);
  } finally { fs.closeSync(fd); }
}

if (process.argv.includes('--probe-seen-lock')) {
  const directory = process.argv.at(-1);
  const cache = base(directory);
  try {
    equal('live seen writer in another process', refusal(() => cache.prepare(Date.now())), 'EEXIST');
  } finally { cache.close(); }
}
else if (process.argv.includes('--lock-liveness')) {
  try { lockLiveness(); }
  catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
else if (process.argv.includes('--held-bucket-blocked')) nativeAppend(true);
else if (process.argv.includes('--held-bucket-retry')) nativeAppend(false);
else {
  secretConfiguration();
  frameBoundaries();
  const settings = { NACRE_SIDECAR_DOMAINS_COUNT: '1', NACRE_SIDECAR_DOMAINS_0: '0000',
    NACRE_SIDECAR_DOMAINS_DIGEST: '96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7' };
  equal('win_domain_environment valid settings', decodeDomainEnvironment(settings).length, 0);
  settings.NACRE_SIDECAR_DOMAINS_0 = '0001';
  equal('win_domain_environment modified settings', refusal(() => decodeDomainEnvironment(settings)),
    'Invalid domain environment digest');
  await startAndQueue(false);
  await startAndQueue(true);
  lockLiveness();
  const root = fixtureDirectory('nacre-bare-fixtures-');
  try {
    const identityFile = path.join(root, 'identity-probe');
    fs.writeFileSync(identityFile, 'fixture');
    nativeIdentity(identityFile);
    seedChecks(root);
    privateReadMetadata(root);
    rotatedSeen(root);
    seenBounds(root);
    if (process.platform !== 'win32') compaction(root);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
  console.log('Bare sidecar fixture tests passed');
}
