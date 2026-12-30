import b4a from 'b4a';
import Pipe from 'bare-pipe';
import fs from 'bare-fs';
import crypto from 'bare-crypto';
import os from 'bare-os';
import process from 'bare-process';
import { FrameDecoder, MAX_FRAME, decodeControl, decodeCore, decodeReady, encodeStart, encodeSidecar, frame } from './src/nbe.js';
import { DEFAULT_THROUGHPUT, Transport } from './src/transport.js';
import { NATIVE_SEEN_REQUIRED, WindowsSeenFiles, seenResourceError } from './src/windows-seen.js';
import { runtimeSupported } from './src/runtime.js';
import { relayLimits, relayList, relayMode } from './src/relay.js';
import { startRelayService } from './src/relay-service.js';

const MAX_QUEUE_BYTES = 2 * MAX_FRAME;
const MAX_COMMANDS = 256;
const AUTH_TIMEOUT = 15000;
const OP_TIMEOUT = 10000;

const SEEN_STARTUP_ERRORS = new Map([
  ['EBUSY', 'Seen storage is busy'],
  ['EIO', 'Seen storage I/O failed'],
  ['ENOMEM', 'Seen memory allowance exhausted'],
  ['ENOSPC', 'Seen storage allowance exhausted'],
  ['ESTALE', 'Seen file identity changed'],
  ['EACCES', 'Seen storage access denied'],
  ['EEXIST', 'Seen writer ownership conflict'],
  ['ETIMEDOUT', 'Seen directory scan timed out'],
]);

function configuration(env) {
  const dataDir = env.NACRE_SIDECAR_DATA_DIR;
  if (!dataDir) throw new Error('Missing data directory');
  const rawBootstrap = env.NACRE_SIDECAR_BOOTSTRAP;
  const bootstrap = rawBootstrap === undefined ? undefined : (rawBootstrap ? rawBootstrap.split(',') : []);
  const localOnly = env.NACRE_SIDECAR_LOCAL_ONLY === '1';
  const privatePeer = env.NACRE_SIDECAR_PRIVATE_PEER;
  const homeRouter = env.NACRE_SIDECAR_HOME_ROUTER === '1';
  const throughput = Number(env.NACRE_SIDECAR_THROUGHPUT ?? DEFAULT_THROUGHPUT);
  // Without a relay mode the transport is direct only and ignores a list.
  const mode = relayMode(env.NACRE_SIDECAR_RELAY_MODE);
  const relays = mode === 0 ? [] : relayList(env.NACRE_SIDECAR_RELAYS);
  const limits = relayLimits(env.NACRE_SIDECAR_RELAY_LIMITS);
  const nativeSeen = process.platform === 'win32'
    ? new WindowsSeenFiles(Number(env.NACRE_SIDECAR_SEEN_MEMORY)) : null;
  return {
    dataDir, bootstrap, localOnly, privatePeer, nativeSeen, homeRouter, throughput,
    relayMode: mode, relays, relayLimits: limits,
  };
}

const MAX_DOMAINS = 256;
const MAX_DOMAIN_PACKET = 208;

const DOMAIN_ENV_PREFIX = 'NACRE_SIDECAR_DOMAINS_';

export function decodeDomainEnvironment(env) {
  const count = env[DOMAIN_ENV_PREFIX + 'COUNT'];
  const digest = env[DOMAIN_ENV_PREFIX + 'DIGEST'];
  const maxBytes = 2 + MAX_DOMAINS * (2 + MAX_DOMAIN_PACKET);
  if (!/^[1-9]\d*$/.test(count) || Number(count) > maxBytes ||
      typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) {
    throw new Error('Invalid domain environment metadata');
  }
  let bytes = 0;
  const parts = [];
  for (let i = 0; i < Number(count); i++) {
    const key = DOMAIN_ENV_PREFIX + i;
    const hex = env[key];
    if (typeof hex !== 'string' || !hex.length || hex.length % 2 ||
        key.length + hex.length + 2 > 32767 || /[^0-9a-f]/.test(hex)) {
      throw new Error('Invalid domain environment chunk');
    }
    bytes += hex.length / 2;
    if (bytes > maxBytes) throw new Error('Invalid domain environment length');
    parts.push(b4a.from(hex, 'hex'));
  }
  const payload = b4a.concat(parts, bytes);
  if (bytes < 2 || crypto.createHash('sha256').update(payload).digest('hex') !== digest) {
    throw new Error('Invalid domain environment digest');
  }
  const view = new DataView(payload.buffer, payload.byteOffset, payload.length);
  const domainsCount = view.getUint16(0, true);
  if (domainsCount > MAX_DOMAINS) throw new Error('Invalid domain count');
  const domains = [];
  let offset = 2;
  for (let i = 0; i < domainsCount; i++) {
    if (offset + 2 > payload.length) throw new Error('Truncated domain length');
    const length = view.getUint16(offset, true);
    offset += 2;
    if (length === 0 || length > MAX_DOMAIN_PACKET || offset + length > payload.length) throw new Error('Invalid domain');
    domains.push(decodeControl(payload.subarray(offset, offset + length)));
    offset += length;
  }
  if (offset !== payload.length) throw new Error('Trailing domain bytes');
  return domains;
}

function checkServer(pipe, socketPath, env, socketStat) {
  const parent = process.ppid;
  const peer = pipe.remoteCredentials();
  if (parent <= 0 || peer.pid !== parent) throw new Error('Unexpected server process');
  if (process.platform === 'win32') {
    // bare-pipe reports the named pipe's security descriptor owner on the
    // client endpoint. The supervisor supplies its expected owner SID.
    if (!env.NACRE_SIDECAR_OWNER_SID || peer.sid !== env.NACRE_SIDECAR_OWNER_SID) {
      throw new Error('Unexpected pipe owner');
    }
  } else {
    const uid = os.userInfo().uid;
    const socket = socketStat(socketPath);
    if (peer.uid !== uid || !socket.isSocket() || socket.uid !== uid || (socket.mode & 0o077) !== 0) {
      throw new Error('Unexpected socket owner or permissions');
    }
  }
}

export function queueHasRoom(usedBytes, bytes, usedCommands = 0) {
  return usedBytes + bytes <= MAX_QUEUE_BYTES && usedCommands < MAX_COMMANDS;
}

export function startSidecar({
  env = process.env,
  unsetEnv = name => os.unsetEnv(name),
  connect = socketPath => Pipe.createConnection(socketPath),
  socketStat = file => fs.lstatSync(file),
  createTransport = (config, emit) => new Transport(config, emit),
  exit = code => process.exit(code),
} = {}) {
  if (process.platform === 'win32' && env.NACRE_SIDECAR_NATIVE_SEEN !== '1') {
    throw seenResourceError('ENOTSUP', NATIVE_SEEN_REQUIRED);
  }
  const socketPath = env.NACRE_SIDECAR_SOCKET;
  const hexSecret = env.NACRE_SIDECAR_SECRET;
  if (!socketPath || typeof hexSecret !== 'string' || hexSecret.length !== 64 || /[^a-f0-9]/i.test(hexSecret)) {
    throw new Error('Invalid sidecar socket configuration');
  }
  const secret = b4a.from(hexSecret, 'hex');
  // bare-env's delete trap returns undefined, which throws in strict module
  // code; unset through bare-os directly and confirm it is gone.
  let pipe;
  try {
    unsetEnv('NACRE_SIDECAR_SECRET');
    if (env.NACRE_SIDECAR_SECRET !== undefined) throw new Error('Secret still in environment');
    pipe = connect(socketPath);
  } catch (error) {
    secret.fill(0);
    throw error;
  }

  const decoder = new FrameDecoder(3);
  let phase = 'connecting';
  let transport;
  let starting;
  let stopping = false;
  let startFrame;
  let shutdownTimer;
  const commandTimers = new Set();
  let outputBytes = 0;
  let queuedBytes = 0;
  let queuedCommands = 0;
  let lastRequest = 0n;
  let pending = Promise.resolve();
  const authTimer = setTimeout(() => void stop(1), AUTH_TIMEOUT);

  function write(body, confidential = false, onWritten) {
    let bytes;
    try { bytes = frame(body); }
    finally { if (confidential) body.fill(0); }
    if (!queueHasRoom(outputBytes, bytes.length)) {
      if (confidential) bytes.fill(0);
      void stop(1);
      return;
    }
    outputBytes += bytes.length;
    if (confidential) startFrame = bytes;
    try {
      pipe.write(bytes, error => {
        outputBytes -= bytes.length;
        if (confidential) {
          bytes.fill(0);
          startFrame = undefined;
        }
        if (error) void stop(1);
        else onWritten?.();
      });
    } catch (error) {
      outputBytes -= bytes.length;
      if (confidential) {
        bytes.fill(0);
        startFrame = undefined;
      }
      throw error;
    }
  }

  function send(message, onWritten) {
    if (phase !== 'ready' || stopping) return;
    write(encodeSidecar(message), false, onWritten);
  }

  function ack(request, status, onWritten) {
    send({ type: 'Ack', request, status }, onWritten);
  }

  async function stop(code) {
    if (stopping) return;
    stopping = true;
    clearTimeout(authTimer);
    clearTimeout(shutdownTimer);
    for (const timer of commandTimers) clearTimeout(timer);
    commandTimers.clear();
    secret.fill(0);
    // The supervisor reaps the child even if native teardown stalls.
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try { pipe.destroy(); }
      finally {
        startFrame?.fill(0);
        startFrame = undefined;
        exit(code);
      }
    };
    const timer = setTimeout(finish, 2000);
    try { await transport?.close(); }
    catch { code = 1; }
    finally { finish(); }
  }

  function fatal(text) {
    // The authenticated core receives only fixed failure messages.
    try { send({ type: 'Log', request: 0n, level: 2, text }); }
    finally { void stop(1); }
  }

  async function execute(message) {
    await starting;
    if (stopping || phase !== 'ready') return;
    let ok;
    switch (message.type) {
      case 'Join': ok = await transport.join(message.channel); break;
      case 'Leave': ok = await transport.leave(message.channel); break;
      case 'Publish': ok = transport.publish(message.channel, message.payload); break;
      case 'SendControl': ok = transport.sendControl(message); break;
      case 'AddPeer': ok = transport.addPeer(message.key); break;
      default: throw new Error('Unexpected queued command');
    }
    ack(message.request, ok ? 0 : 1);
  }

  function receive(body) {
    if (stopping) return;
    if (phase === 'awaitingReady') {
      if (!decodeReady(body)) { void stop(1); return; }
      decoder.expectedBody = null;
      clearTimeout(authTimer);
      const domains = decodeDomainEnvironment(env);
      // Key loading, transport construction and network startup all occur only
      // after the core accepts the one-use Start.
      const config = configuration(env);
      transport = createTransport({ ...config, domains }, message => send(message));
      phase = 'ready';
      starting = transport.start().then(() => {
        send({ type: 'Log', request: 0n, level: 0, text: `Home router mode: ${config.homeRouter ? 'on' : 'off'}` });
      });
      starting.catch(error => fatal(SEEN_STARTUP_ERRORS.get(error?.code) ?? 'Transport startup failed'));
      return;
    }
    if (phase !== 'ready') throw new Error('Unexpected startup frame');
    const message = decodeCore(body);
    // Serve echoes a child-local handle. Neither Serve nor Fetch has an
    // Ack. Only an actual remote Data may produce a FetchResult. A missing
    // peer or a busy route leaves the bounded core operation to time out.
    if (message.type === 'Serve') { transport.serve(message); return; }
    // The supervisor allocates its local handles in strictly increasing send order.
    // Refuse stale/reused handles without keeping an unbounded history.
    if (message.request <= lastRequest) throw new Error('Stale request');
    lastRequest = message.request;
    if (message.type === 'Fetch') { transport.fetch(message); return; }
    if (message.type === 'Shutdown') {
      // Preserve the correlated Ack before closing the pipe. Bound a stalled write.
      shutdownTimer = setTimeout(() => void stop(1), 2000);
      ack(message.request, 0, () => void stop(0));
      phase = 'shuttingDown';
      return;
    }
    // Stats can respond while asynchronous join/bootstrap runs.
    if (message.type === 'Stats') { send(transport.stats(message.request)); return; }
    // SetRelay is acknowledged once the change applied or failed.
    if (message.type === 'SetRelay') {
      const request = message.request;
      transport.setRelay(message.mode, message.list).then(status => ack(request, status), () => ack(request, 2));
      return;
    }
    const size = body.length + 4;
    if (!queueHasRoom(queuedBytes, size, queuedCommands)) {
      ack(message.request, 1);
      return;
    }
    queuedCommands++;
    queuedBytes += size;
    const timer = setTimeout(() => void stop(1), OP_TIMEOUT);
    commandTimers.add(timer);
    pending = pending.then(() => execute(message)).catch(() => fatal('Transport command failed')).finally(() => {
      clearTimeout(timer);
      commandTimers.delete(timer);
      queuedCommands--;
      queuedBytes -= size;
    });
  }

  pipe.once('connect', () => {
    if (stopping) return;
    try {
      checkServer(pipe, socketPath, env, socketStat);
      phase = 'awaitingReady';
      try { write(encodeStart(secret), true); }
      finally { secret.fill(0); }
    } catch { void stop(1); }
  });
  pipe.on('data', chunk => {
    try { decoder.push(chunk, receive); }
    catch (error) {
      if (error?.code === 'ENOTSUP' && error.message === NATIVE_SEEN_REQUIRED) console.error(NATIVE_SEEN_REQUIRED);
      void stop(1);
    }
  });
  pipe.on('end', () => {
    try { decoder.finish(); void stop(phase === 'ready' || phase === 'shuttingDown' ? 0 : 1); }
    catch { void stop(1); }
  });
  pipe.on('error', () => void stop(1));
  pipe.on('close', () => void stop(phase === 'ready' || phase === 'shuttingDown' ? 0 : 1));
}

// Failures are intentionally generic; dependency errors can contain arbitrary
// input excerpts. The supervisor also suppresses child stdout/stderr.
// Refuse an outdated runtime before reading any input (see src/runtime.js).
if (import.meta.main) {
  if (!runtimeSupported(Bare.versions)) process.exit(1);
  // `nacre relay serve` runs only the blind relay, with no core connection.
  if (process.env.NACRE_RELAY_SERVICE === '1') {
    startRelayService().catch(() => {
      const bytes = b4a.from('Relay startup failed\n');
      try { fs.writeSync(1, bytes, 0, bytes.length); } catch {}
      process.exit(1);
    });
  } else {
    try { startSidecar(); }
    catch (error) {
      if (error?.code === 'ENOTSUP' && error.message === NATIVE_SEEN_REQUIRED) console.error(NATIVE_SEEN_REQUIRED);
      process.exit(1);
    }
  }
}
