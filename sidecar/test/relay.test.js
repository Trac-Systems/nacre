// Blind relay modes, limits and idle timeout without sockets: the relay
// hooks run against an in-memory swarm, and the sweep against fake streams
// and a moved clock.
import EventEmitter from 'bare-events';
import { Duplex } from 'bare-stream';
import b4a from 'b4a';
import fs from 'bare-fs';
import path from 'bare-path';
import process from 'bare-process';
import { Transport } from '../src/transport.js';
import {
  DEFAULT_RELAY_LIMITS, NacreBlindRelay, RELAY_BACKOFF_CAP_MS, RELAY_BACKOFF_MS, relayLimits, relayList, relayMode,
  relayOptions,
} from '../src/relay.js';
import { relayServiceConfig, writeStatus, STATUS_FILE } from '../src/relay-service.js';
import { hello } from './fixtures/gossip.js';
import { fixtureDirectory, provisionFixtureKeys } from './compat.test.js';
import { windowsSeenFixture } from './seen-storage-fixture.js';

function check(condition, name) { if (!condition) throw new Error(name); }
async function throws(run, name) {
  let failed = false;
  try { await run(); } catch { failed = true; }
  check(failed, name);
}
const key = byte => b4a.alloc(32, byte);
const hex = byte => b4a.toString(key(byte), 'hex');

function stream(remote) {
  const duplex = new Duplex({ read() {}, write(data, encoding, done) { done(null); } });
  duplex.remotePublicKey = remote;
  duplex.rawBytesWritten = 0;
  duplex.rawBytesRead = 0;
  duplex.setKeepAlive = () => {};
  duplex.setTimeout = () => {};
  return duplex;
}

// The surface of Hyperswarm and HyperDHT the relay hooks touch.
class FakeSwarm extends EventEmitter {
  constructor(keyPair) {
    super();
    this.keyPair = keyPair;
    this.connections = new Set();
    this.peers = new Map();
    this.explicitPeers = new Set();
    this.relayThrough = null;
    this.listened = 0;
    this.connect = function connect() { throw new Error('no network'); };
    this.dht = { connect: this.connect, createRawStream: () => stream(key(0)) };
    this.firewall = async () => false;
    this.relayConnection = () => {};
    this.server = { firewall: this.firewall, _relayConnection: this.relayConnection };
  }
  join() {}
  leave() {}
  flush() { return Promise.resolve(); }
  listen() { this.listened++; return Promise.resolve(); }
  joinPeer() {}
  async destroy() {}
}

function limitsAndModes() {
  check(relayLimits(undefined) === DEFAULT_RELAY_LIMITS, 'default limits');
  const limits = relayLimits('256,16,2097152,8388608,120000');
  check(Object.entries(DEFAULT_RELAY_LIMITS).every(([name, value]) => limits[name] === value),
    'launch limits differ from the defaults the core sends');
  for (const invalid of ['', '1,2,3,4', '0,1,1,1,10000', '4,5,1,1,10000', '4,4,2,1,10000',
    '4,4,1,1,9999', '4,4,1,1,10000,1', '4,4,1,1,1e5', '4,4,1,1,-10000', '4,4,1,1,99999999999']) {
    let failed = false;
    try { relayLimits(invalid); } catch { failed = true; }
    check(failed, 'limits accepted ' + invalid);
  }
  const options = relayOptions(limits);
  check(options.maxSessions === 256 && options.maxClients === 512 && options.maxPending === 256 &&
    options.maxSessionsPerPeer === 16 && options.rateBytesPerSecond === 8388608 &&
    options.rateBurstBytes === 16777216 && options.idleTimeoutMs === 120000, 'vendored relay options');
  check(relayMode(undefined) === 0 && relayMode('1') === 1 && relayMode('2') === 2, 'relay modes');
  for (const invalid of ['3', '01', '', 'x']) {
    let failed = false;
    try { relayMode(invalid); } catch { failed = true; }
    check(failed, 'mode accepted ' + invalid);
  }
  check(relayList(undefined).length === 0 && relayList(`${hex(7)},${hex(8)},${hex(7)}`).join() === [hex(7), hex(8)].join(),
    'relay list');
  for (const invalid of [hex(0), '07', `${hex(7)},`, hex(0xab).toUpperCase(), Array(129).fill(hex(7)).join(',')]) {
    let failed = false;
    try { relayList(invalid); } catch { failed = true; }
    check(failed, 'relay list accepted ' + invalid.slice(0, 16));
  }
}

async function transportModes(dir) {
  const dataDir = path.join(dir, 'modes');
  fs.mkdirSync(dataDir, { mode: 0o700 });
  provisionFixtureKeys(dataDir);
  const events = [];
  let swarm;
  const transport = new Transport({
    dataDir, domains: [hello], nativeSeen: windowsSeenFixture(), relayMode: 1, relays: [hex(7)],
  }, event => events.push(event), ({ keyPair }) => (swarm = new FakeSwarm(keyPair)));
  await transport.start();
  const self = b4a.toString(transport.keys.swarm.publicKey, 'hex');
  // Mode 1: a client of its list. It dials directly first; the relay hooks
  // take over only for a peer the swarm marks for relaying.
  check(transport.relay && !transport.relay.options.serve && transport.relay.options.relays.join() === hex(7) &&
    swarm.dht.connect !== swarm.connect && typeof swarm.relayThrough === 'function' && swarm.listened === 0,
  'client mode hooks');
  check(swarm.relayThrough(false) === null && b4a.equals(swarm.relayThrough(true), key(7)), 'relay only when forced');

  // A connection the relay routed reports via_relay and counts as relayed.
  const relayed = stream(key(21));
  transport.relay.routes.set(relayed, hex(7));
  swarm.connections.add(relayed);
  swarm.emit('connection', relayed, { client: true });
  const direct = stream(key(22));
  swarm.emit('connection', direct, { client: false });
  const up = events.filter(event => event.type === 'PeerEvent' && event.up);
  check(up.length === 2 && up[0].via_relay === true && up[1].via_relay === false, 'via_relay on PeerEvent');
  let stats = transport.stats(1n);
  check(stats.peers === 2 && stats.relayed === 1 && stats.outbound === 1, 'Stats relayed');
  relayed.destroy();
  await new Promise(resolve => setTimeout(resolve, 10));
  const down = events.filter(event => event.type === 'PeerEvent' && !event.up);
  check(down.length === 1 && down[0].via_relay === true && transport.stats(2n).relayed === 0, 'relayed peer down');

  // Mode 2 replaces the client with a serving relay that listens on its key.
  check(await transport.setRelay(2, [key(7), key(8), transport.keys.swarm.publicKey, key(0)]) === 0, 'SetRelay 2');
  await transport.relaying;
  const serving = transport.relay;
  check(serving.options.serve && serving.server && swarm.listened === 1 &&
    serving.options.relays.join() === [hex(7), hex(8)].join() && !serving.options.relays.includes(self),
  'serving mode');
  // A relay client's control session is no peer: a serving node holds an
  // inbound stream back until its Hello, and the accepted relay session
  // removes it without any peer event, also when it opens late.
  const about = byte => events.filter(event => event.type === 'PeerEvent' && b4a.equals(event.peer, key(byte)));
  const before = transport.stats(3n).peers;
  const client = stream(key(23));
  swarm.emit('connection', client, { client: false });
  await new Promise(resolve => setTimeout(resolve, 2200));
  check(transport.stats(4n).peers === before && about(23).length === 0, 'relay client reported before its Hello');
  serving.onSession(client);
  check(!transport.connections.has(client) && about(23).length === 0, 'relay client kept as a peer');
  // An inbound peer is reported once its Hello arrives.
  const quiet = stream(key(24));
  swarm.emit('connection', quiet, { client: false });
  check(about(24).length === 0, 'inbound peer reported before its Hello');
  transport._admitted(quiet);
  check(about(23).length === 0, 'relay client reported');
  check(about(24).length === 1 && about(24)[0].up && transport.stats(5n).peers === before + 1, 'inbound peer not reported');
  // An outbound stream of a serving node is reported at once.
  const dialled = stream(key(25));
  swarm.emit('connection', dialled, { client: true });
  check(about(25).length === 1 && about(25)[0].up, 'dialled peer held back');
  for (const done of [client, quiet, dialled]) done.destroy();
  await new Promise(resolve => setTimeout(resolve, 10));
  check(about(23).length === 0 && about(24).length === 2 && about(25).length === 2, 'peer down events');

  // Mode changes leave a surviving direct stream with its own listeners only.
  const survivor = stream(key(26));
  swarm.connections.add(survivor);
  swarm.emit('connection', survivor, { client: true });
  const listeners = survivor.listeners('close').length;
  for (let i = 0; i < 3; i++) {
    for (const mode of [0, 2]) {
      transport.setRelay(mode, [key(7)]);
      await transport.relaying;
    }
  }
  check(survivor.listeners('close').length === listeners, 'close listeners added by mode changes');
  swarm.connections.delete(survivor);
  survivor.destroy();
  await new Promise(resolve => setTimeout(resolve, 10));

  // A new list closes the routes through relays it no longer holds.
  const throughOld = stream(key(27)), throughKept = stream(key(28));
  transport.relay.routes.set(throughOld, hex(7));
  transport.relay.routes.set(throughKept, hex(8));
  for (const connection of [throughOld, throughKept]) {
    swarm.connections.add(connection);
    swarm.emit('connection', connection, { client: true });
  }
  check(transport.relay.clientConnections.size === 2, 'relayed connections tracked');
  transport.setRelay(2, [key(8)]);
  await transport.relaying;
  await new Promise(resolve => setTimeout(resolve, 10));
  check(throughOld.destroyed && !throughKept.destroyed, 'route through a dropped relay kept');
  for (const connection of [throughOld, throughKept]) swarm.connections.delete(connection);
  throughKept.destroy();
  await new Promise(resolve => setTimeout(resolve, 10));

  // Same mode, new list: the relay stays and takes the list.
  check(await transport.setRelay(2, [key(9)]) === 0, 'SetRelay list');
  await transport.relaying;
  check(transport.relay.options.serve && transport.relay.options.relays.join() === hex(9), 'relay list replaced');
  // Mode 0 removes every hook.
  check(await transport.setRelay(0, [key(9)]) === 0, 'SetRelay 0');
  await transport.relaying;
  check(transport.relay === null && swarm.dht.connect === swarm.connect && swarm.relayThrough === null &&
    swarm.server.firewall === swarm.firewall && swarm.server._relayConnection === swarm.relayConnection,
  'direct mode restored');
  check(await transport.setRelay(3, []) === 1 && await transport.setRelay(1, Array(129).fill(key(7))) === 1, 'undefined SetRelay');
  // A serving relay that cannot listen is no change: the previous mode
  // stays, and a retry listens again.
  const listen = swarm.listen;
  const listened = swarm.listened;
  swarm.listen = () => { swarm.listened++; return Promise.reject(new Error('listen failed')); };
  check(await transport.setRelay(2, [key(9)]) === 2, 'failed listen acknowledged');
  check(transport.relay === null && transport.relayMode === 0 && swarm.dht.connect === swarm.connect,
    'failed listen left the serving relay');
  check(await transport.setRelay(1, [key(7)]) === 0 && await transport.setRelay(2, [key(9)]) === 2, 'failed listen from a client');
  check(transport.relay && !transport.relay.options.serve && transport.relayMode === 1, 'client not restored');
  // A listen that never ends is a failed change, within the bound.
  swarm.listen = () => { swarm.listened++; return new Promise(() => {}); };
  const started = Date.now();
  check(await transport.setRelay(2, [key(9)]) === 2 && Date.now() - started < 9000 && transport.relayMode === 1,
    'stalled listen not bounded');
  swarm.listen = listen;
  check(await transport.setRelay(2, [key(9)]) === 0 && transport.relay.options.serve &&
    swarm.listened === listened + 4, 'retry did not listen');
  check(await transport.setRelay(0, []) === 0, 'SetRelay 0 again');

  // Back to a client, then close: the hooks go with the transport.
  check(await transport.setRelay(1, [key(7)]) === 0, 'SetRelay 1');
  await transport.relaying;
  check(transport.relay && !transport.relay.options.serve, 'client again');
  await transport.close();
  check(transport.relay === null && swarm.dht.connect === swarm.connect, 'relay stopped on close');

  // A private pair never relays.
  const pinned = path.join(dir, 'pinned');
  fs.mkdirSync(pinned, { mode: 0o700 });
  provisionFixtureKeys(pinned);
  const privateHello = { ...hello, route: { ...hello.route, net: { network: 4, fork: 0 } } };
  await throws(() => new Transport({
    dataDir: pinned, domains: [privateHello], bootstrap: ['127.0.0.1:1'], localOnly: true,
    privatePeer: hex(9), relayMode: 1, nativeSeen: windowsSeenFixture(),
  }, () => {}, ({ keyPair }) => new FakeSwarm(keyPair)), 'private relay mode accepted');
  await throws(() => new Transport({
    dataDir: pinned, domains: [hello], relayMode: 3, nativeSeen: windowsSeenFixture(),
  }, () => {}, ({ keyPair }) => new FakeSwarm(keyPair)), 'undefined relay mode accepted');
}

// The vendored sweep and the per-session rate, under a moved clock.
async function limitsAndIdle() {
  const limits = { ...DEFAULT_RELAY_LIMITS, sessionBytesPerSecond: 1000, totalBytesPerSecond: 1_000_000, idleTimeoutMs: 10_000 };
  const swarm = new FakeSwarm({ publicKey: key(1) });
  const relay = new NacreBlindRelay({ swarm }, { serve: true, limits });
  await relay.start();
  clearInterval(relay.timer);
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    // One session with a fast and a slow paired stream.
    const fast = { bytesReceived: 0 }, slow = { bytesReceived: 0 };
    const closed = [];
    const link = (raw, name) => ({ stream: raw, destroyPair: error => closed.push([name, error.message]) });
    const session = { _links: new Map([['a', link(fast, 'fast')], ['b', link(slow, 'slow')]]), _pairing: new Map(), destroy() {} };
    relay.sessions.set('control', { peer: hex(5), session, connection: null, activity: now, pending: new Map() });
    for (const raw of [fast, slow]) relay.streams.set(raw, { stream: raw, bytes: 0, activity: now });
    relay.tokens = relay.options.rateBurstBytes;
    relay.lastSweep = now;
    // Within the burst (two seconds of rate) nothing closes.
    fast.bytesReceived = 1500;
    slow.bytesReceived = 10;
    now += 250;
    relay._sweep();
    check(closed.length === 0, 'session closed within its burst');
    // Over its own rate, only the fast session closes.
    fast.bytesReceived = 4000;
    now += 250;
    relay._sweep();
    check(closed.length === 1 && closed[0][0] === 'fast' && /session rate limit/.test(closed[0][1]) &&
      relay.counters.session_rate_limited === 1 && relay.counters.rate_limited === 0, 'per-session rate');
    session._links.delete('a');
    // A silent session is closed after the idle timeout.
    let destroyed = null;
    session.destroy = error => { destroyed = error.message; };
    now += 9_000;
    relay._sweep();
    check(destroyed === null, 'closed before the idle timeout');
    now += 10_000;
    relay._sweep();
    check(closed.some(([name, message]) => name === 'slow' && /idle timeout/.test(message)) &&
      /idle timeout/.test(destroyed) && relay.counters.idle_closed >= 2, 'idle timeout');
    const usage = relay.usage();
    check(usage.clients === 1 && usage.bytes === 4010 && usage.sessions === 0, 'relay usage counts');
  } finally {
    Date.now = realNow;
    relay.sessions.clear();
    relay.streams.clear();
    await relay.stop();
  }
}

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

// A dialled stream that opens and closes only when told.
function dialled(remote) {
  const connection = new EventEmitter();
  connection.remotePublicKey = remote;
  connection.destroyed = false;
  connection.destroy = () => {
    if (connection.destroyed) return;
    connection.destroyed = true;
    connection.emit('close');
  };
  return connection;
}

// A client relay on a swarm whose dials are recorded.
async function dialling(options) {
  const swarm = new FakeSwarm({ publicKey: key(1) });
  const dials = [];
  swarm.dht.connect = (remote, opts) => {
    const connection = dialled(remote);
    dials.push({ connection, opts });
    return connection;
  };
  const relay = new NacreBlindRelay({ swarm }, options);
  relay.setRelays([hex(7)]);
  await relay.start();
  const peer = byte => {
    const info = { forceRelaying: false, attempts: 0 };
    swarm.peers.set(hex(byte), info);
    return info;
  };
  // Dial as Hyperswarm does: through a relay only when the peer is marked.
  const dial = (byte, info) => swarm.dht.connect(key(byte), {
    keyPair: swarm.keyPair, relayThrough: swarm.relayThrough(info.forceRelaying),
  });
  return { swarm, dials, relay, peer, dial };
}

// A direct stream that opens without the peer's Hello fails, and the next
// attempt goes through the relay. A stream whose Hello arrives stays.
async function halfOpen() {
  const { dials, relay, peer, dial } = await dialling({ helloTimeoutMs: 50 });
  try {
    const info = peer(40);
    const silent = dial(40, info);
    check(!dials[0].opts.relayThrough, 'first attempt not direct');
    silent.emit('open');
    await sleep(150);
    check(silent.destroyed && relay.counters.hello_timeouts === 1, 'half-open direct stream kept');
    check(info.forceRelaying === true && relay.counters.direct_failures === 1, 'half-open stream not a failed attempt');
    dial(40, info);
    check(b4a.equals(dials[1].opts.relayThrough, key(7)), 'retry after a half-open stream not relayed');
    const other = peer(41);
    const answered = dial(41, other);
    answered.emit('open');
    relay.admitted(answered);
    await sleep(150);
    check(!answered.destroyed && other.forceRelaying === false, 'stream with a Hello destroyed');
  } finally {
    await relay.stop();
  }
}

// An unreachable relay is tried again only after a growing wait, while the
// peer's direct attempts go on.
async function relayBackoff() {
  const { dials, relay, peer, dial } = await dialling({});
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    const info = peer(42);
    info.forceRelaying = true;
    const relayed = () => !!dials.at(-1).opts.relayThrough;
    // Fail the relay attempt: the next one waits.
    const fail = () => {
      info.forceRelaying = true;
      dial(42, info);
      check(relayed(), 'relay not tried after the wait');
      dials.at(-1).connection.destroy();
      return relay.backoff.get(info).until - now;
    };
    check(fail() === RELAY_BACKOFF_MS, 'first relay wait');
    for (let i = 0; i < 3; i++) {
      info.forceRelaying = true;
      dial(42, info);
      check(!relayed(), 'relay retried during its wait');
      dials.at(-1).connection.destroy();
    }
    now += RELAY_BACKOFF_MS;
    check(fail() === 2 * RELAY_BACKOFF_MS, 'second relay wait');
    let wait = 0;
    for (let i = 0; i < 12; i++) {
      now += RELAY_BACKOFF_CAP_MS;
      wait = fail();
    }
    check(wait === RELAY_BACKOFF_CAP_MS, 'relay wait above its cap');
    // A relayed stream that opens clears the wait.
    now += RELAY_BACKOFF_CAP_MS;
    info.forceRelaying = true;
    const open = dial(42, info);
    open.emit('open');
    open.destroy();
    check(!relay.backoff.has(info), 'opened relay stream kept the wait');
  } finally {
    Date.now = realNow;
    await relay.stop();
  }
}

// A session's rate is one budget for both of its directions.
async function sessionBudget() {
  const limits = { ...DEFAULT_RELAY_LIMITS, sessionBytesPerSecond: 1000, totalBytesPerSecond: 1_000_000 };
  const relay = new NacreBlindRelay({ swarm: new FakeSwarm({ publicKey: key(1) }) }, { serve: true, limits });
  await relay.start();
  clearInterval(relay.timer);
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  try {
    // The two links of one pair, each on its client's control session.
    const up = { bytesReceived: 0 }, down = { bytesReceived: 0 };
    const closed = [];
    const initiator = { isInitiator: true, stream: up, destroyPair: () => closed.push('initiator') };
    const responder = { isInitiator: false, stream: down, destroyPair: () => closed.push('responder') };
    initiator.remote = responder;
    responder.remote = initiator;
    const session = links => ({ _links: new Map(links), _pairing: new Map(), destroy() {} });
    relay.sessions.set('a', { peer: hex(5), session: session([['t', initiator]]), connection: null, activity: now, pending: new Map() });
    relay.sessions.set('b', { peer: hex(6), session: session([['t', responder]]), connection: null, activity: now, pending: new Map() });
    for (const raw of [up, down]) relay.streams.set(raw, { stream: raw, bytes: 0, activity: now });
    relay.tokens = relay.options.rateBurstBytes;
    relay.lastSweep = now;
    up.bytesReceived = 1;
    down.bytesReceived = 1;
    relay._sweep();
    check(relay.counters.bytes === 2 && relay.sessionBudget(initiator).tokens === 1998 &&
      relay.sessionBudget(responder) === relay.sessionBudget(initiator), 'one budget for both directions');
    // Each direction within the burst, both together over it: the session closes once.
    up.bytesReceived = 1200;
    down.bytesReceived = 1200;
    relay._sweep();
    check(closed.length === 1 && relay.counters.session_rate_limited === 1, 'both directions over the session rate');
  } finally {
    Date.now = realNow;
    relay.sessions.clear();
    relay.streams.clear();
    await relay.stop();
  }
}

// A fake blind-relay server: accepted sessions with the decoded pair
// handlers the vendored relay gates.
function fakeServer() {
  return {
    stats: { pairings: { active: 0 } }, _pairing: new Map(),
    accept() {
      const session = new EventEmitter();
      Object.assign(session, {
        _pair: { onmessage() {} }, _unpair: { onmessage() {} }, _pairing: new Set(), _links: new Map(),
        destroy() { session.emit('close'); },
      });
      return session;
    },
    async close() {},
  };
}

// One allowed session needs both of its clients' control connections.
async function oneSession() {
  const limits = { ...DEFAULT_RELAY_LIMITS, maxSessions: 1, maxSessionsPerClient: 1 };
  const relay = new NacreBlindRelay({ swarm: new FakeSwarm({ publicKey: key(1) }) }, { serve: true, limits });
  await relay.start();
  relay.server = fakeServer();
  try {
    const first = stream(key(31)), second = stream(key(32));
    relay._accept(first, key(31));
    relay._accept(second, key(32));
    check(relay.sessions.has(first) && relay.sessions.has(second) && relay.counters.sessions_rejected === 0,
      'second client of a one-session relay refused');
  } finally {
    relay.sessions.clear();
    await relay.stop();
  }
}

async function relayService(dir) {
  const dataDir = path.join(dir, 'service');
  fs.mkdirSync(dataDir, { mode: 0o700 });
  const config = relayServiceConfig({ NACRE_RELAY_DATA_DIR: dataDir, NACRE_RELAY_PORT: '49737' });
  check(config.port === 49737 && config.bootstrap === undefined && config.limits === DEFAULT_RELAY_LIMITS, 'service config');
  check(relayServiceConfig({ NACRE_RELAY_DATA_DIR: dataDir, NACRE_RELAY_BOOTSTRAP: '127.0.0.1:5,127.0.0.1:6' }).bootstrap.length === 2,
    'loopback bootstrap');
  for (const env of [{}, { NACRE_RELAY_DATA_DIR: 'relative' }, { NACRE_RELAY_DATA_DIR: dataDir, NACRE_RELAY_PORT: '0' },
    { NACRE_RELAY_DATA_DIR: dataDir, NACRE_RELAY_PORT: '65536' }, { NACRE_RELAY_DATA_DIR: dataDir, NACRE_RELAY_BOOTSTRAP: 'example.com:5' },
    { NACRE_RELAY_DATA_DIR: dataDir, NACRE_SIDECAR_RELAY_LIMITS: '1,2' }]) {
    let failed = false;
    try { relayServiceConfig(env); } catch { failed = true; }
    check(failed, 'service config accepted ' + JSON.stringify(env));
  }
  writeStatus(dataDir, { version: 1, port: 1, sessions: 2, clients: 3, bytes: 4, updated_ms: 5 });
  writeStatus(dataDir, { version: 1, port: 1, sessions: 6, clients: 3, bytes: 4, updated_ms: 7 });
  const file = path.join(dataDir, STATUS_FILE);
  const status = JSON.parse(b4a.toString(fs.readFileSync(file)));
  check(status.sessions === 6 && fs.readdirSync(dataDir).join() === STATUS_FILE, 'status replaced whole');
  if (process.platform !== 'win32') check((fs.statSync(file).mode & 0o777) === 0o600, 'status file mode');
}

const dir = fixtureDirectory('nacre-relay-');
try {
  limitsAndModes();
  await transportModes(dir);
  await limitsAndIdle();
  await oneSession();
  await halfOpen();
  await relayBackoff();
  await sessionBudget();
  if (process.platform !== 'win32') await relayService(dir);
  console.log('Blind relay modes, limits and idle timeout passed');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
