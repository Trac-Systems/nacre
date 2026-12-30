// Real managed Intercom + Protomux with an in-memory framed stream. This
// exercises the production transport wrapper even where sockets are denied.
import EventEmitter from 'bare-events';
import { Duplex } from 'bare-stream';
import b4a from 'b4a';
import fs from 'bare-fs';
import path from 'bare-path';
import { makeSwarm, Transport, MAX_NETWORK_PAYLOAD } from '../src/transport.js';
import { loadTransportKeys } from '../src/keys.js';
import Protomux from 'protomux';
import { PartSlots } from '../src/locator.js';
import { PART_BYTES, decodeSidecar, encodeSidecar, topic, encodeControl } from '../src/nbe.js';
import { gossip, body, hello, locate, page, point, route } from './fixtures/gossip.js';
import { fixtureDirectory, provisionFixtureKeys } from './compat.test.js';
import { windowsSeenFixture } from './seen-storage-fixture.js';

function check(condition, name) { if (!condition) throw new Error(name); }
const tick = () => new Promise(resolve => setTimeout(resolve, 10));

// Like intercom-gator's MemorySwarm: each write boundary is one Protomux
// frame. Discovery is simulated; message encoding, signing, channel opening,
// receipt persistence, and delivery use the actual vendored implementation.
function pair() {
  const streams = [0, 1].map(i => new Duplex({
    read() {},
    write(frame, encoding, done) {
      const copy = b4a.from(frame);
      streams[i].rawBytesWritten += copy.length;
      queueMicrotask(() => {
        if (!streams[1 - i].destroying) {
          streams[1 - i].rawBytesRead += copy.length;
          streams[1 - i].push(copy);
        }
        done(null);
      });
    },
    destroy(error, done) {
      streams[1 - i].destroy();
      done(error);
    },
  }));
  for (const stream of streams) { stream.rawBytesWritten = 0; stream.rawBytesRead = 0; }
  return streams;
}

class MemorySwarm extends EventEmitter {
  constructor(hub, keyPair) {
    super();
    this.hub = hub;
    this.keyPair = keyPair;
    this.connections = new Set();
    this.topics = new Set();
    this.neighbors = new Set();
    // Direct mode 0 must never install relay hooks on these objects.
    this.dht = { connect() { throw new Error('Memory swarm has no DHT'); } };
    this.server = { firewall() { return false; }, _relayConnection() {} };
    this.peers = new Map();
    this.relayThrough = null;
    this.explicitPeers = new Set();
    hub.add(this);
  }
  join(topic) {
    const key = b4a.toString(topic, 'hex');
    this.topics.add(key);
    for (const other of this.hub) {
      if (other === this || !other.topics.has(key) || this.neighbors.has(other)) continue;
      const [left, right] = pair();
      this.connect(other, left, true);
      other.connect(this, right, false);
    }
  }
  connect(other, stream, client) {
    stream.remotePublicKey = other.keyPair.publicKey;
    this.connections.add(stream);
    this.neighbors.add(other);
    stream.once('close', () => {
      this.connections.delete(stream);
      this.neighbors.delete(other);
    });
    this.emit('connection', stream, { client });
  }
  leave(topic) { this.topics.delete(b4a.toString(topic, 'hex')); }
  flush() { return tick(); }
  listen() { throw new Error('Unexpected relay listen'); }
  joinPeer(key) { this.explicitPeers.add(b4a.toString(key, 'hex')); }
  async destroy() {
    this.hub.delete(this);
    for (const stream of this.connections) stream.destroy();
    await tick();
  }
}

class CaptureOptions {
  constructor(options) { this.options = options; }
}

async function checkHomeRouterOptions(dataDir) {
  const serialize = options => JSON.stringify(options, (_, value) => {
    if (value === undefined) return '<undefined>';
    if (value === Infinity) return '<Infinity>';
    return value;
  });
  const loopback = ['127.0.0.1:12345'];
  for (const [bootstrap, localOnly] of [[undefined, false], [loopback, false], [loopback, true]]) {
    for (const homeRouter of [undefined, false, true]) {
      const transport = new Transport({ dataDir, bootstrap, localOnly, homeRouter,
        nativeSeen: windowsSeenFixture() }, () => {}, options => {
        checkSwarmOptions(options, bootstrap, localOnly, homeRouter);
        return new MemorySwarm(new Set(), options.keyPair);
      });
      await transport.close();
    }
  }

  function checkSwarmOptions(options, bootstrap, localOnly, homeRouter) {
    const { options: swarm } = makeSwarm(options, CaptureOptions, CaptureOptions);
    const { options: dht } = swarm.dht;
    const expectedDht = { bootstrap, ...(localOnly ? { host: '127.0.0.1' } : {}) };
    const expectedSwarm = { dht: swarm.dht, keyPair: options.keyPair, maxPeers: 64, maxClientConnections: 16 };
    if (homeRouter) {
      Object.assign(expectedDht, { randomPunchInterval: Infinity, deferRandomPunch: true });
      Object.assign(expectedSwarm, { maxPeers: 32, maxParallel: 3 });
    }
    for (const [actual, expected, name] of [[dht, expectedDht, 'DHT'], [swarm, expectedSwarm, 'Hyperswarm']]) {
      const label = `${name} options in home router mode ${homeRouter}, localOnly=${localOnly}`;
      check(Object.keys(actual).length === Object.keys(expected).length &&
        Object.entries(expected).every(([key, value]) => Object.hasOwn(actual, key) && actual[key] === value),
      label);
      check(b4a.equals(b4a.from(serialize(actual)), b4a.from(serialize(expected))), `${label}: serialized bytes`);
    }
  }
}

async function privateTransportChecks(dir, transports, homeRouter) {
  const bootstrap = ['127.0.0.1:49737', '127.0.0.1:49738'];
  const split = b4a.alloc(32);
  split[0] = 1;
  const local = { ...hello, route: { ...route, fork: 1 }, split };
  const channel = 'nacre/4/1/blocks';
  const optionsSeen = [];
  const hub = new Set();
  let seedsAvailable = true;
  const factory = ({ dhtOptions, keyPair, ...swarmOptions }) => {
    const { options } = makeSwarm({ dhtOptions, keyPair, ...swarmOptions }, CaptureOptions, CaptureOptions);
    const { dht, keyPair: observedKeys, ...observed } = options;
    optionsSeen.push({ dhtOptions: dht.options, publicKey: observedKeys.publicKey, ...observed });
    return new MemorySwarm(seedsAvailable ? hub : new Set(), keyPair);
  };
  const stores = [0, 1].map(i => {
    const dataDir = path.join(dir, 'private-' + homeRouter + '-' + i);
    fs.mkdirSync(dataDir, { mode: 0o700 });
    provisionFixtureKeys(dataDir);
    const keys = loadTransportKeys(dataDir);
    keys.swarm.secretKey.fill(0);
    keys.peer.secretKey.fill(0);
    return { dataDir, key: keys.swarm.publicKey };
  });
  const base = {
    dataDir: stores[0].dataDir, bootstrap, localOnly: true, homeRouter,
    privatePeer: b4a.toString(stores[1].key, 'hex'), domains: [local],
  };
  for (const [label, overrides] of [
    ['missing seeds', { bootstrap: undefined }],
    ['empty seeds', { bootstrap: [] }],
    ['non-loopback seed', { bootstrap: ['192.0.2.1:49737'] }],
    ['disabled loopback', { localOnly: false }],
    ['missing pin', { privatePeer: '' }],
    ['missing domain', { domains: [] }],
    ...[1, 2, 3].map(network => [
      'reserved network ' + network, { domains: [{ ...local, route: { ...local.route, network } }] },
    ]),
  ]) {
    let rejected = false;
    try { new Transport({ ...base, ...overrides }, () => {}, factory); }
    catch { rejected = true; }
    check(rejected && optionsSeen.length === 0, 'private factory accepted ' + label);
  }

  async function launchPair(otherDomain = local) {
    const events = [[], []];
    const participants = [];
    for (let i = 0; i < 2; i++) {
      const domain = i === 0 ? local : otherDomain;
      const remote = stores[1 - i].key;
      const t = new Transport({
        ...base, dataDir: stores[i].dataDir, privatePeer: b4a.toString(remote, 'hex'), domains: [domain],
        nativeSeen: windowsSeenFixture(),
      }, event => events[i].push(event), factory);
      transports.push(t);
      participants.push(t);
      const observed = optionsSeen[optionsSeen.length - 1];
      check(observed.dhtOptions.bootstrap?.join(',') === bootstrap.join(',') &&
        observed.dhtOptions.host === '127.0.0.1' && observed.dhtOptions.nodes?.length === 0,
      'private DHT bootstrap or bind changed');
      check(observed.firewall(stores[i].key) && !observed.firewall(remote) &&
        b4a.equals(observed.publicKey, stores[i].key), 'private swarm identity options changed');
      check(observed.maxPeers === (homeRouter ? 32 : 64) && observed.maxClientConnections === 16 &&
        observed.maxParallel === (homeRouter ? 3 : undefined), 'private swarm limits changed');
      check(observed.dhtOptions.randomPunchInterval === (homeRouter ? Infinity : undefined) &&
        observed.dhtOptions.deferRandomPunch === (homeRouter ? true : undefined), 'private DHT router options changed');
      check(observed.relayThrough === undefined && await t.setRelay(1, []) === 1 && await t.setRelay(2, []) === 1 &&
        !t.side.relayEnabled && t.stats(0n).relayed === 0, 'private relay enabled');
      await t.start();
      check(t.swarm.topics.size === 1 && t.swarm.topics.has(b4a.toString(topic(domain.route), 'hex')),
        'private discovery changed');
      check(!await t.join('nacre/4/0/blocks') && await t.join(channel), 'private branch selection changed');
    }
    return { pair: participants, events };
  }

  const correct = await launchPair();
  const [a, b] = correct.pair;
  const unknown = b4a.alloc(32, 7);
  check(!a.addPeer(unknown) && a.swarm.explicitPeers.size === 0, 'unpinned peer dialed');
  const peersBefore = a.stats(0n).peers;
  const [incoming] = pair();
  incoming.remotePublicKey = unknown;
  a.swarm.emit('connection', incoming, { client: false });
  check(incoming.destroying && !incoming.userData && a.stats(0n).peers === peersBefore &&
    !correct.events[0].some(event => event.peer && b4a.equals(event.peer, unknown)), 'unpinned peer admitted');
  check(a.sendControl({ route: local.route, peer: b.keys.swarm.publicKey, packet: locate }), 'private Locate refused');
  await tick();
  check(correct.events[1].some(event => event.packet?.type === 'Locate'), 'private Locate lost');
  for (const t of correct.pair) await t.close();

  const wrongSplit = b4a.from(split);
  wrongSplit[31] ^= 1;
  for (const wrong of [
    { ...local, split: wrongSplit },
    { ...local, route: { ...local.route, genesis: b4a.alloc(32, 1) } },
  ]) {
    const mismatch = await launchPair(wrong);
    const [left, right] = mismatch.pair;
    if (!left.swarm.connections.size) {
      // Different genesis means different discovery topics. Simulate a dial
      // by the allowed key so the assertion still exercises Hello admission.
      const [x, y] = pair();
      left.swarm.connect(right.swarm, x, true);
      right.swarm.connect(left.swarm, y, false);
    }
    await tick();
    check(mismatch.events.every(list => list.some(e => e.type === 'PeerEvent' && e.up) &&
      !list.some(e => e.type === 'ReceiveControl' || e.type === 'Deliver')), 'mismatched domain admitted');
    check(mismatch.pair.every(t => !t.side.connections.size), 'mismatched domain opened a channel');
    for (const t of mismatch.pair) await t.close();
  }

  seedsAvailable = false;
  const restarted = await launchPair();
  check(optionsSeen.length === 8 && restarted.pair.every(t => t.stats(0n).peers === 0) &&
    restarted.events.every(list => !list.length), 'seed loss widened discovery');
  for (const t of restarted.pair) await t.close();
}

const dir = fixtureDirectory('nacre-b6-');
const hub = new Set();
const transports = [];
const events = [[], []];
try {
  for (let i = 0; i < 2; i++) {
    const dataDir = path.join(dir, String(i));
    fs.mkdirSync(dataDir, { mode: 0o700 });
    provisionFixtureKeys(dataDir);
    // A relay list without a relay mode leaves the transport direct only.
    const transport = new Transport({
      dataDir, domains: [hello], relays: ['07'.repeat(32)], nativeSeen: windowsSeenFixture(),
    }, message => {
      events[i].push(decodeSidecar(encodeSidecar(message)));
    }, ({ dhtOptions, keyPair, ...options }) => {
      check(Object.keys(dhtOptions).join(',') === 'bootstrap' && dhtOptions.bootstrap === undefined &&
        Object.keys(options).sort().join(',') === 'maxClientConnections,maxPeers' &&
        options.maxPeers === 64 && options.maxClientConnections === 16, 'public swarm defaults changed');
      return new MemorySwarm(hub, keyPair);
    });
    transports.push(transport);
    const originalConnect = transport.swarm.dht.connect;
    check(!await transport.join('nacre/4/0/blocks'), 'join before start');
    await transport.start();
    check(await transport.setRelay(0, [b4a.alloc(32, 7)]) === 0 && await transport.setRelay(3, []) === 1, 'SetRelay Ack');
    await transport.relaying;
    check(transport.ready && !transport.relay && transport.swarm.relayThrough === null &&
      transport.swarm.dht.connect === originalConnect && transport.stats(1n).relayed === 0, 'Relay activated');
  }
  const [a, b] = transports;
  check(a.addPeer(b.keys.swarm.publicKey), 'AddPeer failed');
  check(a.addPeer(b.keys.swarm.publicKey) && a.swarm.explicitPeers.size === 1, 'Duplicate AddPeer');
  check(!a.addPeer(a.keys.swarm.publicKey), 'Own peer accepted');
  const channel = 'nacre/4/0/blocks';
  const discovery = b4a.toString(topic(route), 'hex');
  check(a.swarm.topics.size === 1 && a.swarm.topics.has(discovery), 'branch discovery');
  for (const disabled of ['0/relays', '0/providers', '0/micro', '0/conflicts', 'order/ticks', 'order/headers', 'order/notices', 'order/registrations']) {
    const name = 'nacre/4/' + disabled;
    const traffic = a.side.traffic.ownSent;
    check(!await a.join(name) && !await b.join(name) && !await a.leave(name), 'disabled subscription ' + name);
    check(!a.publish(name, gossip()) && !a.side.broadcast(name, { nbe: 'AA' }), 'disabled broadcast ' + name);
    check(!a.side.rebroadcast({ channel: name }), 'disabled forwarding ' + name);
    check(!a.side.channels.has(name) && !b.side.channels.has(name) && traffic === a.side.traffic.ownSent, 'disabled state ' + name);
  }
  check(!await a.join('nacre/4/1/blocks'), 'unconfigured domain');
  check(!a.side._registerChannel(channel) && !a.publish(channel, gossip()), 'implicit subscription');
  check(await a.join(channel) && await b.join(channel), 'Join failed');
  check(a.stats(2n).peers === 1 && b.stats(3n).peers === 1 && a.stats(2n).outbound + b.stats(3n).outbound === 1, 'Stats peer counts');
  check(events[1].some(event => event.type === 'PeerEvent' && event.up && !event.via_relay && b4a.equals(event.peer, a.keys.swarm.publicKey)), 'Noise peer event');
  check(events.every(list => list.some(e => e.type === 'ReceiveControl' && e.packet.type === 'Hello')), 'Hello first');
  check(a.swarm.topics.size === 1 && b.swarm.topics.size === 1, 'extra discovery topic');
  const toB = packet => a.sendControl({ route, peer: b.keys.swarm.publicKey, packet });
  const toA = packet => b.sendControl({ route, peer: a.keys.swarm.publicKey, packet });
  check(!toB(hello), 'second Hello accepted');
  check(!a.sendControl({ route, peer: b.keys.peer.publicKey, packet: locate }), 'wrong peer');
  check(!a.sendControl({ route: { ...route, genesis: a.keys.peer.publicKey }, peer: b.keys.swarm.publicKey, packet: locate }), 'wrong genesis');
  check(!toA(page), 'unsolicited Page');
  check(toB(locate) && toA(locate), 'bidirectional request numbers');
  check(!toB(locate), 'reused remote request');
  await tick();
  check(events[1].some(e => e.packet?.type === 'Locate' && b4a.equals(e.peer, a.keys.swarm.publicKey)), 'locator event');
  check(!toA({ ...page, common: point(3), entries: [point(4)] }), 'wrong anchor');
  check(!toA({ ...page, entries: [point(3), point(4), point(5)] }), 'page beyond limit');
  check(toA(page) && toB(page) && !toA(page), 'page reply or stale echo');
  await tick();
  check(events[0].some(e => e.packet?.type === 'Page' && e.packet.more), 'page event');
  const find = { type: 'Find', request: 9n, kind: 70, anchor: a.keys.peer.publicKey, key: b4a.alloc(32), index: 1n };
  const found = { ...find, type: 'Found', item: null };
  check(toB(find), 'find query');
  await tick();
  check(!toA({ ...found, index: 2n }) && toA(found), 'exact Found selector');
  await tick();
  check(events[0].some(e => e.packet?.type === 'Found' && e.packet.item === null), 'found event');

  const get = { request: 21n, kind: 6, id: b4a.alloc(32, 7), offset: 0n, length: PART_BYTES };
  const fetch = { type: 'Fetch', request: get.request, route, get, peers_hint: [b.keys.swarm.publicKey] };
  const wrongRoute = { ...route, genesis: get.id };
  for (const bad of [{ ...fetch, request: 1n }, { ...fetch, peers_hint: [b.keys.peer.publicKey] },
    { ...fetch, route: wrongRoute }, { ...fetch, get: { ...get, kind: 60 } }, { ...fetch, get: { ...get, kind: 9 } }]) {
    check(!a.fetch(bad), 'wrong fetch or unadvertised kind');
  }
  for (const [i, query] of [get, { ...get, request: 22n, offset: BigInt(PART_BYTES), length: 1 },
    { ...get, request: 23n, kind: 58, length: 3500 }, { ...get, request: 24n, kind: 59, length: 4700 }].entries()) {
    const request = { ...fetch, request: query.request, get: query };
    check(a.fetch(request) && !a.fetch(request) && a.stats(1n).in_flight === 1, 'Fetch correlation');
    await tick();
    const pending = events[1].filter(e => e.type === 'ServeRequest');
    const event = pending[i];
    check(pending.length === i + 1 && event.request !== 0n && event.get.request === query.request &&
      b4a.equals(event.peer, a.keys.swarm.publicKey), 'ServeRequest event');
    const content = i < 2 ? b4a.alloc(query.length, 7) : null;
    const data = { get: event.get, total: content ? BigInt(PART_BYTES + 1) : 0n, content };
    const serve = { type: 'Serve', request: event.request, route, peer: event.peer, data };
    for (const bad of [{ ...serve, request: event.request + 1n }, { ...serve, route: wrongRoute },
      { ...serve, peer: a.keys.peer.publicKey }, { ...serve, data: { ...data, get: { ...query, kind: 60 } } },
      { ...serve, data: { ...data, get: { ...query, id: a.keys.peer.publicKey } } }]) {
      check(!b.serve(bad), 'wrong Serve echo');
    }
    check(b.serve(serve) && !b.serve(serve), 'Serve or stale handle');
    await tick();
    const results = events[0].filter(e => e.type === 'FetchResult');
    const result = results[i];
    check(results.length === i + 1 && result.request === query.request && b4a.equals(result.peer, b.keys.swarm.publicKey) &&
      result.data.total === data.total && result.data.get.kind === query.kind && a.stats(1n).in_flight === 0 &&
      (content ? b4a.equals(content, result.data.content) : result.data.content === null), 'FetchResult echo');
  }

  const bytes = gossip(body(256));
  const delivered = () => events[1].find(event => event.type === 'Deliver');
  const deadline = Date.now() + 2000;
  while (!delivered() && Date.now() < deadline) {
    check(a.publish(channel, bytes), 'Publish failed');
    await tick();
  }
  check(delivered()?.channel === channel, 'Managed channel delivery');
  check(b4a.equals(delivered().from_peer, a.keys.swarm.publicKey) && !b4a.equals(delivered().from_peer, a.keys.peer.publicKey), 'Noise transport identity');
  check(b4a.equals(delivered().payload, bytes), 'Binary payload');
  // The receiving wrapper accepts only canonical base64 even for a signed
  // message. Exercise the cap with a valid envelope on the same connection.
  const [stream] = a.swarm.connections;
  const rawSend = envelope => a.side.connections.get(stream).get(channel).message.send(envelope);
  check(!a.side.broadcast(channel, { nbe: 'AA' }), 'vendor bypass');
  rawSend(a.side._buildPayload(channel, { nbe: 'AA' }));
  // The maximum network payload includes the 54-byte Gossip header and
  // three-byte inline count at this size.
  const maximum = gossip(body(MAX_NETWORK_PAYLOAD - 54 - 3));
  check(maximum.length === MAX_NETWORK_PAYLOAD, 'Maximum Gossip fixture size');
  check(a.publish(channel, maximum), 'Maximum network payload');
  const maximumDeadline = Date.now() + 2000;
  const maximumDelivery = () => events[1].find(event => event.type === 'Deliver' && event.payload.length === MAX_NETWORK_PAYLOAD);
  while (!maximumDelivery() && Date.now() < maximumDeadline) await tick();
  check(maximumDelivery() && b4a.equals(maximumDelivery().payload, maximum), 'Maximum network payload delivery');
  check(!events[1].some(event => event.type === 'Deliver' && event.payload.length === 1), 'Noncanonical base64 delivered');
  check(!a.publish('nacre/4/0/unknown', bytes), 'Unjoined publish accepted');
  check(!a.publish(channel, b4a.alloc(MAX_NETWORK_PAYLOAD + 1)), 'Overlarge network payload accepted');
  // Allow the vendor's 1 MiB/s receive ceiling to refill after the max envelope.
  await new Promise(resolve => setTimeout(resolve, 1050));
  const over = gossip(body(MAX_NETWORK_PAYLOAD - 54 - 3 + 1));
  check(a.publish(channel, over), 'fallback publish refused');
  await tick();
  check(events[1].some(e => e.type === 'Deliver' && e.payload.length === 54 && e.payload[53] === 0 &&
    b4a.equals(e.payload.subarray(0, 53), over.subarray(0, 53))), 'over cap inventory was lost');

  const signed = raw => a.side._buildPayload(channel, { nbe: b4a.toString(raw, 'base64') });
  const count = () => events[1].filter(e => e.type === 'Deliver').length;
  const beforeBad = count();
  for (const family of ['providers', 'relays', 'micro', 'conflicts']) {
    const name = 'nacre/4/0/' + family;
    rawSend(a.side._buildPayload(name, { nbe: b4a.toString(gossip(), 'base64') }));
  }
  const header = b4a.alloc(591);
  header.set([6, 0, 4]);
  header[10] = 9;
  const wrongGenesis = gossip(header, 5);
  check(!a.publish(channel, wrongGenesis), 'header with wrong genesis');
  rawSend(signed(wrongGenesis));
  for (const kind of [1, 2, 3, 4, 10, 11, 12, 58, 59, 60, 61, 62, 63, 66, 71]) {
    const forbidden = gossip(null, kind, 1n);
    check(!a.publish(channel, forbidden), 'disabled kind broadcast ' + kind);
    rawSend(signed(forbidden)); // bypass local sender checks as a remote peer could
  }
  const repaired = gossip(body(257));
  const bad = b4a.from(repaired);
  bad[bad.length - 1] ^= 1;
  const badCopy = signed(bad);
  rawSend(badCopy);
  rawSend({ ...signed(repaired), ttl: -1 });
  rawSend({ ...signed(repaired), ttl: 4 });
  rawSend({ ...signed(repaired), sig: '00'.repeat(64) });
  await tick();
  check(count() === beforeBad && b.side.traffic.relaySent === 0, 'bad gossip delivered or forwarded');
  // Reuse the envelope ID, but correct and sign the bytes. A new envelope
  // with identical checked content should also be suppressed.
  const goodCopy = { ...badCopy, message: { nbe: b4a.toString(repaired, 'base64') } };
  check(a.side._attachSig(goodCopy), 'fixture signature');
  rawSend(goodCopy);
  rawSend(signed(repaired));
  await tick();
  check(count() === beforeBad + 1, 'bad copy poisoned valid data or duplicates escaped');
  check(!b.side.relayEnabled && !b.side.rebroadcast(goodCopy), 'automatic forwarding');

  // Use a third signing identity but retain the authenticated immediate peer.
  const originDir = path.join(dir, 'origin');
  fs.mkdirSync(originDir, { mode: 0o700 });
  provisionFixtureKeys(originDir);
  const origin = new Transport({ dataDir: originDir, nativeSeen: windowsSeenFixture() },
    () => {}, ({ keyPair }) => new MemorySwarm(new Set(), keyPair));
  transports.push(origin);
  const carried = gossip(body(258));
  rawSend(origin.side._buildPayload(channel, { nbe: b4a.toString(carried, 'base64') }));
  await tick();
  const carriedEvent = events[1].find(e => e.type === 'Deliver' && b4a.equals(e.payload, carried));
  check(carriedEvent && b4a.equals(carriedEvent.from_peer, a.keys.swarm.publicKey), 'forwarding peer identity');

  // Each enabled family uses the same branch connection. A BlockHeader
  // inventory may appear independently on both blocks and headers.
  for (const [family, kind] of [['blocks', 5], ['headers', 5], ['commits', 8], ['reveals', 9],
    ['txs', 13], ['proposals', 40], ['disputes', 70], ['releases', 18]]) {
    const name = 'nacre/4/0/' + family;
    if (name !== channel) {
      const joined = await Promise.all([a.join(name), b.join(name)]);
      check(joined.every(Boolean), 'join ' + name);
      const deadline = Date.now() + 2000;
      while (!a.side.connections.get(stream)?.get(name)?.channel.opened && Date.now() < deadline) await tick();
    }
    const hint = gossip(null, kind, kind === 70 ? 592n : kind === 5 ? 591n : kind === 18 ? 82n : 42n);
    check(a.publish(name, hint), 'send ' + name);
    await tick();
    check(events[1].some(e => e.type === 'Deliver' && e.channel === name && b4a.equals(e.payload, hint)),
      'signed delivery ' + name);
    check(!a.publish(name, gossip(null, 60, 1n)), 'Relay on ' + name);
  }
  check(!events[1].some(e => e.type === 'Deliver' && !b.side.channels.has(e.channel)), 'delivery on disabled route');
  check(a.swarm.topics.size === 1 && b.swarm.topics.size === 1, 'family joined extra topics');

  // Charge identical peer keys even after reconnect and enforce both quotas.
  const quota = origin.admissions;
  const peer = { remotePublicKey: b.keys.swarm.publicKey };
  for (let i = 0; i < 16; i++) check(quota.admit(peer, 54, { kind: 8 }), 'commitment quota');
  check(!quota.admit({ ...peer }, 54, { kind: 8 }), 'commitment over quota');
  for (let i = 17; i < 128; i++) check(quota.admit(peer, 54, { kind: 5 }), 'inventory quota');
  check(!quota.admit(peer, 54, { kind: 5 }), 'inventory over quota');
  const payer = { remotePublicKey: a.keys.swarm.publicKey };
  check(quota.admit(payer, 16777216 - PART_BYTES, { kind: 40 }) && quota.admit(payer, PART_BYTES) &&
    !quota.admit(payer, 1), 'shared pending byte quota');
  const source = { remotePublicKey: origin.keys.swarm.publicKey };
  check(quota.gossip(source, channel, gossip()) && !quota.gossip(source, channel, gossip()), 'repeated hint');
  check(quota.gossip(source, channel, gossip(null, 5, 3997n)), 'corrected hint');
  check(quota.gossip(source, 'nacre/4/0/headers', gossip()), 'same ID different channel');
  const inline = gossip(body(234));
  const hint = b4a.from(inline.subarray(0, 54));
  hint[53] = 0;
  check(quota.gossip(source, channel, hint) && quota.gossip(source, channel, inline), 'hint suppressed actual content');
  // Different senders, one dispute target. Admission cannot pre-empt
  // authentication of the evidence by deduplicating on path index.
  for (let i = 0; i <= 128; i++) {
    const dispute = b4a.alloc(86);
    dispute[0] = 2;
    dispute[45] = i;
    dispute[67] = 1;
    dispute[77] = 1;
    const sender = { remotePublicKey: b4a.alloc(32, i) };
    check(quota.gossip(sender, 'nacre/4/0/disputes', gossip(dispute, 70)) === (i < 128), 'target quota ' + i);
  }

  const slots = new PartSlots();
  const lease = Array.from({ length: 14 }, () => slots.reserve(peer.remotePublicKey, 'outgoing', PART_BYTES, 0, 6));
  check(lease.every(Boolean) && !slots.reserve(peer.remotePublicKey, 'outgoing', 1, 0),
    'authenticated peer slots are shared across connections');
  check(slots.reserve(peer.remotePublicKey, 'outgoing', PART_BYTES, 0, 71) &&
    slots.reserve(peer.remotePublicKey, 'outgoing', PART_BYTES, 0, 72) &&
    !slots.reserve(peer.remotePublicKey, 'outgoing', 1, 0, 71), 'reserved proof slots');
  check(slots.reserve(payer.remotePublicKey, 'outgoing', PART_BYTES, 0), 'unrelated peer has slots');
  lease[0]();
  check(slots.reserve(peer.remotePublicKey, 'outgoing', 1, 0), 'cancelled slot released');
  check(slots.reserve(peer.remotePublicKey, 'outgoing', 1, 20000), 'expired slots released');

  // Encoded direct records share the configurable quota. Even an absent
  // Data carries metadata, and the same peer key is used after reconnection.
  const ratePeer = { remotePublicKey: b4a.alloc(32, 240) };
  const effective = origin.admissions.throughput;
  origin.admissions.throughput = PART_BYTES + 69;
  check(!origin.admissions.admit(ratePeer, PART_BYTES + 70), 'full Data overhead');
  check(origin.admissions.admit(ratePeer, PART_BYTES + 69) &&
    !origin.admissions.admit({ ...ratePeer }, 1), 'configured rate includes encoded overhead');
  origin.admissions.throughput = effective;

  const ctx = a.locators.get(stream).contexts.get('4/0');
  const [reverse] = b.swarm.connections;
  const remote = b.locators.get(reverse).contexts.get('4/0');
  const another = (request, kind = 6) => a.fetch({ ...fetch, request, get: { ...get, request, kind, length: kind === 70 ? 2648 : get.length } });
  for (let id = 100n; id < 114n; id++) check(another(id), 'part reservation');
  check(!another(114n), 'speculative part cap');
  check(another(114n, 70) && another(115n, 70), 'proof service survives speculative load');
  check(!another(116n) && a.stats(1n).in_flight === 16, 'part cap');
  await tick();
  check(remote.incoming.size === 16, 'service cap');
  const pending = events[1].find(e => e.type === 'ServeRequest' && e.get.request === 100n);
  const reply = { type: 'Serve', request: pending.request, route, peer: pending.peer,
    data: { get: pending.get, total: 0n, content: null } };
  ctx.outgoing.get(100n).deadline = 0;
  check(b.serve(reply), 'late Data fixture');
  await tick();
  check(!events[0].some(e => e.type === 'FetchResult' && e.request === 100n), 'late Data delivered');
  for (const entry of ctx.outgoing.values()) entry.deadline = 0;
  for (const entry of remote.incoming.values()) entry.deadline = 0;
  check(a.stats(1n).in_flight === 0 && !b.serve(reply), 'expired parts');

  for (let i = 0; i < 14; i++) check(toB({ ...locate, request: BigInt(i) }), 'outstanding query cap');
  check(!toB({ ...locate, request: 14n }), 'reserved proof query capacity');
  check(toB({ ...find, request: 14n }) && toB({ ...find, request: 15n }), 'proof query capacity');
  check(!toB({ ...locate, request: 16n }), 'oversubscribed queries');
  await tick();
  ctx.outgoing.get(9n).deadline = 0;
  check(toA(page), 'late response fixture');
  await tick();
  check(events[0].filter(e => e.packet?.type === 'Page').length === 1, 'expired echo delivered');
  check(toB({ ...locate, request: 16n }), 'expired query capacity lost');
  // Stale v2 Hello on an already authenticated connection closes the context.
  const stale = encodeControl(hello, route);
  stale[3] = 2;
  ctx.message.send(stale);
  await tick();
  check(!toA(locate) && !toB(locate) && ctx.outgoing.size === 0, 'stale protocol or cancellation');
  check(await b.leave(channel), 'Leave failed');
  check(!b.side.channels.has(channel), 'Leave channel');
  const before = a.stats(4n);
  check(before.sent >= BigInt(MAX_NETWORK_PAYLOAD) && b.stats(5n).received >= BigInt(MAX_NETWORK_PAYLOAD), 'Cumulative byte counters');
  for (const stream of a.swarm.connections) stream.destroy();
  await tick();
  const after = a.stats(6n);
  check(after.peers === 0 && after.outbound === 0 && after.sent >= before.sent && after.received >= before.received, 'Closed connection counters');
  check(events[0].some(event => event.type === 'PeerEvent' && !event.up && !event.via_relay), 'Peer down event');
  check(b.swarm.topics.has(discovery), 'Leave closed discovery');
  // Same short fork and genesis meet on the swarm. Their full split digests
  // differ, so neither the locator nor Intercom may accept traffic.
  const splitEvents = [];
  const splitHub = new Set();
  for (let i = 0; i < 2; i++) {
    const dataDir = path.join(dir, 'split' + i);
    fs.mkdirSync(dataDir, { mode: 0o700 });
    provisionFixtureKeys(dataDir);
    const split = b4a.alloc(32);
    split[0] = 1;
    split[31] = i;
    const local = { ...hello, route: { ...route, fork: 1 }, split };
    const t = new Transport({ dataDir, domains: [local], nativeSeen: windowsSeenFixture() },
      e => splitEvents.push(e), ({ keyPair }) => new MemorySwarm(splitHub, keyPair));
    transports.push(t);
    await t.start();
    check(await t.join('nacre/4/1/blocks'), 'local branch subscription');
  }
  await tick();
  check(splitEvents.some(e => e.type === 'PeerEvent') && !splitEvents.some(e => e.type === 'ReceiveControl'), 'wrong split accepted');
  for (const t of transports.slice(-2)) check(t.side.connections.size === 0, 'channel opened before Hello');
  await foundingChecks(dir, transports);
  console.log('Bare founding nacre-data/8 negotiation, older Hello refusal and kind checks passed');
  const optionsDir = path.join(dir, 'router-options');
  fs.mkdirSync(optionsDir, { mode: 0o700 });
  provisionFixtureKeys(optionsDir);
  await checkHomeRouterOptions(optionsDir);
  console.log('Bare home router options passed for both constructors');
  for (const homeRouter of [false, true]) await privateTransportChecks(dir, transports, homeRouter);
  console.log('Bare managed transport signed binary delivery over in-memory Protomux passed');
  console.log('Direct mode installs no relay hooks; direct counters and peer events passed');
  console.log('Private swarm options, identity and domain checks, and seed loss passed');
} finally {
  for (const transport of transports) await transport.close();
  fs.rmSync(dir, { recursive: true, force: true });
}

// Exercise the pinned swarm's real inbound, discovery and explicit
// connection paths with an in-memory DHT and authenticated stream fixtures.
class BudgetStream extends EventEmitter {
  constructor(remotePublicKey) {
    super();
    this.remotePublicKey = remotePublicKey;
    this.destroying = false;
    this.destroyed = false;
  }
  write() { return true; }
  destroy() {
    if (this.destroying) return;
    this.destroying = true;
    queueMicrotask(() => {
      this.destroyed = true;
      this.emit('close');
    });
  }
}

class BudgetDHT extends EventEmitter {
  pending = [];
  streams = new Set();
  discovered = [];
  topics = new Set();

  createServer(options, accept) {
    return { ...options, accept, listen: async () => {}, close: async () => {} };
  }

  stream(remotePublicKey) {
    const stream = new BudgetStream(remotePublicKey);
    this.streams.add(stream);
    stream.once('close', () => this.streams.delete(stream));
    return stream;
  }

  connect(key) {
    const stream = this.stream(key);
    this.pending.push(stream);
    return stream;
  }

  async *announce(topic) {
    this.topics.add(b4a.toString(topic, 'hex'));
    yield { peers: this.discovered.map(publicKey => ({ publicKey, relayAddresses: [] })) };
  }

  async destroy() {
    for (const stream of this.streams) stream.destroy();
    await tick();
  }
}

const peerKey = i => b4a.alloc(32, i);

// Spec 16: a founding domain negotiates only nacre-data/8 with Hello 8 first.
// Protomux pairs channels by protocol name, so a data/7 peer never opens
// one. A peer that sends Hello 7 on data/8 is refused before any packet.
async function foundingChecks(dir, transports) {
  const founding = { ...hello, version: 8, kinds: [5, 6, 20, 70, 71, 72] };
  const start = async (name, hub, domain, events, before) => {
    const dataDir = path.join(dir, name);
    fs.mkdirSync(dataDir, { mode: 0o700 });
    provisionFixtureKeys(dataDir);
    const t = new Transport({ dataDir, domains: [domain], nativeSeen: windowsSeenFixture() },
      e => events.push(decodeSidecar(encodeSidecar(e))), ({ keyPair }) => new MemorySwarm(hub, keyPair));
    transports.push(t);
    before?.(t);
    await t.start();
    return t;
  };
  const hellos = list => list.filter(e => e.type === 'ReceiveControl' && e.packet.type === 'Hello');

  // Two founding nodes: Hello 8 both ways, then locator traffic.
  const hub = new Set();
  const events = [[], []];
  const a = await start('founding-a', hub, founding, events[0]);
  const b = await start('founding-b', hub, founding, events[1]);
  await tick();
  check(events.every(list => hellos(list).length === 1 && hellos(list)[0].packet.version === 8 &&
    hellos(list)[0].packet.kinds.join() === founding.kinds.join()), 'Hello 8 exchange');
  const key = route.network + '/' + route.fork;
  check(a.domains.get(key).protocol === 'nacre-data/8', 'founding channel protocol');
  const toB = packet => a.sendControl({ route, peer: b.keys.swarm.publicKey, packet });
  const toA = packet => b.sendControl({ route, peer: a.keys.swarm.publicKey, packet });
  check(toB({ ...locate, request: 31n }), 'founding Locate');
  await tick();
  check(events[1].some(e => e.packet?.type === 'Locate' && e.packet.request === 31n), 'founding Locate event');
  check(toA({ ...page, request: 31n }), 'founding Page');
  await tick();
  check(events[0].some(e => e.packet?.type === 'Page' && e.packet.request === 31n), 'founding Page event');
  const inv = { kind: 73, network: route.network, fork: route.fork, id: b4a.alloc(32, 9), length: 100n };
  check(!toB({ type: 'Inv', inv }), 'founding bridge inventory sent');
  check(toB({ type: 'Inv', inv: { ...inv, kind: 6 } }), 'founding body inventory');
  await tick();
  check(events[1].some(e => e.packet?.type === 'Inv' && e.packet.inv.kind === 6), 'founding inventory event');
  check(!a.fetch({ request: 41n, route, peers_hint: [b.keys.swarm.publicKey],
    get: { request: 41n, kind: 73, id: inv.id, offset: 0n, length: 100 } }), 'founding bridge Get');
  // A remote inventory of the disabled kind closes the founding context.
  const stream = [...a.connections.keys()][0];
  const ctx = a.locators.get(stream).contexts.get(key);
  ctx.message.send(encodeControl({ type: 'Inv', inv }, route));
  await tick();
  check(!events[1].some(e => e.packet?.type === 'Inv' && e.packet.inv.kind === 73), 'founding bridge inventory delivered');
  check(!toA(locate) && !toB(locate), 'founding context kept after a bridge inventory');

  // A data/7 node on the same route and topic never pairs with data/8.
  const mixed = [[], []];
  const mixedHub = new Set();
  // Record the data channel each side offers. Protomux rejects a remote
  // open whose protocol name has no local channel.
  const offered = [];
  const createChannel = Protomux.prototype.createChannel;
  Protomux.prototype.createChannel = function (options) {
    if (options.protocol.startsWith('nacre-data/')) offered.push([this, options.protocol]);
    return createChannel.call(this, options);
  };
  let c, d;
  try {
    c = await start('founding-c', mixedHub, founding, mixed[0]);
    d = await start('origin-d', mixedHub, { ...founding, version: 7 }, mixed[1]);
    await tick();
  } finally {
    Protomux.prototype.createChannel = createChannel;
  }
  check(mixed.every(list => list.some(e => e.type === 'PeerEvent') && hellos(list).length === 0), 'data/7 paired with data/8');
  for (const [t, name] of [[c, 'nacre-data/8'], [d, 'nacre-data/7']]) {
    const mux = [...t.connections.keys()][0].userData;
    check(offered.filter(([owner]) => owner === mux).map(([, protocol]) => protocol).join() === name, 'mixed data channel');
    check(t.locators.get([...t.connections.keys()][0]).contexts.size === 0, 'rejected data channel kept');
  }

  // Hello 7 first on a data/8 channel is refused before any other packet.
  const older = [[], []];
  const olderHub = new Set();
  await start('founding-e', olderHub, founding, older[0]);
  await start('founding-f', olderHub, founding, older[1], t => {
    const domain = t.domains.get(key);
    domain.wire = b4a.from(domain.wire);
    domain.wire[3] = 7;
  });
  await tick();
  check(hellos(older[0]).length === 0, 'Hello 7 admitted on data/8');
}

async function withBudgetTransport(homeRouter, domains, run) {
  const dataDir = fixtureDirectory('nacre-peers-');
  const events = [];
  provisionFixtureKeys(dataDir);
  const transport = new Transport({ dataDir, homeRouter, domains, nativeSeen: windowsSeenFixture() },
    event => events.push(event),
    options => makeSwarm(options, BudgetDHT));
  const { swarm } = transport;
  const { dht } = swarm;
  function accept(key) {
    check(!swarm.server.firewall(key, null), 'inbound fixture rejected at firewall');
    const stream = dht.stream(key);
    swarm.server.accept(stream);
    return stream;
  }
  function open() {
    const stream = dht.pending.shift();
    check(stream, 'expected a pending connection');
    stream.emit('open');
    return stream;
  }
  function peers(expected, label) {
    const actual = transport.stats(1n).peers;
    check(actual === expected, label + ': expected ' + expected + ', got ' + actual);
  }
  try {
    await run({ transport, swarm, dht, events, accept, open, peers });
  } finally {
    await swarm.clear();
    await transport.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

async function checkPeerBudget() {
  for (const homeRouter of [true, false]) {
    for (const inbound of [true, false]) {
      await withBudgetTransport(homeRouter, [], async ({ transport, swarm, events, accept, open, peers }) => {
        for (let i = 1; i <= 33; i++) {
          const key = peerKey(i);
          if (!inbound) check(transport.addPeer(key), 'add explicit peer');
          const stream = inbound ? accept(key) : open();
          const expected = homeRouter ? Math.min(i, 32) : i;
          if (i >= 31) {
            peers(expected, 'peer limit on open');
            await tick();
            check(swarm.connections.size === expected, 'excess stream remained connected');
            check(stream.destroyed === (homeRouter && i === 33), 'excess stream close');
            check(events.filter(event => event.type === 'PeerEvent' && event.up).length === expected,
              'excess stream emitted peer up');
            console.log(inbound ? 'inbound' : 'explicit', i, 'peers', expected, 'home', homeRouter);
          }
        }
      });
    }
  }

  await withBudgetTransport(true, [], async ({ transport, swarm }) => {
    for (let i = 1; i <= 4; i++) {
      check(transport.addPeer(peerKey(i)), 'queue explicit peer');
      check(swarm.connecting === Math.min(i, 3), 'parallel explicit limit');
      console.log('pending requests', i, 'connecting', swarm.connecting);
    }
  });

  await withBudgetTransport(true, [hello], async ({ transport, swarm, dht, peers }) => {
    dht.discovered = [peerKey(1), peerKey(2)];
    await transport.start();
    await tick();
    check(swarm.connecting === 2, 'two discovery attempts');
    check(transport.addPeer(peerKey(3)) && swarm.connecting === 3, 'explicit attempt shares discovery budget');
    check(transport.addPeer(peerKey(4)) && swarm.connecting === 3, 'fourth mixed attempt must wait');
    check(dht.pending.length === 3, 'exactly three mixed attempts');
    dht.pending.shift().destroy();
    await tick();
    check(swarm.connecting === 3 && dht.pending.some(stream => b4a.equals(stream.remotePublicKey, peerKey(4))),
      'failed attempt released one slot to the waiting dial');
    peers(0, 'pending and failed attempts are not established');
    console.log('mixed pending requests 2/3/4, connecting 2/3/3; failure released one slot');
  });

  for (let total = 31; total <= 33; total++) {
    await withBudgetTransport(true, [hello], async ({ transport, dht, swarm, open, peers }) => {
      dht.discovered = Array.from({ length: total }, (_, i) => peerKey(i + 1));
      await transport.start();
      await tick();
      while (dht.pending.length) open();
      peers(16, 'discovery client limit');
      check(swarm.connections.size === 16, 'discovered swarm client limit');
      console.log('discovered', total, 'peers', swarm.connections.size);
    });
    await withBudgetTransport(true, [hello], async ({ transport, dht, swarm, accept, open, peers }) => {
      for (let i = 1; i <= 30; i++) accept(peerKey(i));
      dht.discovered = Array.from({ length: total - 30 }, (_, i) => peerKey(31 + i));
      await transport.start();
      await tick();
      check(dht.topics.has(b4a.toString(topic(route), 'hex')), 'joined the checked topic');
      while (dht.pending.length) open();
      peers(Math.min(total, 32), 'inbound and discovered peer limit');
      check(swarm.connections.size === Math.min(total, 32), 'discovered swarm peer limit');
      console.log('discovered plus inbound', total, 'peers', swarm.connections.size);
    });
  }

  await withBudgetTransport(true, [hello], async ({ transport, swarm, dht, events, accept, open, peers }) => {
    const first = accept(peerKey(1));
    swarm.emit('connection', first, { client: false });
    peers(1, 'repeated notification uses one established slot');
    for (let i = 2; i <= 29; i++) accept(peerKey(i));
    check(transport.addPeer(peerKey(30)), 'add mixed explicit peer');
    open();
    dht.discovered = [peerKey(31), peerKey(32)];
    await transport.start();
    await tick();
    check(swarm.connecting === 2, 'two discovery opens in flight');
    accept(peerKey(33));
    open();
    const excess = open();
    peers(32, 'mixed simultaneous opens');
    await tick();
    check(excess.destroyed && swarm.connections.size === 32, 'mixed excess closed');
    first.destroy();
    await tick();
    peers(31, 'slot released on close');
    accept(peerKey(1));
    peers(32, 'reconnected peer took released slot');
    const changes = events.filter(event => event.type === 'PeerEvent' && b4a.equals(event.peer, peerKey(1)));
    check(changes.map(event => event.up).join(',') === 'true,false,true', 'reconnected peer event order');
    console.log('mixed simultaneous opens peers 32; close peers 31; reconnect peers 32');
  });
}

await checkPeerBudget();
