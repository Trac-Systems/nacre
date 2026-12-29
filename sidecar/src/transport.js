import b4a from 'b4a';
import DHT from 'hyperdht';
import Hyperswarm from 'hyperswarm';
import Protomux from 'protomux';
import path from 'bare-path';
import process from 'bare-process';
import { ManagedSidechannel } from '../vendor/intercom-sidechannel/managed.js';
import { MAX_CHANNELS, MAX_FRAME_BYTES } from '../vendor/intercom-sidechannel/channel-options.js';
import { validChannel, parseChannel, readGossip, networkGossip, helloVersion } from './nbe.js';
import { Locator, PartSlots, configuredDomains } from './locator.js';
import PeerWallet from './peer-wallet.js';
import { loadTransportKeys } from './keys.js';
import { NATIVE_SEEN_REQUIRED, seenResourceError } from './windows-seen.js';

// Leave room for base64 expansion, the channel name, signature, and envelope
// metadata under Intercom's default 1,000,000-byte JSON message limit.
export const MAX_NETWORK_PAYLOAD = 720 * 1024;

class NacreSidechannel extends ManagedSidechannel {
  deliveries = new WeakMap();

  // The managed vendor normally subscribes and auto-relays independently of
  // onMessage. Open only after Hello. Forwarding requires a new core Publish
  // after owner checks (stamps, proofs, availability, etc.).
  _registerChannel(name, options) {
    if (!this.selected?.(name)) return null;
    if (options === undefined ? !this.channels.has(name) : options?.verifySignature !== true) return null;
    return super._registerChannel(name, options);
  }

  _openChannelForConnection(connection, entry, remoteOpen) {
    if (this.admitted(connection, entry.name)) super._openChannelForConnection(connection, entry, remoteOpen);
  }

  _admit(connection, bytes) {
    return this.admissions.admit(connection, bytes) && super._admit(connection, bytes);
  }

  _receiveManaged(entry, connection, frame, policy) {
    const ttl = frame.payload?.ttl;
    if (!policy?.verifySignature || !this.admitted(connection, entry.name) || !Number.isSafeInteger(ttl) || ttl < 0 || ttl > this.relayTtl) return;
    try { super._receiveManaged(entry, connection, frame, policy); }
    finally { this.deliveries.delete(connection); }
  }

  _deliveryAction(payload, entry, connection, ownerChecked) {
    const action = super._deliveryAction(payload, entry, connection, ownerChecked);
    // Managed Intercom calls this after signature/work checks and before
    // persisting the receipt. Bad copies must never consume the receipt ID.
    if (action !== null) return action;
    const bytes = receivedPayload(payload);
    const domain = this.selected(entry.name);
    if (!domain || !bytes || !this.admissions.gossip(connection, entry.name, bytes, domain, true)) return false;
    // Managed Intercom invokes onMessage synchronously after storing a
    // receipt. Deliver only the exact bytes admitted for this invocation.
    this.deliveries.set(connection, bytes);
    return action;
  }

  _sendFrame(record, payload, bytes, kind, origin) {
    if (kind !== 'own' && kind !== 'handshake' || !this.admitted(record.connection, record.name) ||
        !this.admissions.admit(record.connection, bytes)) return false;
    return super._sendFrame(record, payload, bytes, kind, origin);
  }

  publish(channel, bytes) {
    const domain = this.selected(channel);
    if (!domain || !this.channels.get(channel)?.announced) return false;
    try { bytes = networkGossip(channel, bytes, MAX_NETWORK_PAYLOAD, domain.route.genesis, helloVersion(domain)); }
    catch { return false; }
    return super.broadcast(channel, { nbe: b4a.toString(bytes, 'base64') });
  }

  broadcast() { return false; }
  rebroadcast() { return false; }
}

// Intercom multiplexes signed channels over existing connections. Discovery
// belongs exclusively to the genesis-bound branch topic, never to the vendor
// name hash or to a second log.
function channelSwarm(swarm) {
  return {
    dht: swarm.dht, connections: swarm.connections,
    on: swarm.on.bind(swarm), removeListener: swarm.removeListener.bind(swarm),
    join() {}, leave() {}, flush: () => swarm.flush(),
  };
}

export const DEFAULT_THROUGHPUT = 16777216;
const DIRECT_TIMEOUT = 8000;
const HOME_ROUTER_PEERS = 32;

class Admissions {
  constructor(throughput) {
    this.throughput = throughput;
    this.peers = new Map();
    this.targets = new Map();
    this.seen = new Map();
  }

  // Charge the same authenticated peer across domains, reconnects,
  // unsolicited inventory and direct pieces. Pieces have no inventory.
  admit(stream, bytes, inv = null) {
    const now = Date.now();
    const key = b4a.toString(stream.remotePublicKey, 'hex');
    let rate = this.peers.get(key);
    if (!rate || now >= rate.until) {
      rate = { until: now + 1000, inventories: 0, commitments: 0, bytes: 0 };
      if (!this.peers.has(key) && this.peers.size >= 256) {
        for (const [peer, quota] of this.peers) if (now >= quota.until) this.peers.delete(peer);
        if (this.peers.size >= 256) return false;
      }
      this.peers.set(key, rate);
    }
    if (bytes > this.throughput - rate.bytes) return false;
    rate.bytes += bytes;
    return !inv || (++rate.inventories <= 128 && (inv.kind !== 8 || ++rate.commitments <= 16));
  }

  gossip(stream, channel, payload, domain, metered = false) {
    let record;
    try {
      record = readGossip(channel, payload, inv => this.admit(stream, metered ? 0 : payload.length, inv),
        domain?.route.genesis, domain ? helloVersion(domain) : undefined);
    }
    catch { return false; }
    const { inv, inline } = record;
    const now = Date.now();
    if (inline && inv.kind === 70) {
      if (inline.length < 34) return false;
      const target = b4a.toString(inline.subarray(2, 34), 'hex');
      if (now >= (this.until ?? 0)) { this.until = now + 1000; this.targets.clear(); }
      const count = this.targets.get(target) ?? 0;
      if (count >= 128 || count === 0 && this.targets.size >= 8192) return false;
      this.targets.set(target, count + 1);
    }
    // Keep distinct peer hints. An incorrect inventory length must never
    // suppress a corrected hint or digest-checked content. Unverified
    // disputes are never deduplicated by target/index here.
    let key = channel + '/' + inv.kind + '/' + b4a.toString(inv.id, 'hex');
    if (!inline) key += '/' + inv.length + '/' + b4a.toString(stream.remotePublicKey, 'hex');
    if (now < this.seen.get(key)) return false;
    if (this.seen.size >= 8192) this.seen.delete(this.seen.keys().next().value);
    this.seen.set(key, now + 1000);
    return true;
  }
}

function receivedPayload(content) {
  if (typeof content?.from !== 'string' || !/^[a-f0-9]{64}$/.test(content.from)) return null;
  const message = content.message;
  if (!message || typeof message !== 'object' || Object.keys(message).length !== 1 || typeof message.nbe !== 'string') return null;
  if (message.nbe.length > Math.ceil(MAX_NETWORK_PAYLOAD / 3) * 4) return null;
  try {
    const payload = b4a.from(message.nbe, 'base64');
    if (payload.length > MAX_NETWORK_PAYLOAD || b4a.toString(payload, 'base64') !== message.nbe) return null;
    return payload;
  } catch { return null; }
}

class DirectDHT extends DHT {
  connect(key, options) {
    const stream = super.connect(key, options);
    const timer = setTimeout(() => stream.destroy(), DIRECT_TIMEOUT);
    const clear = () => clearTimeout(timer);
    stream.once('open', clear);
    stream.once('close', clear);
    return stream;
  }
}

export function makeSwarm({ dhtOptions, ...swarmOptions }, Dht = DirectDHT, Swarm = Hyperswarm) {
  const dht = new Dht(dhtOptions);
  return new Swarm({ dht, ...swarmOptions });
}

export class Transport {
  constructor({ dataDir, bootstrap, localOnly, privatePeer, homeRouter = false, domains = [], nativeSeen = null,
    throughput = Number(process.env.NACRE_SIDECAR_THROUGHPUT ?? DEFAULT_THROUGHPUT),
  }, emit, createSwarm = makeSwarm) {
    if (!Number.isSafeInteger(throughput) || throughput < 1) throw new Error('Invalid throughput');
    if (bootstrap !== undefined && (!Array.isArray(bootstrap) || bootstrap.length > 64 || Array.from(bootstrap).some(entry => {
      if (typeof entry !== 'string') return true;
      const match = /^([a-zA-Z0-9.-]+):([0-9]{1,5})$/.exec(entry);
      return !match || match[0] !== entry || match[1].length > 253 || Number(match[2]) < 1 || Number(match[2]) > 65535;
    }))) throw new Error('Invalid bootstrap list');
    if (localOnly && (!bootstrap?.length || bootstrap.some(entry => !entry.startsWith('127.0.0.1:')))) {
      throw new Error('Local testnet requires loopback bootstrap');
    }
    this.domains = configuredDomains(domains);
    if (privatePeer !== undefined && (localOnly !== true || this.domains.size !== 1 ||
        this.domains.values().next().value.hello.route.network < 4 ||
        typeof privatePeer !== 'string' || privatePeer.length !== 64 || /[^0-9a-f]/.test(privatePeer) ||
        privatePeer === '0'.repeat(64))) throw new Error('Invalid private transport configuration');
    const pinned = privatePeer === undefined ? null : b4a.from(privatePeer, 'hex');
    const isUnknown = key => pinned !== null && (!b4a.isBuffer(key) || !b4a.equals(key, pinned));
    this.isUnknownPeer = isUnknown;
    this.locators = new WeakMap();
    this.admissions = new Admissions(throughput);
    this.partSlots = new PartSlots();
    this.ready = false;
    this.connections = new Map();
    this.explicitPeers = new Set();
    this.sent = 0n;
    this.received = 0n;
    this.closing = false;
    if (process.platform === 'win32') {
      if (!nativeSeen) throw seenResourceError('ENOTSUP', NATIVE_SEEN_REQUIRED);
      let generation;
      try { generation = nativeSeen.generation(); }
      catch { throw seenResourceError('ENOTSUP', NATIVE_SEEN_REQUIRED); }
      if (generation.pid !== process.pid) throw new Error('Seen writer process differs from the launch');
    }
    this.keys = loadTransportKeys(dataDir);
    const wallet = new PeerWallet(this.keys.peer);
    const dhtOptions = { bootstrap, ...(localOnly ? { host: '127.0.0.1' } : {}) };
    const swarmOptions = { keyPair: this.keys.swarm, maxPeers: 64, maxClientConnections: 16 };
    if (pinned !== null) {
      // Suppress HyperDHT's known-node list as well as its default bootstrap.
      dhtOptions.bootstrap = bootstrap.slice();
      dhtOptions.nodes = [];
      swarmOptions.firewall = isUnknown;
    }
    if (homeRouter) {
      Object.assign(dhtOptions, { randomPunchInterval: Infinity, deferRandomPunch: true });
      Object.assign(swarmOptions, { maxPeers: HOME_ROUTER_PEERS, maxParallel: 3 });
    }
    try { this.swarm = createSwarm({ dhtOptions, ...swarmOptions }); }
    catch (error) {
      this.keys.peer.secretKey.fill(0);
      this.keys.swarm.secretKey.fill(0);
      throw error;
    }
    const peer = { wallet, swarm: channelSwarm(this.swarm) };
    this.side = new NacreSidechannel(peer, {
      relayEnabled: false, relayTtl: 3, welcomeRequired: false, allowRemoteOpen: false, autoJoinOnOpen: false,
      seenTtlMs: 3 * 3_600_000, seenPersistence: { directory: path.join(dataDir, 'seen'), hours: 3, native: nativeSeen },
      rateBurstBytes: MAX_FRAME_BYTES, rateBytesPerSecond: throughput,
      onMessage: (channel, content, connection) => {
        if (content?.verified !== true || !this.side.admitted(connection, channel) || content.channel !== channel) return;
        const payload = this.side.deliveries.get(connection);
        // The envelope signer is verified above, while IPC from_peer is the
        // immediate authenticated Noise peer (which can differ under forwarding).
        const peer = connection.remotePublicKey;
        if (payload && b4a.isBuffer(peer) && peer.length === 32) {
          emit({ type: 'Deliver', request: 0n, channel, from_peer: peer, payload });
        }
      },
    });
    this.side.admissions = this.admissions;
    this.side.selected = channel => {
      const net = parseChannel(channel);
      if (!this.ready || net?.limit == null) return null;
      return this.domains.get(net.network + '/' + net.fork)?.hello;
    };
    this.side.admitted = (stream, channel) => !this.closing && validChannel(channel) &&
      this.side.channels.get(channel)?.announced && this.locators.get(stream)?.admitted(parseChannel(channel));
    // Relay client and serving hooks are disabled under 11 §7.
    // Managed Intercom expects the Protomux instance on each Noise stream.
    this.swarm.on('connection', (stream, info) => {
      const peer = stream.remotePublicKey;
      if (this.connections.has(stream)) return;
      // Hyperswarm limits discovery dials. Established inbound, discovered
      // and explicit streams share this separate count.
      if (isUnknown(peer) || this.closing || (homeRouter && this.connections.size >= HOME_ROUTER_PEERS)) {
        stream.destroy();
        return;
      }
      stream.userData = Protomux.from(stream);
      this.connections.set(stream, info?.client === true);
      this.locators.set(stream, new Locator(stream, this.domains, emit, () => {
        for (const entry of this.side.channels.values()) this.side._openChannelForConnection(stream, entry);
      }, (bytes, inv) => this.admissions.admit(stream, bytes, inv), this.partSlots));
      if (!this.closing) emit({ type: 'PeerEvent', request: 0n, peer, up: true, via_relay: false });
      stream.once('close', () => {
        this.locators.delete(stream);
        this.connections.delete(stream);
        this.sent += BigInt(stream.rawBytesWritten || 0);
        this.received += BigInt(stream.rawBytesRead || 0);
        if (!this.closing) emit({ type: 'PeerEvent', request: 0n, peer, up: false, via_relay: false });
      });
    });
  }

  async start() {
    await this.side.start();
    if (this.closing) return;
    for (const domain of this.domains.values()) this.swarm.join(domain.topic, { server: true, client: true });
    this.ready = true;
  }

  async join(channel) {
    if (!this.side.selected(channel) ||
        (!this.side.channels.has(channel) && this.side.channels.size >= MAX_CHANNELS)) return false;
    return this.side.addChannel(channel, { verifySignature: true, maxReceiveBytes: MAX_FRAME_BYTES });
  }

  async leave(channel) {
    if (!this.side.selected(channel)) return false;
    return this.side.removeChannel(channel);
  }

  publish(channel, payload) {
    return this.side.publish(channel, payload);
  }

  // The decoder permits exactly modes 0, 1 and 2. Relay modes are
  // unavailable under 11 §7 and never install discovery or forwarding.
  relayStatus(mode) {
    return mode === 0 ? 0 : 2;
  }

  fetch(message) {
    if (!this.ready || !message.peers_hint || message.peers_hint.length > 16) return false;
    for (const stream of this.connections.keys()) {
      if (message.peers_hint.length && !message.peers_hint.some(key => b4a.equals(stream.remotePublicKey, key))) continue;
      try { if (this.locators.get(stream).fetch(message)) return true; }
      catch { return false; }
    }
    return false;
  }

  serve(message) {
    if (!this.ready) return false;
    for (const stream of this.connections.keys()) {
      if (!b4a.equals(stream.remotePublicKey, message.peer)) continue;
      try { return this.locators.get(stream).serve(message); }
      catch { return false; }
    }
    return false;
  }

  sendControl({ route, peer, packet }) {
    if (!this.ready) return false;
    for (const stream of this.connections.keys()) {
      if (!b4a.equals(stream.remotePublicKey, peer)) continue;
      try { return this.locators.get(stream).send(route, packet); }
      catch { return false; }
    }
    return false;
  }

  addPeer(key) {
    if (this.closing || this.isUnknownPeer(key) || b4a.equals(key, this.keys.swarm.publicKey)) return false;
    const name = b4a.toString(key, 'hex');
    if (this.explicitPeers.has(name)) return true;
    if (this.explicitPeers.size >= 64) return false;
    this.swarm.joinPeer(key);
    this.explicitPeers.add(name);
    return true;
  }

  stats(request) {
    let sent = this.sent, received = this.received, outbound = 0, in_flight = 0;
    for (const [stream, client] of this.connections) {
      if (client) outbound++;
      in_flight += this.locators.get(stream).inFlight();
      sent += BigInt(stream.rawBytesWritten || 0);
      received += BigInt(stream.rawBytesRead || 0);
    }
    return {
      type: 'StatsReply', request, peers: this.connections.size, outbound,
      relayed: 0, in_flight, sent, received,
    };
  }

  async close() {
    if (this.closing) return;
    this.closing = true;
    this.ready = false;
    try { await this.side.stop(); }
    finally {
      try { await this.swarm.destroy({ force: true }); }
      finally {
        this.keys.peer.secretKey.fill(0);
        this.keys.swarm.secretKey.fill(0);
      }
    }
  }
}
