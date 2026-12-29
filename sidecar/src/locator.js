// One data context per authenticated stream and selected domain:
// nacre-data/8 with Hello 8 for a founding domain, nacre-data/7 with Hello 7
// otherwise. Protomux pairs channels by protocol name, so a founding domain
// never opens with an earlier peer. Pages and inventories are hints for
// Rust. No history is maintained here.
import b4a from 'b4a';
import c from 'compact-encoding';
import crypto from 'bare-crypto';
import { PART_BYTES, decodeTransfer, encodeTransfer, sameGet } from './nbe.js';
import {
  controlKind, dataProtocol, decodeControl, encodeControl, helloVersion, matchesReply, protocolEnabled,
  sameDomain, sameRoute, topic,
} from './nbe.js';

const TIMEOUT = 20000;
// A fresh starting point keeps stale Serve replies from a previous launch
// separate from this child's handles. Never put these on the remote wire.
const seed = crypto.randomBytes(8);
let lastHandle = new DataView(seed.buffer, seed.byteOffset, 8).getBigUint64(0, true) >> 1n;

function expire(map, now) {
  for (const [id, entry] of map) {
    if (now >= entry.deadline) {
      entry.release?.();
      map.delete(id);
    }
  }
}

const OUTSTANDING = 16;
const PROOF_SLOTS = 2;
const proofKind = kind => kind === 64 || kind >= 70 && kind <= 72;
const proofPacket = packet => proofKind(packet.type === 'Get' ? packet.get.kind : packet.kind);

function hasRoom(requests, packet) {
  if (requests.size >= OUTSTANDING) return false;
  if (proofPacket(packet)) return true;
  let ordinary = 0;
  for (const entry of requests.values()) if (!proofPacket(entry.packet)) ordinary++;
  return ordinary < OUTSTANDING - PROOF_SLOTS;
}
const PEER_BYTES = 33554432;

export class PartSlots {
  constructor() {
    this.peers = new Map();
  }

  reserve(peer, direction, length, now, kind) {
    for (const entries of this.peers.values()) {
      for (const part of entries) if (now >= part.deadline) part.release();
    }
    const key = b4a.toString(peer, 'hex');
    const entries = this.peers.get(key) ?? new Set();
    if (!this.peers.has(key) && this.peers.size >= 64) return null;
    let count = 0, ordinary = 0, bytes = 0;
    for (const entry of entries) {
      if (entry.direction === direction) {
        count++;
        if (!entry.priority) ordinary++;
      }
      bytes += entry.length;
    }
    const priority = proofKind(kind);
    if (count >= OUTSTANDING || !priority && ordinary >= OUTSTANDING - PROOF_SLOTS ||
        length > PEER_BYTES - bytes) return null;
    const entry = { direction, length, priority, deadline: now + TIMEOUT, release: () => {
      entries.delete(entry);
      if (!entries.size && this.peers.get(key) === entries) this.peers.delete(key);
    } };
    this.peers.set(key, entries);
    entries.add(entry);
    return entry.release;
  }
}

const netKey = net => net.network + '/' + net.fork;

export function configuredDomains(domains) {
  const local = new Map();
  if (!Array.isArray(domains) || domains.length > 256) throw new Error('Invalid domains');
  for (const hello of domains) {
    if (hello.type !== 'Hello' || local.has(netKey(hello.route))) throw new Error('Invalid domain');
    // Keep an immutable-by-ownership copy of the exact local configuration.
    const wire = encodeControl(hello, hello.route);
    const copy = decodeControl(wire);
    local.set(netKey(hello.route), { hello: copy, wire, topic: topic(hello.route), protocol: dataProtocol(copy) });
  }
  return local;
}

// Track remote and local requests separately. The IPC handle for SendControl
// has no relationship to either map. Expired replies can never resurrect one.
function correlate(packet, requests, replies, now) {
  if (packet.type === 'Locate' || packet.type === 'Find') {
    expire(requests, now);
    if (requests.has(packet.request) || !hasRoom(requests, packet)) return false;
    requests.set(packet.request, { packet, deadline: now + TIMEOUT });
  } else if (packet.type === 'Page' || packet.type === 'Found') {
    const entry = replies.get(packet.request);
    if (!entry || now >= entry.deadline || !matchesReply(entry.packet, packet)) return false;
    replies.delete(packet.request);
  }
  return true;
}

export class Locator {
  constructor(stream, domains, emit, admitted, admit, slots) {
    this.contexts = new Map();
    this.peer = stream.remotePublicKey;
    this.emit = emit;
    this.admit = admit;
    this.slots = slots;
    for (const [key, domain] of domains) {
      const { route } = domain.hello;
      const ctx = { domain, remote: null, outgoing: new Map(), incoming: new Map() };
      const mux = stream.userData;
      const version = helloVersion(domain.hello);
      const channel = mux.createChannel({
        protocol: domain.protocol, id: domain.topic,
        onopen: () => {
          if (admit(domain.wire.length)) ctx.message.send(domain.wire);
          else channel.close();
        },
        onclose: () => {
          expire(ctx.outgoing, Infinity);
          expire(ctx.incoming, Infinity);
          this.contexts.delete(key);
          // The IPC peer-down event invalidates every core binding to this
          // stream. Tear it down if a negotiated domain closes on its own.
          if (ctx.remote && !stream.destroying && !stream.destroyed) stream.destroy();
        },
      });
      if (!channel) continue;
      ctx.channel = channel;
      ctx.message = channel.addMessage({
        encoding: c.raw,
        onmessage: bytes => {
          if (channel.closed || !admit(bytes.length)) return;
          let packet;
          try {
            if (bytes[2] === 4 || bytes[2] === 5) {
              if (!ctx.remote || bytes.length > PART_BYTES + 70) throw new Error();
              this.receivePart(ctx, decodeTransfer(bytes));
              return;
            }
            // Largest control is a full Page. Bound before copying from a
            // possibly much larger Protomux batch into a pending request.
            if (bytes.length > 5177) throw new Error();
            packet = decodeControl(b4a.from(bytes), route);
          } catch { channel.close(); return; }
          if (!ctx.remote) {
            // The exact Hello of this domain's version comes first. An older
            // Hello on a founding channel is refused before any other packet.
            if (packet.type !== 'Hello' || !sameDomain(domain.hello, packet)) { channel.close(); return; }
            ctx.remote = packet;
            admitted();
          } else {
            if (packet.type === 'Hello') { channel.close(); return; }
            const kind = controlKind(packet);
            if (kind !== null && !protocolEnabled(version, kind)) { channel.close(); return; }
            if (packet.inv && !admit(0, packet.inv)) return;
            if (!correlate(packet, ctx.incoming, ctx.outgoing, Date.now())) return;
          }
          emit({ type: 'ReceiveControl', request: 0n, route, peer: stream.remotePublicKey, packet });
        },
      });
      this.contexts.set(key, ctx);
      channel.open();
    }
  }

  // Reserve at most 16 incoming and 16 outgoing parts per peer. With
  // 1 MiB parts this also bounds the sum of requested bytes to 32 MiB.
  inFlight(direction = 'outgoing') {
    const now = Date.now();
    let count = 0;
    for (const ctx of this.contexts.values()) {
      expire(ctx[direction], now);
      for (const entry of ctx[direction].values()) if (entry.packet.type === 'Get') count++;
    }
    return count;
  }

  receivePart(ctx, packet) {
    const route = ctx.domain.hello.route;
    const peer = this.peer;
    if (packet.type === 'Get') {
      const get = packet.get;
      const now = Date.now();
      expire(ctx.incoming, now);
      if (!ctx.domain.hello.kinds.includes(get.kind) ||
          !hasRoom(ctx.incoming, packet) || ctx.incoming.has(get.request)) return;
      const release = this.slots.reserve(peer, 'incoming', get.length, now, get.kind);
      if (!release) return;
      const request = ++lastHandle;
      // Do not retain a Protomux batch while waiting for the core.
      get.id = b4a.from(get.id);
      ctx.incoming.set(get.request, { packet, handle: request, deadline: now + TIMEOUT, release });
      this.emit({ type: 'ServeRequest', request, route, peer, get });
    } else {
      const data = packet.data;
      const request = data.get.request;
      const entry = ctx.outgoing.get(request);
      if (!entry || entry.packet.type !== 'Get' || Date.now() >= entry.deadline ||
          !sameGet(entry.packet.get, data.get)) return;
      ctx.outgoing.delete(request);
      try { this.emit({ type: 'FetchResult', request, route, peer, data }); }
      finally { entry.release(); }
    }
  }

  fetch({ request, route, get }) {
    const ctx = this.contexts.get(netKey(route));
    if (!ctx?.remote || !ctx.channel.drained || !sameRoute(ctx.domain.hello.route, route) ||
        !ctx.remote.kinds.includes(get.kind) || request !== get.request) return false;
    const now = Date.now();
    expire(ctx.outgoing, now);
    if (!hasRoom(ctx.outgoing, { type: 'Get', get }) || ctx.outgoing.has(request)) return false;
    const wire = encodeTransfer({ type: 'Get', get });
    if (!this.admit(wire.length)) return false;
    const release = this.slots.reserve(this.peer, 'outgoing', get.length, now, get.kind);
    if (!release) return false;
    ctx.outgoing.set(request, { packet: decodeTransfer(wire), deadline: now + TIMEOUT, release });
    ctx.message.send(wire);
    return true;
  }

  serve({ request, route, peer, data }) {
    const ctx = this.contexts.get(netKey(route));
    if (!ctx?.remote || !ctx.channel.drained || !sameRoute(ctx.domain.hello.route, route) || !b4a.equals(peer, this.peer)) return false;
    const entry = ctx.incoming.get(data.get.request);
    if (!entry || entry.handle !== request || Date.now() >= entry.deadline || !sameGet(entry.packet.get, data.get)) return false;
    const wire = encodeTransfer({ type: 'Data', data });
    if (!this.admit(wire.length)) return false;
    ctx.incoming.delete(data.get.request);
    try { ctx.message.send(wire); }
    finally { entry.release(); }
    return true;
  }

  admitted(net) {
    return !!this.contexts.get(netKey(net))?.remote;
  }

  send(route, packet) {
    const ctx = this.contexts.get(netKey(route));
    if (!ctx || !sameRoute(ctx.domain.hello.route, route) || ctx.channel.closed) return false;
    const wire = encodeControl(packet, route);
    // Opening the mux already queues the pinned Hello. Never send a second.
    if (packet.type === 'Hello') return !ctx.remote && b4a.equals(wire, ctx.domain.wire);
    if (!ctx.remote || !ctx.channel.drained) return false;
    const copy = decodeControl(wire, route);
    const kind = controlKind(copy);
    if (kind !== null && !protocolEnabled(helloVersion(ctx.domain.hello), kind)) return false;
    if (!this.admit(wire.length) || !correlate(copy, ctx.outgoing, ctx.incoming, Date.now())) return false;
    ctx.message.send(wire);
    return true;
  }
}
