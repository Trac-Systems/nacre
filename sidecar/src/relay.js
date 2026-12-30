// Blind relay modes (11 §4 SetRelay) on top of the vendored Intercom relay.
// A relay only pairs two raw UDX streams that carry an end-to-end encrypted
// Noise session between other peers. It never reads, stores or logs the
// forwarded bytes, and every node still checks everything it receives.
import b4a from 'b4a';
import BlindRelay from '../vendor/intercom-blind-relay/index.js';

export const RELAY_DIRECT = 0;
export const RELAY_CLIENT = 1;
export const RELAY_SERVE = 2;
export const MAX_RELAYS = 128;
export const MIN_IDLE_TIMEOUT_MS = 10_000;
// A direct peer stream that opened must deliver its Hello within this time,
// or it counts as a failed direct attempt.
export const HELLO_TIMEOUT_MS = 8000;
// After every relay of the list failed for a peer in a row, its next relay
// attempt waits, twice as long after each such round, up to the cap.
// Direct attempts go on meanwhile.
export const RELAY_BACKOFF_MS = 15_000;
export const RELAY_BACKOFF_CAP_MS = 10 * 60_000;

// Limits for a small public server, in the order the core passes them.
// They match nacre-p2p RelayLimits::default.
export const DEFAULT_RELAY_LIMITS = Object.freeze({
  maxSessions: 256,
  maxSessionsPerClient: 16,
  sessionBytesPerSecond: 2 * 1024 * 1024,
  totalBytesPerSecond: 8 * 1024 * 1024,
  idleTimeoutMs: 120_000,
});
const LIMIT_ORDER = ['maxSessions', 'maxSessionsPerClient', 'sessionBytesPerSecond', 'totalBytesPerSecond', 'idleTimeoutMs'];

const failure = message => new Error(`Blind relay: ${message}`);

export function relayMode(value) {
  if (value === undefined) return RELAY_DIRECT;
  if (!/^[012]$/.test(value)) throw new Error('Invalid relay mode');
  return Number(value);
}

// Lowercase hex transport keys, unique and in order. The all-zero key is no relay.
export function relayList(value) {
  if (value === undefined || value === '') return [];
  const keys = String(value).split(',');
  if (keys.length > MAX_RELAYS || keys.some(key => !/^[0-9a-f]{64}$/.test(key) || /^0+$/.test(key))) {
    throw new Error('Invalid relay list');
  }
  return [...new Set(keys)];
}

export function checkRelayLimits(limits) {
  const valid = LIMIT_ORDER.every(key => Number.isSafeInteger(limits[key]) && limits[key] > 0 && limits[key] <= 0xffffffff) &&
    limits.maxSessionsPerClient <= limits.maxSessions &&
    limits.sessionBytesPerSecond <= limits.totalBytesPerSecond &&
    limits.idleTimeoutMs >= MIN_IDLE_TIMEOUT_MS;
  if (!valid) throw new Error('Invalid relay limits');
  return Object.freeze({ ...limits });
}

// "sessions,per-client,session B/s,total B/s,idle ms" from the launch environment.
export function relayLimits(value) {
  if (value === undefined) return DEFAULT_RELAY_LIMITS;
  const parts = String(value).split(',');
  if (parts.length !== LIMIT_ORDER.length || parts.some(part => !/^[1-9][0-9]{0,9}$/.test(part))) {
    throw new Error('Invalid relay limits');
  }
  return checkRelayLimits(Object.fromEntries(LIMIT_ORDER.map((key, i) => [key, Number(parts[i])])));
}

// The vendored relay's options for these limits. Each relayed session joins
// two clients, each over its own control connection, so the relay admits up
// to two control connections per session. The pending bound follows the
// session bound.
export function relayOptions(limits) {
  return {
    maxSessions: limits.maxSessions,
    maxClients: 2 * limits.maxSessions,
    maxPending: limits.maxSessions,
    maxSessionsPerPeer: limits.maxSessionsPerClient,
    rateBytesPerSecond: limits.totalBytesPerSecond,
    rateBurstBytes: 2 * limits.totalBytesPerSecond,
    idleTimeoutMs: limits.idleTimeoutMs,
  };
}

// The vendored relay with a per-session byte rate, a hook for accepted
// client sessions and the route of each connection.
export class NacreBlindRelay extends BlindRelay {
  constructor(peer, { serve = false, relays = [], limits = DEFAULT_RELAY_LIMITS, helloTimeoutMs = 0 } = {}) {
    limits = checkRelayLimits(limits);
    super(peer, { serve, relays, ...relayOptions(limits) });
    // 0 for a transport with no domain, whose peers send no Hello.
    this.helloTimeoutMs = helloTimeoutMs;
    this.hellos = new Map();
    this.backoff = new WeakMap();
    this.counters.hello_timeouts = 0;
    this.counters.relay_backoffs = 0;
    this.sessionRate = limits.sessionBytesPerSecond;
    this.sessionBurst = 2 * limits.sessionBytesPerSecond;
    this.counters.session_rate_limited = 0;
    this.budgets = new WeakMap();
    this.closeHooks = new Map();
    this.onSession = null;
  }

  // Wrap the vendored dial: watch each peer dial this relay's client hooks
  // route, after the vendored close handler and before the swarm sees it.
  _installClient() {
    super._installClient();
    const swarm = this.peer.swarm;
    const dial = this.connect;
    this.connect = (remote, opts = {}) => {
      if (opts.keyPair !== swarm.keyPair) return dial(remote, opts);
      const info = swarm.peers.get(hexKey(remote));
      // While the peer's relay attempts back off, this attempt goes direct.
      if (opts.relayThrough && info && Date.now() < (this.backoff.get(info)?.until ?? 0)) {
        this.counters.relay_backoffs++;
        opts = { ...opts, relayThrough: null };
      }
      const connection = dial(remote, opts);
      if (info) this._watch(connection, info);
      return connection;
    };
    swarm.dht.connect = this.connect;
  }

  // A direct stream can open on this side only and never carry the peer's
  // Hello. The vendored relay counts any opened stream as a success and
  // keeps dialling directly. Bound the Hello: a stream without one is
  // destroyed as a failed direct attempt, so that the next attempt goes
  // through a relay of the list.
  _watch(connection, info) {
    const direct = !this.routes.get(connection);
    const generation = this.generation;
    let failed = false, opened = false;
    connection.once('open', () => {
      opened = true;
      if (!direct || !this.helloTimeoutMs || !this.options.relays.length || !this.started) return;
      this.hellos.set(connection, setTimeout(() => {
        this.hellos.delete(connection);
        failed = true;
        this.counters.hello_timeouts++;
        connection.destroy(failure('no Hello'));
      }, this.helloTimeoutMs));
    });
    connection.once('close', () => {
      this.admitted(connection);
      if (!this.started || generation !== this.generation) return;
      if (!direct) {
        this._relayed(info, opened);
        return;
      }
      if (!failed) return;
      this.counters.direct_failures++;
      info.forceRelaying = this.options.relays.length > 0;
    });
  }

  // Count a peer's relay attempts that never opened. An opened one clears
  // the count. A full round over the list arms the next wait.
  _relayed(info, opened) {
    if (opened) {
      this.backoff.delete(info);
      return;
    }
    const state = this.backoff.get(info) ?? { failures: 0, until: 0 };
    state.failures++;
    const relays = Math.max(1, this.options.relays.length);
    if (state.failures % relays === 0) {
      const rounds = state.failures / relays;
      state.until = Date.now() + Math.min(RELAY_BACKOFF_CAP_MS, RELAY_BACKOFF_MS * 2 ** Math.min(rounds - 1, 30));
    }
    this.backoff.set(info, state);
  }

  // The peer's Hello arrived on this stream.
  admitted(connection) {
    clearTimeout(this.hellos.get(connection));
    this.hellos.delete(connection);
  }

  // A new list also closes what still runs through a relay it dropped:
  // relayed peer connections, attempts and the control connections.
  setRelays(keys) {
    const relays = super.setRelays(keys);
    const dropped = route => !!route && !relays.includes(route);
    for (const connection of [...this.clientConnections]) {
      if (dropped(this.routes.get(connection))) connection.destroy();
    }
    for (const connection of [...this.attempts.keys()]) {
      if (dropped(this.routes.get(connection))) connection.destroy();
    }
    const self = this.peer.swarm?.keyPair?.publicKey;
    for (const [relay, { connection }] of [...this.controls]) {
      if (!relays.includes(relay) && !(self && relay === hexKey(self))) connection.destroy();
    }
    return relays;
  }

  // Whether this Noise stream runs through a relay rather than directly.
  relayed(connection) {
    return !!(this.routes.get(connection) || (connection?.rawStream && this.rawRoutes.get(connection.rawStream)));
  }

  // The vendored relay adds close listeners to each connection it sees and
  // leaves them when it stops. Note the ones it adds to a peer stream, so
  // that a stopped relay removes them and mode changes add none.
  _connection(connection) {
    const before = connection.userData?.isProtomux ? new Set(connection.listeners('close')) : null;
    super._connection(connection);
    if (!before || this.closeHooks.has(connection)) return;
    const added = connection.listeners('close').filter(listener => !before.has(listener));
    if (!added.length) return;
    const forget = () => this.closeHooks.delete(connection);
    connection.once('close', forget);
    this.closeHooks.set(connection, [...added, forget]);
  }

  async stop() {
    for (const timer of this.hellos.values()) clearTimeout(timer);
    this.hellos.clear();
    await super.stop();
    for (const [connection, listeners] of this.closeHooks) {
      for (const listener of listeners) connection.removeListener('close', listener);
    }
    this.closeHooks.clear();
  }

  _accept(connection, id) {
    super._accept(connection, id);
    // A relay client's control connection is no peer connection.
    if (this.sessions.has(connection)) this.onSession?.(connection);
  }

  // Note the bytes each raw stream received since its last charge. Both
  // directions of a session are charged together in the sweep.
  _measure(state, now) {
    const before = state.bytes;
    super._measure(state, now);
    state.uncharged = (state.uncharged ?? 0) + Math.max(0, state.bytes - before);
  }

  // The session's one byte budget, shared by both of its paired streams.
  // A pair's links point at each other; the initiator's link keys it.
  sessionBudget(link, now = Date.now()) {
    const lead = link.isInitiator || !link.remote ? link : link.remote;
    let budget = this.budgets.get(lead);
    if (!budget) {
      budget = { tokens: this.sessionBurst, refilled: now };
      this.budgets.set(lead, budget);
    }
    return budget;
  }

  // The vendored sweep enforces the total rate and idle timeout. Then
  // charge each session for the bytes both of its directions forwarded and
  // close a session over its own rate, leaving the client's others open.
  _sweep() {
    super._sweep();
    const now = Date.now();
    const charged = new Set();
    for (const state of this.sessions.values()) {
      for (const link of [...state.session._links.values()]) {
        const budget = this.sessionBudget(link, now);
        if (charged.has(budget)) continue;
        charged.add(budget);
        let bytes = 0;
        for (const raw of [link.stream, link.remote?.stream]) {
          const stream = raw && this.streams.get(raw);
          if (stream) {
            bytes += stream.uncharged ?? 0;
            stream.uncharged = 0;
          }
        }
        const refill = Math.max(0, now - budget.refilled) * this.sessionRate / 1000;
        budget.tokens = Math.min(this.sessionBurst, budget.tokens + refill) - bytes;
        budget.refilled = now;
        if (budget.tokens < 0) {
          this.counters.session_rate_limited++;
          link.destroyPair(failure('session rate limit'));
        }
      }
    }
  }

  // Counts for status reads: open relayed sessions, client control
  // sessions and forwarded bytes. No keys and no payload.
  usage() {
    return {
      sessions: this.server?.stats.pairings.active ?? 0,
      clients: this.sessions.size,
      bytes: this.counters.bytes,
    };
  }
}

export function hexKey(key) {
  return b4a.toString(key, 'hex');
}
