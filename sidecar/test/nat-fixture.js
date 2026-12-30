// The production sidecar behind a NAT that cannot be hole punched, for the
// loopback relay tests. Its DHT stays firewalled, so peers never treat it as
// an open address. Toward any peer but its relays it refuses every hole
// punch and neither tries the same-host address shortcut nor a first probe
// straight to the peer's address, and its server refuses hole punches and
// offers no local address. Two such nodes can only reach each other through
// a blind relay, which stays reachable like a public server.
import b4a from 'b4a';
import process from 'bare-process';
import { startSidecar } from '../main.js';
import { Transport, makeSwarm } from '../src/transport.js';

const refuse = () => false;

function natSwarm(options, relays) {
  const swarm = makeSwarm({ ...options, dhtOptions: { ...options.dhtOptions, ephemeral: true, quickFirewall: false } });
  const { dht } = swarm;
  const connect = dht.connect;
  dht.connect = function (key, opts = {}) {
    if (relays.includes(b4a.toString(key, 'hex'))) return connect.call(this, key, opts);
    return connect.call(this, key, { ...opts, holepunch: refuse, localConnection: false, fastOpen: false });
  };
  swarm.server.holepunch = refuse;
  swarm.server._shareLocalAddress = false;
  return swarm;
}

try {
  startSidecar({ createTransport: (config, emit) => new Transport(config, emit, options => natSwarm(options, config.relays)) });
} catch { process.exit(1); }
