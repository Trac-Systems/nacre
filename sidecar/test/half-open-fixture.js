// The production sidecar on a path that opens directly but never carries
// the peer's Hello, for the loopback relay tests. Direct connections work,
// but this node never hands an inbound direct stream to its transport: the
// dialling peer sees a stream that opened and stays silent. Only streams
// that arrive through a blind relay reach the transport. As in
// nat-fixture.js the DHT stays firewalled, and a dial through a relay takes
// only the relay path (no hole punch, same-host shortcut or first probe).
import process from 'bare-process';
import { startSidecar } from '../main.js';
import { Transport, makeSwarm } from '../src/transport.js';

const refuse = () => false;

function silentSwarm(options, transport) {
  const swarm = makeSwarm({ ...options, dhtOptions: { ...options.dhtOptions, ephemeral: true, quickFirewall: false } });
  const { dht } = swarm;
  const connect = dht.connect;
  dht.connect = function (key, opts = {}) {
    if (!opts.relayThrough) return connect.call(this, key, opts);
    return connect.call(this, key, { ...opts, holepunch: refuse, localConnection: false, fastOpen: false });
  };
  const held = new Set();
  const emit = swarm.emit;
  swarm.emit = function (name, stream, info, ...rest) {
    if (name === 'connection' && info?.client !== true && transport()?.relay?.relayed(stream) !== true) {
      // Keep the stream open and silent until its dialler gives up.
      held.add(stream);
      stream.on('error', () => {});
      stream.once('close', () => held.delete(stream));
      return true;
    }
    return emit.call(this, name, stream, info, ...rest);
  };
  return swarm;
}

try {
  startSidecar({
    createTransport: (config, emit) => {
      let transport = null;
      transport = new Transport(config, emit, options => silentSwarm(options, () => transport));
      return transport;
    },
  });
} catch { process.exit(1); }
