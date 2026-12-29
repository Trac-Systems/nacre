import Pipe from 'bare-pipe';
import os from 'bare-os';
import { startSidecar } from '../main.js';
import { configuredDomains } from '../src/locator.js';

// The supervisor test passes an already connected socket so this also runs
// in sandboxes that permit socket pairs but deny creating a listener.
startSidecar({
  connect: () => new Pipe(0),
  socketStat: () => ({ isSocket: () => true, uid: os.userInfo().uid, mode: 0o600 }),
  createTransport(config) {
    const domains = configuredDomains(config.domains);
    for (let network = 1; network <= domains.size; network++) {
      if (!domains.has(network + '/1')) throw new Error('Missing configured domain ' + network);
    }
    return {
      start: async () => {},
      close: async () => {},
      stats: request => ({ type: 'StatsReply', request, peers: 0, outbound: domains.size,
        relayed: 0, in_flight: 0, sent: 0n, received: 0n }),
    };
  },
});
