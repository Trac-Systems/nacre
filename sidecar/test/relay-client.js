// A real blind-relay control client against the serving sidecar. On loopback,
// the two configured swarm peers will usually connect directly; this probe
// reliably exercises the server's control-channel acceptance without forcing
// HyperDHT's private NAT traversal internals.
import DHT from 'hyperdht';
import { Client } from 'blind-relay';
import b4a from 'b4a';
import process from 'bare-process';

let dht, connection;
let closing = false;
async function close(code) {
  if (closing) return;
  closing = true;
  connection?.destroy();
  await dht?.destroy({ force: true }).catch(() => {});
  process.exit(code);
}
try {
  const bootstrap = process.argv[2]?.split(',');
  const relayKey = process.argv[3];
  if (!bootstrap?.length || bootstrap.some(entry => !/^127\.0\.0\.1:[0-9]+$/.test(entry)) || !/^[a-f0-9]{64}$/.test(relayKey || '')) throw new Error('Invalid loopback relay configuration');
  dht = new DHT({ bootstrap, host: '127.0.0.1' });
  await dht.fullyBootstrapped();
  connection = dht.connect(b4a.from(relayKey, 'hex'));
  connection.on('error', () => void close(1));
  connection.once('close', () => void close(1));
  const client = Client.from(connection, { id: connection.publicKey });
  client.on('error', () => void close(1));
  client.once('open', () => {
    process.stdout.write('RELAY_CLIENT_OPEN\n');
    process.stdin.resume();
    process.stdin.once('end', () => void close(0));
  });
} catch { await close(1); }
