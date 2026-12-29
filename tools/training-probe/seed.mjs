// Isolated three-node HyperDHT test network over loopback, the
// same seed the ops_matrix loopback harness starts (tests/ops_matrix/support.rs).
// It also creates the transport identities of the named sidecar stores and
// writes their Noise keys and the bootstrap endpoints to seed-ready.json.
// Run with the pinned Bare runtime from inside the node's sidecar bundle.
import fs from 'bare-fs';
import process from 'bare-process';
import createTestnet from 'hyperdht/testnet.js';
import { loadTransportKeys } from './src/keys.js';

const ids = JSON.parse(process.env.NACRE_OPS_STORES).map(directory => {
  const keys = loadTransportKeys(directory);
  const noise = Array.from(keys.swarm.publicKey);
  keys.swarm.secretKey.fill(0);
  keys.peer.secretKey.fill(0);
  return noise;
});
const network = await createTestnet(3, { host: '127.0.0.1' });
const endpoints = network.bootstrap.map(({ host, port }) => host + ':' + port);
const temporary = new URL('./seed-ready.tmp', import.meta.url);
fs.writeFileSync(temporary, JSON.stringify([ids, endpoints]));
fs.renameSync(temporary, new URL('./seed-ready.json', import.meta.url));
process.stdin.resume();
process.stdin.once('end', async () => {
  await network.destroy();
  process.exit(0);
});
