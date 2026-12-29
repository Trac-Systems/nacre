// A private HyperDHT bootstrap for the Rust integration tests. Only the
// loopback bootstrap addresses are written to stdout.
import createTestnet from 'hyperdht/testnet.js';
import process from 'bare-process';

let net;
try {
  net = await createTestnet(3, { host: '127.0.0.1' });
  process.stdout.write(net.bootstrap.map(({ host, port }) => `${host}:${port}`).join(',') + '\n');
  process.stdin.resume();
  process.stdin.once('end', async () => {
    await net.destroy();
    process.exit(0);
  });
} catch (error) {
  // Only print an OS error code, never a dependency exception or key data.
  const code = typeof error?.code === 'string' && /^[A-Z0-9_]+$/.test(error.code) ? error.code : 'FAILED';
  process.stderr.write(`Local HyperDHT testnet: ${code}\n`);
  await net?.destroy();
  process.exit(1);
}
