// The relay-only service behind `nacre relay serve`: a swarm identity, the
// DHT and a serving blind relay. No chain, no channels and no core
// connection. It forwards end-to-end encrypted Noise streams between other
// peers, never reads or stores them and logs nothing about them.
import b4a from 'b4a';
import crypto from 'bare-crypto';
import DHT from 'hyperdht';
import fs from 'bare-fs';
import Hyperswarm from 'hyperswarm';
import path from 'bare-path';
import process from 'bare-process';
import { openFlags } from '../vendor/intercom-sidechannel/seen.js';
import { loadSwarmKey } from './keys.js';
import { NacreBlindRelay, relayLimits } from './relay.js';

export const STATUS_FILE = 'status.json';
const STATUS_INTERVAL = 2000;
const noop = () => {};

export function relayServiceConfig(env) {
  const dataDir = env.NACRE_RELAY_DATA_DIR;
  if (!dataDir || !path.isAbsolute(dataDir)) throw new Error('Missing relay data directory');
  let port;
  if (env.NACRE_RELAY_PORT !== undefined) {
    port = /^[1-9][0-9]{0,4}$/.test(env.NACRE_RELAY_PORT) ? Number(env.NACRE_RELAY_PORT) : 0;
    if (port < 1 || port > 65535) throw new Error('Invalid relay port');
  }
  // A private loopback DHT for tests; otherwise HyperDHT's public bootstrap.
  let bootstrap;
  if (env.NACRE_RELAY_BOOTSTRAP !== undefined) {
    bootstrap = env.NACRE_RELAY_BOOTSTRAP.split(',');
    if (!bootstrap.length || bootstrap.length > 64 ||
        bootstrap.some(entry => !/^127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(entry))) {
      throw new Error('Invalid relay bootstrap');
    }
  }
  return { dataDir, port, bootstrap, limits: relayLimits(env.NACRE_SIDECAR_RELAY_LIMITS) };
}

// Replace the status file whole, owner-only, so a reader never sees a part.
export function writeStatus(dataDir, status) {
  const flags = openFlags();
  const { O_WRONLY, O_CREAT } = fs.constants;
  const file = path.join(dataDir, STATUS_FILE);
  const temp = path.join(dataDir, `.status-${crypto.randomBytes(8).toString('hex')}.tmp`);
  const bytes = b4a.from(JSON.stringify(status) + '\n');
  const fd = fs.openSync(temp, O_WRONLY | O_CREAT | flags.exclusive | flags.safe, 0o600);
  try {
    try { if (fs.writeSync(fd, bytes, 0, bytes.length, 0) !== bytes.length) throw new Error('Incomplete status write'); }
    finally { fs.closeSync(fd); }
    fs.renameSync(temp, file);
  } catch (error) {
    try { fs.unlinkSync(temp); } catch {}
    throw error;
  }
}

// One fixed line on stdout, written before anything else can stop the process.
function writeLine(text) {
  const bytes = b4a.from(text + '\n');
  try { fs.writeSync(1, bytes, 0, bytes.length); } catch {}
}

export async function startRelayService({
  env = process.env,
  stdin = process.stdin,
  exit = code => process.exit(code),
  log = writeLine,
} = {}) {
  const config = relayServiceConfig(env);
  const keyPair = loadSwarmKey(config.dataDir);
  const dht = new DHT({
    ...(config.port ? { port: config.port } : {}),
    ...(config.bootstrap ? { bootstrap: config.bootstrap, host: '127.0.0.1' } : {}),
  });
  // Inbound streams are relay control sessions. Room for each client the
  // relay admits (two per session) plus a margin; the relay itself
  // enforces the limits.
  const swarm = new Hyperswarm({ dht, keyPair, maxPeers: 2 * config.limits.maxSessions + 16, maxClientConnections: 1 });
  swarm.on('connection', connection => connection.on('error', noop));
  const relay = new NacreBlindRelay({ swarm }, { serve: true, limits: config.limits });
  let closing = false;
  let timer = null;
  const close = async code => {
    if (closing) return;
    closing = true;
    clearInterval(timer);
    try { await relay.stop(); } catch {}
    try { await swarm.destroy({ force: true }); } catch {}
    keyPair.secretKey.fill(0);
    exit(code);
  };
  // The supervising `nacre relay serve` holds stdin open for the child's
  // life, so the relay also stops when that process is killed.
  stdin.resume();
  stdin.once('end', () => void close(0));
  stdin.once('close', () => void close(0));
  try {
    await relay.start();
    // Announce the swarm key, so that clients can find this relay.
    await swarm.listen();
  } catch (error) {
    await close(1);
    throw error;
  }
  if (closing) return { relay, swarm, close };
  const port = config.port ?? dht.io.serverSocket?.address().port ?? null;
  const publish = () => {
    try { writeStatus(config.dataDir, { version: 1, port, ...relay.usage(), updated_ms: Date.now() }); }
    catch { void close(1); }
  };
  // The line precedes the first status, so a reader of both sees it.
  log(`Relay serving on UDP port ${port}`);
  publish();
  timer = setInterval(publish, STATUS_INTERVAL);
  return { relay, swarm, close };
}
