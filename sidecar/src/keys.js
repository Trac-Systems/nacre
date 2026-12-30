// Separate Ed25519 transport seeds. The core owns a private data directory
// and serializes sidecar lifetimes. Publish complete files atomically so a
// crash during write cannot replace a previously established identity.
import b4a from 'b4a';
import fs from 'bare-fs';
import path from 'bare-path';
import process from 'bare-process';
import crypto from 'bare-crypto';
import DHT from 'hyperdht';
import { openFlags } from '../vendor/intercom-sidechannel/seen.js';
import { openPrivateRead, windowsDirectory } from './private-file.js';

const flags = openFlags();
const { O_RDONLY, O_WRONLY, O_CREAT } = fs.constants;
const windows = process.platform === 'win32';

function privateDirectory(directory) {
  if (windows) {
    windowsDirectory(directory);
    return;
  }
  try { fs.mkdirSync(directory, { mode: 0o700 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  const stat = fs.lstatSync(directory);
  if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700) throw new Error('Invalid key directory');
}

function readSeed(file) {
  const fd = windows ? openPrivateRead(file) : fs.openSync(file, O_RDONLY | flags.safe);
  const seed = b4a.alloc(32);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size !== 32 || (!windows && (stat.mode & 0o777) !== 0o600)) {
      throw new Error('Invalid transport seed');
    }
    let offset = 0;
    while (offset < seed.length) {
      const read = fs.readSync(fd, seed, offset, seed.length - offset, offset);
      if (read === 0) throw new Error('Incomplete transport seed');
      offset += read;
    }
    return seed;
  } catch (error) {
    seed.fill(0);
    throw error;
  } finally { fs.closeSync(fd); }
}

function loadSeed(directory, name) {
  const file = path.join(directory, name);
  // Windows Core provisions and verifies both seed identities under its lease.
  // Its pinned handles prevent replacement while the sidecar reads by name.
  if (windows) return readSeed(file);
  try { return readSeed(file); }
  catch (error) { if (error.code !== 'ENOENT') throw error; }

  const seed = crypto.randomBytes(32);
  const temp = path.join(directory, `.seed-${crypto.randomBytes(16).toString('hex')}.tmp`);
  let created = false;
  try {
    const fd = fs.openSync(temp, O_WRONLY | O_CREAT | flags.exclusive | flags.safe, 0o600);
    created = true;
    try {
      if (fs.writeSync(fd, seed, 0, seed.length, 0) !== seed.length) throw new Error('Incomplete seed write');
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    try { fs.linkSync(temp, file); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    return readSeed(file);
  } finally {
    seed.fill(0);
    if (created) fs.unlinkSync(temp);
  }
}

function loadPair(directory, name) {
  const seed = loadSeed(directory, name);
  try { return DHT.keyPair(seed); }
  finally { seed.fill(0); }
}

export function loadTransportKeys(dataDir) {
  const directory = path.join(dataDir, 'keys');
  privateDirectory(directory);
  const peer = loadPair(directory, 'peer.key');
  try {
    const swarm = loadPair(directory, 'swarm.key');
    if (peer.publicKey.equals(swarm.publicKey)) {
      swarm.secretKey.fill(0);
      throw new Error('Transport identities must be distinct');
    }
    return { peer, swarm };
  } catch (error) {
    peer.secretKey.fill(0);
    throw error;
  }
}

// The relay-only service has one identity: the swarm key its clients dial.
// It is created on first start, owner-only, and kept across restarts.
export function loadSwarmKey(dataDir) {
  const directory = path.join(dataDir, 'keys');
  privateDirectory(directory);
  return loadPair(directory, 'swarm.key');
}
