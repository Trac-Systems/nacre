// Real socket/authentication/restart fixture with no network. Marker files
// choose startup failures; Publish's single inline test byte chooses reply failures.
import b4a from 'b4a';
import crypto from 'bare-crypto';
import fs from 'bare-fs';
import os from 'bare-os';
import path from 'bare-path';
import Pipe from 'bare-pipe';
import process from 'bare-process';
import { decodeDomainEnvironment } from '../main.js';
import { configuredDomains } from '../src/locator.js';
import { FrameDecoder, decodeCore, encodeSidecar, frame } from '../src/nbe.js';

const secret = b4a.from(process.env.NACRE_SIDECAR_SECRET, 'hex');
os.unsetEnv('NACRE_SIDECAR_SECRET');
if (process.env.NACRE_SIDECAR_SECRET !== undefined) process.exit(1);
const dataDir = process.env.NACRE_SIDECAR_DATA_DIR;
const marker = name => fs.existsSync(path.join(dataDir, name));
if (marker('exit-before-start')) process.exit(17);
if (marker('delay-connect')) await new Promise(resolve => setTimeout(resolve, 1000));
const socket = Pipe.createConnection(process.env.NACRE_SIDECAR_SOCKET);
const decoder = new FrameDecoder(3);
const channels = new Set();
// These mock counters expose joined channel count and a public random launch
// identifier, allowing tests to observe replay and distinguish generations.
const id = crypto.randomBytes(8);
const launch = new DataView(id.buffer, id.byteOffset, id.byteLength).getBigUint64(0, true);
let phase = 'ready';
let domains = 0;
let hung = false;
let lastStats = 0n;
let lastRequest = 0n;
function send(message) { socket.write(frame(encodeSidecar(message))); }
function ack(request, status = 0) { send({ type: 'Ack', request, status }); }
function stats(request) {
  return { type: 'StatsReply', request, peers: channels.size, outbound: domains, relayed: 0,
    in_flight: 0, sent: launch, received: 0n };
}
socket.once('connect', () => {
  if (marker('stall-start')) return;
  // Spec 11 §4, including the little-endian 34-byte body length.
  const start = b4a.concat([b4a.from([34, 0, 0, 0, 2, 0]), secret]);
  secret.fill(0);
  if (marker('reject-start')) start[6] ^= 1;
  if (marker('old-start')) start[4] = 1;
  if (marker('truncated-start')) {
    socket.end(start.subarray(0, -1), () => start.fill(0));
    return;
  }
  if (marker('premature-frame')) {
    const premature = frame(encodeSidecar({ type: 'Log', request: 0n, level: 0, text: '' }));
    const coalesced = b4a.concat([start, premature]);
    start.fill(0);
    socket.write(coalesced, () => coalesced.fill(0));
  } else socket.write(start, () => start.fill(0));
});
socket.on('data', chunk => decoder.push(chunk, body => {
  if (phase === 'ready') {
    if (!b4a.equals(body, b4a.from([2, 0, 1]))) { process.exit(1); return; }
    decoder.expectedBody = null;
    domains = configuredDomains(decodeDomainEnvironment(process.env)).size;
    phase = 'commands';
    if (marker('second-start')) {
      // Consume the one-shot marker here so the initial Ready cannot race
      // the test removing it, and the replacement will authenticate normally.
      fs.unlinkSync(path.join(dataDir, 'second-start'));
      socket.write(b4a.concat([b4a.from([34, 0, 0, 0, 2, 0]), b4a.alloc(32)]));
    }
    return;
  }
  const message = decodeCore(body);
  if (message.request <= lastRequest) process.exit(1);
  lastRequest = message.request;
  switch (message.type) {
    case 'Join':
      if (message.channel.endsWith('/headers')) {
        setTimeout(() => { channels.add(message.channel); ack(message.request); }, 200);
      } else if (message.channel.endsWith('/releases')) ack(message.request, 1);
      else { channels.add(message.channel); ack(message.request); }
      break;
    case 'Leave': channels.delete(message.channel); ack(message.request); break;
    case 'SetRelay': ack(message.request, message.mode === 0 ? 0 : 2); break;
    case 'AddPeer': ack(message.request); break;
    case 'Publish':
      switch (message.payload[message.payload.length - 1]) {
        case 1: process.exit(17); break;
        case 2: ack(message.request); hung = true; break;
        case 3: send(stats(message.request)); break; // wrong reply type
        case 4: ack(message.request); ack(message.request); break; // reused reply
        case 5: ack(message.request, 1); break;
        case 6:
          // Fit within the reply channel while overflowing unsolicited events.
          for (let i = 0; i < 80; i++) send({ type: 'Log', request: 0n, level: 0, text: '' });
          ack(message.request);
          break;
        case 7: ack(message.request); hung = true; send(stats(lastStats)); break;
        default: ack(message.request);
      }
      break;
    case 'Stats':
      if (!hung) { lastStats = message.request; send(stats(message.request)); }
      break;
    case 'Shutdown':
      socket.write(frame(encodeSidecar({ type: 'Ack', request: message.request, status: 0 })), () => process.exit(0));
      break;
  }
}));
socket.on('end', () => { secret.fill(0); process.exit(0); });
socket.on('error', () => { secret.fill(0); process.exit(1); });
