import EventEmitter from 'bare-events';
import b4a from 'b4a';
import process from 'bare-process';
import os from 'bare-os';
import { startSidecar } from '../main.js';
import { FrameDecoder, decodeSidecar } from '../src/nbe.js';

// Spec 11 §4. Length is four little-endian bytes. The two-byte version
// precedes the one-use secret or the single-byte Ready boolean.
const START = '220000000200' + '12'.repeat(32);
const READY = '03000000020001';
const REFUSED = '03000000020000';
const SHUTDOWN = '0c000000010000080100000000000000';
const ACK = '0d00000001000107010000000000000000';

for (const [label, input, start, status, expectedTail] of [
  ['success default', READY, true, 0, ACK],
  ['success off', READY, true, 0, ACK],
  ['success on', READY, true, 0, ACK],
  ['coalesced shutdown', READY + SHUTDOWN, true, 0, ACK],
  ['accepted=false', REFUSED, true, 1, ''],
  ['old Ready', '03000000010001', true, 1, ''],
  ['invalid bool', '03000000020002', true, 1, ''],
  ['truncated Ready', '030000000200', true, 1, ''],
  ['pre-auth application', SHUTDOWN, true, 1, ''],
  ['before connect', READY, false, 1, ''],
  ['second Ready', READY + READY, true, 1, ''],
  ['wrong parent', '', false, 1, ''],
  ['wrong owner', '', false, 1, ''],
  ['wrong socket mode', '', false, 1, ''],
  ['invalid domain settings', READY, true, 1, ''],
  ['failed construction', READY, true, 1, ''],
  ['failed start', READY, true, 1, ''],
  ['unexpected start error', READY, true, 1, ''],
  ['pending Start write', REFUSED, true, 1, ''],
]) {
  const pipe = new EventEmitter();
  const windows = process.platform === 'win32';
  if (windows && label === 'wrong socket mode') continue;
  const uid = windows ? 0 : os.userInfo().uid;
  pipe.remoteCredentials = () => ({
    pid: process.ppid + Number(label === 'wrong parent'),
    uid: uid + Number(label === 'wrong owner'),
    sid: label === 'wrong owner' ? 'S-1-5-18' : 'S-1-5-21-1',
  });
  const success = label.startsWith('success');
  const failureCode = label === 'failed start' ? 'EBUSY' : label === 'unexpected start error' ? 'constructor' : null;
  let destroyed = 0;
  let closed = 0;
  const buffers = [];
  let written = '';
  pipe.destroy = () => { destroyed++; pipe.emit('close'); };
  pipe.write = (bytes, done) => {
    buffers.push(bytes);
    written += b4a.toString(bytes, 'hex');
    if (label !== 'pending Start write') done();
  };
  const env = {
    NACRE_SIDECAR_SOCKET: 'fixture',
    NACRE_SIDECAR_SECRET: '12'.repeat(32),
    NACRE_SIDECAR_OWNER_SID: 'S-1-5-21-1',
    NACRE_SIDECAR_NATIVE_SEEN: '1',
    NACRE_SIDECAR_SEEN_MEMORY: '1000000',
    NACRE_SIDECAR_DATA_DIR: 'fixture',
    NACRE_SIDECAR_DOMAINS_COUNT: '1',
    NACRE_SIDECAR_DOMAINS_0: '0000',
    NACRE_SIDECAR_DOMAINS_DIGEST: '96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7',
  };
  if (label === 'success off') env.NACRE_SIDECAR_HOME_ROUTER = '0';
  if (label === 'success on') env.NACRE_SIDECAR_HOME_ROUTER = '1';
  if (label === 'invalid domain settings') env.NACRE_SIDECAR_DOMAINS_0 = '0001';
  env.NACRE_SIDECAR_THROUGHPUT = '12345';
  let created = 0;
  let settleStart;
  const starting = new Promise((resolve, reject) => {
    settleStart = failureCode ? () => reject(Object.assign(new Error(START), { code: failureCode })) : resolve;
  });
  let exits = 0;
  let exit;
  const exited = new Promise(resolve => { exit = code => { exits++; resolve(code); }; });
  startSidecar({
    env, unsetEnv: name => { delete env[name]; }, exit,
    connect: () => {
      if ('NACRE_SIDECAR_SECRET' in env) throw new Error('Secret survived connection');
      return pipe;
    },
    socketStat: () => ({ isSocket: () => true, uid, mode: label === 'wrong socket mode' ? 0o666 : 0o600 }),
    createTransport(config, emit) {
      created++;
      if (config.homeRouter !== (label === 'success on') || config.dataDir !== 'fixture' ||
          config.throughput !== 12345 || config.domains.length !== 0 ||
          Boolean(config.nativeSeen) !== windows) throw new Error(label + ' injected configuration');
      if (label === 'failed construction') throw new Error(START);
      return {
        start: () => {
          if (success) emit({ type: 'PeerEvent', request: 0n, peer: b4a.alloc(32, 7), up: true, via_relay: false });
          return starting;
        },
        close: async () => { closed++; },
      };
    },
  });
  const receive = hex => pipe.emit('data', b4a.from(hex, 'hex'));
  if (label === 'before connect') receive(input);
  pipe.emit('connect');
  if (written !== (start ? START : '') || created !== 0) throw new Error(label + ' initial output');
  if (input && label !== 'before connect') receive(input);
  let expected = (start ? START : '') + expectedTail;
  if (success || failureCode) {
    function messages() {
      const result = [];
      const decoder = new FrameDecoder();
      decoder.push(b4a.from(written.slice(START.length), 'hex'), body => result.push(decodeSidecar(body)));
      decoder.finish();
      return result;
    }
    const before = messages();
    if (success ? before.length !== 1 || before[0].type !== 'PeerEvent' : before.length !== 0) {
      throw new Error(label + ' output before start completed');
    }
    settleStart();
    await new Promise(resolve => setImmediate(resolve));
    const after = messages();
    const log = after.at(-1);
    const mode = label === 'success on' ? 'on' : 'off';
    const expectedLog = success ? 'Home router mode: ' + mode
      : failureCode === 'EBUSY' ? 'Seen storage is busy' : 'Transport startup failed';
    if (after.length !== (success ? 2 : 1) || log?.type !== 'Log' || log?.request !== 0n ||
        log?.level !== (success ? 0 : 2) ||
        log?.text !== expectedLog) {
      throw new Error(label + ' startup log');
    }
    if (written.slice(START.length).includes('12'.repeat(32))) throw new Error(label + ' output exposed the secret');
    expected = written + expectedTail;
    if (success) receive(SHUTDOWN);
  } else {
    settleStart();
  }
  pipe.emit('end');
  if (await exited !== status) throw new Error(label + ' exit');
  if (written !== expected) throw new Error(label + ' final output');
  const expectedCreated = Number(input.startsWith(READY) &&
    label !== 'before connect' && label !== 'invalid domain settings');
  if (created !== expectedCreated || destroyed !== 1 || exits !== 1 || closed !== created - Number(label === 'failed construction')) {
    throw new Error(label + ' transport cleanup');
  }
  if (start && buffers[0].some(byte => byte !== 0)) throw new Error(label + ' Start bytes survived');
}
console.log('Spec 11 startup transcripts passed');
