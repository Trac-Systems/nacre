import b4a from 'b4a';
import fs from 'bare-fs';
import os from 'bare-os';
import path from 'bare-path';

const ERRORS = [null, 'ENOENT', 'EBUSY', 'ESTALE', 'ENOMEM', 'ENOSPC', 'EACCES', 'EIO'];
export const NATIVE_SEEN_REQUIRED = 'Windows seen storage requires the native supervisor';

export function seenResourceError(code, message) {
  return Object.assign(new Error(message), { code });
}

export class WindowsSeenFiles {
  #generation;

  constructor(memory) {
    if (!Number.isSafeInteger(memory) || memory <= 0) throw seenResourceError('ENOMEM', 'Invalid seen memory allowance');
    this.memory = memory;
  }

  allowance() {
    return Math.min(this.memory, Math.floor(os.freemem() / 4));
  }

  call(op, file, expected, offset, length, resultBytes, payload) {
    const name = b4a.from(path.basename(file));
    const header = b4a.alloc(42 + name.length);
    header[0] = op.charCodeAt(0);
    header[1] = name.length;
    if (expected) header.set(expected.identity, 2);
    const view = new DataView(header.buffer, header.byteOffset, header.length);
    view.setBigUint64(26, BigInt(offset), true);
    view.setBigUint64(34, BigInt(length), true);
    header.set(name, 42);

    writeAll(header);
    if (payload) {
      checkStatus();
      writeAll(payload);
    }
    checkStatus();
    return readAll(resultBytes);
  }

  generation() {
    if (this.#generation) return this.#generation;
    const bytes = this.call('G', '', null, 0, 0, 28);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    this.#generation = {
      version: 2,
      pid: view.getUint32(16, true),
      created: view.getBigUint64(20, true).toString(16).padStart(16, '0'),
      token: b4a.toString(bytes.subarray(0, 16), 'hex'),
    };
    return this.#generation;
  }

  stat(file) {
    return decodeStamp(this.call('S', file, null, 0, 0, 32));
  }

  read(file, expected, offset, length) {
    return this.call('R', file, expected, offset, length, length);
  }

  append(file, expected, receipt) {
    return decodeStamp(this.call('A', file, expected, expected?.size ?? 0, receipt.length, 32, receipt));
  }

  truncate(file, expected, length) {
    return decodeStamp(this.call('T', file, expected, length, 0, 32));
  }

  remove(file, expected) {
    this.call('D', file, expected, expected.size, 0, 0);
  }
}

function checkStatus() {
  const [status] = readAll(1);
  if (status !== 0) {
    const code = ERRORS[status] ?? 'EIO';
    throw seenResourceError(code, 'Seen bucket operation failed (' + code + ')');
  }
}

function decodeStamp(bytes) {
  const size = Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.length).getBigUint64(24, true));
  if (!Number.isSafeInteger(size)) throw seenResourceError('EOVERFLOW', 'Seen bucket length is not addressable');
  return { identity: bytes.subarray(0, 24), size };
}

function writeAll(bytes) {
  for (let offset = 0; offset < bytes.length;) {
    const written = fs.writeSync(0, bytes, offset, bytes.length - offset, -1);
    if (!written) throw seenResourceError('EIO', 'Seen storage pipe write made no progress');
    offset += written;
  }
}

function readAll(length) {
  const bytes = b4a.alloc(length);
  for (let offset = 0; offset < length;) {
    const read = fs.readSync(0, bytes, offset, length - offset, -1);
    if (!read) throw seenResourceError('EIO', 'Seen storage pipe closed');
    offset += read;
  }
  return bytes;
}
