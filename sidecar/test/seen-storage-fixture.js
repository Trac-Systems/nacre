import b4a from 'b4a';
import crypto from 'bare-crypto';
import fs from 'bare-fs';
import os from 'bare-os';
import { seenResourceError } from '../src/windows-seen.js';

// Keep explicitly assigned file IDs as bytes. Fixtures that replace a bucket
// use this partner to remove it and assign a fresh identity on creation.
export class SeenStorageFixture {
  constructor(firstFileNumber = 2n ** 53n + 3n) {
    this.nextFileNumber = firstFileNumber;
    this.identities = new Map();
    this.owner = {
      version: 2, pid: os.pid(), created: '0123456789abcdef',
      token: b4a.toString(crypto.randomBytes(16), 'hex'),
    };
    this.memory = 1_000_000;
  }

  allowance() { return this.memory; }
  generation() { return this.owner; }

  stat(file) {
    const size = fs.statSync(file).size;
    if (!this.identities.has(file)) {
      const identity = b4a.alloc(24);
      const view = new DataView(identity.buffer, identity.byteOffset, identity.length);
      view.setBigUint64(0, 0xfedcba9876543210n, true);
      view.setBigUint64(8, this.nextFileNumber++, true);
      this.identities.set(file, identity);
    }
    return { identity: this.identities.get(file), size };
  }

  verify(file, expected) {
    const current = this.stat(file);
    if (!b4a.equals(current.identity, expected.identity) || current.size !== expected.size) {
      throw seenResourceError('ESTALE', 'Fixture bucket identity or length changed');
    }
  }

  append(file, expected, bytes) {
    if (expected) {
      this.verify(file, expected);
      fs.appendFileSync(file, bytes);
    } else {
      fs.writeFileSync(file, bytes, { flag: 'wx' });
    }
    return this.stat(file);
  }

  read(file, expected, offset, length) {
    this.verify(file, expected);
    return fs.readFileSync(file).subarray(offset, offset + length);
  }

  truncate(file, expected, length) {
    this.verify(file, expected);
    fs.truncateSync(file, length);
    return this.stat(file);
  }

  remove(file, expected) {
    this.verify(file, expected);
    fs.unlinkSync(file);
    this.identities.delete(file);
  }
}

export function windowsSeenFixture() {
  return os.platform() === 'win32' ? new SeenStorageFixture() : null;
}
