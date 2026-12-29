import b4a from 'b4a';
import { isNfc16 } from './unicode16.js';

export const MAX_FRAME = 8 * 1024 * 1024;
export const MAX_BODY = MAX_FRAME - 4;

export function invalid() { return new Error('Invalid NBE message'); }
export function view(bytes) { return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }

export class Reader {
  constructor(bytes, limit = MAX_BODY) {
    if (!b4a.isBuffer(bytes) || !Number.isSafeInteger(limit) || bytes.length > limit) throw invalid();
    this.bytes = bytes;
    this.offset = 0;
  }
  fixed(length) {
    if (length > this.bytes.length - this.offset) throw invalid();
    const value = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }
  u8() { return this.fixed(1)[0]; }
  u16() { return view(this.fixed(2)).getUint16(0, true); }
  u32() { return view(this.fixed(4)).getUint32(0, true); }
  u64() { return view(this.fixed(8)).getBigUint64(0, true); }
  u128() {
    const low = this.u64();
    return low | (this.u64() << 64n);
  }
  hash() { return this.fixed(32); }
  bool() {
    const value = this.u8();
    if (value > 1) throw invalid();
    return value === 1;
  }
  varint() {
    let value = 0n;
    for (let i = 0; i < 10; i++) {
      const byte = this.u8();
      if (i === 9 && byte > 1) throw invalid();
      const payload = byte & 127;
      value |= BigInt(payload) << BigInt(7 * i);
      if (!(byte & 128)) {
        if (i !== 0 && payload === 0) throw invalid();
        return value;
      }
    }
    throw invalid();
  }
  blob(max) {
    const length = this.varint();
    if (length > BigInt(max)) throw invalid();
    return this.fixed(Number(length));
  }
  string(max) {
    const bytes = this.blob(max);
    const text = b4a.toString(bytes, 'utf8');
    // Buffer decoding replaces invalid UTF-8. Require an exact round trip.
    if (!b4a.equals(b4a.from(text, 'utf8'), bytes) || !isNfc16(text)) throw invalid();
    return text;
  }
  finish() {
    if (this.offset !== this.bytes.length) throw invalid();
  }
}

export class Writer {
  constructor(limit = MAX_BODY) {
    if (!Number.isSafeInteger(limit) || limit < 0) throw invalid();
    this.limit = limit;
    this.parts = [];
    this.length = 0;
  }
  fixed(bytes, length) {
    if (!b4a.isBuffer(bytes) || bytes.length !== length || this.length + length > this.limit) throw invalid();
    this.parts.push(bytes);
    this.length += length;
  }
  u8(value) {
    if (!Number.isInteger(value) || value < 0 || value > 255) throw invalid();
    this.fixed(b4a.from([value]), 1);
  }
  u16(value) {
    if (!Number.isInteger(value) || value < 0 || value > 65535) throw invalid();
    const bytes = b4a.alloc(2);
    view(bytes).setUint16(0, value, true);
    this.fixed(bytes, 2);
  }
  u32(value) {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) throw invalid();
    const bytes = b4a.alloc(4);
    view(bytes).setUint32(0, value, true);
    this.fixed(bytes, 4);
  }
  u64(value) {
    // Use bigint throughout, so even the largest handles and counters are exact.
    if (typeof value !== 'bigint' || value < 0n || value > 0xffffffffffffffffn) throw invalid();
    const bytes = b4a.alloc(8);
    view(bytes).setBigUint64(0, value, true);
    this.fixed(bytes, 8);
  }
  u128(value) {
    if (typeof value !== 'bigint' || value < 0n || value >= (1n << 128n)) throw invalid();
    this.u64(value & 0xffffffffffffffffn);
    this.u64(value >> 64n);
  }
  hash(value) { this.fixed(value, 32); }
  bool(value) {
    if (typeof value !== 'boolean') throw invalid();
    this.u8(value ? 1 : 0);
  }
  varint(value) {
    if (!Number.isSafeInteger(value) || value < 0) throw invalid();
    while (value >= 128) {
      this.u8((value % 128) | 128);
      value = Math.floor(value / 128);
    }
    this.u8(value);
  }
  blob(bytes, max) {
    if (!b4a.isBuffer(bytes) || bytes.length > max) throw invalid();
    this.varint(bytes.length);
    this.fixed(bytes, bytes.length);
  }
  string(text, max) {
    if (typeof text !== 'string' || text.length > max) throw invalid();
    const bytes = b4a.from(text, 'utf8');
    if (bytes.length > max || b4a.toString(bytes, 'utf8') !== text || !isNfc16(text)) throw invalid();
    this.blob(bytes, max);
  }
  finish() { return b4a.concat(this.parts, this.length); }
}
