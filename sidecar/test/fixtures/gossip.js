import { gossipId } from '../../src/nbe.js';
import b4a from 'b4a';

// Spec 11 §3 and §6. Net (4,0), kind 5, ID [7;32], length 591, inline absent.
export const GOSSIP_HEX = '01000100040000000000000005' +
  '0707070707070707070707070707070707070707070707070707070707070707' +
  '4f0200000000000000';

export const route = { network: 4, fork: 0, genesis: b4a.alloc(32) };
export const hello = { type: 'Hello', route, split: null, kinds: [5, 6, 58, 59, 70, 73] };
export const point = i => ({ index: BigInt(i), id: b4a.alloc(32, i) });
export const locate = { type: 'Locate', request: 9n, anchors: [2, 1, 0].map(point), limit: 2 };
export const page = { type: 'Page', request: 9n, common: point(2), entries: [3, 4].map(point), more: true };
export function body(size) {
  const bytes = b4a.alloc(size, 0xa5);
  // Include a SignedTx prefix. The block owner checks the action and
  // witness grammar after the transport has checked routing and framing.
  bytes.fill(0, 0, 114);
  bytes.set([6, 0, 0, 1, 1, 0, 1, 0, 4]);
  bytes[109] = 1;
  return bytes;
}

export function gossip(inline = null, kind = inline === null ? 5 : 6, length = 591n, net = route) {
  const header = b4a.from(GOSSIP_HEX, 'hex');
  const fields = new DataView(header.buffer, header.byteOffset, header.byteLength);
  fields.setUint32(4, net.network, true);
  fields.setUint32(8, net.fork, true);
  header[12] = kind;
  if (inline === null) {
    fields.setBigUint64(45, length, true);
    return header;
  }
  header.set(gossipId(net, kind, inline), 13);
  fields.setBigUint64(45, BigInt(inline.length), true);
  header[53] = 1;
  const count = [];
  length = inline.length;
  while (length >= 128) {
    count.push((length % 128) | 128);
    length = Math.floor(length / 128);
  }
  count.push(length);
  return b4a.concat([header, b4a.from(count), inline]);
}
