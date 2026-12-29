import b4a from 'b4a';
import {
  MIN_IMPROVEMENT_DECLARATION_BYTES, decodeBlockBody, decodeBlockHeader, decodeCommitment,
  decodeDeclaration, encodeBlockBody, encodeCommitment,
} from '../src/nbe-objects.js';
import { checkHistoricalCopy, decodeTransfer, encodeTransfer, gossipId, readGossip } from '../src/nbe.js';
import { Writer, view } from '../src/nbe-wire.js';
import { gossip } from './fixtures/gossip.js';

const fs = (typeof Bare === 'undefined' ? await import('node:fs') : await import('bare-fs')).default;
const { URL } = typeof Bare === 'undefined' ? await import('node:url') : await import('bare-url');
const read = path => fs.readFileSync(new URL(path, import.meta.url));

function check(condition, name) {
  if (!condition) throw new Error(name);
}
function accepts(fn) {
  try { fn(); return true; } catch { return false; }
}

const skippedWire = read('./fixtures/skipped-registration.body');
const skippedHeader = decodeBlockHeader(read('./fixtures/transport-framing-skipped.header'));
const enrolledWire = read('./fixtures/transport-framing-enrolled.body');
const enrolledHeader = decodeBlockHeader(read('./fixtures/transport-framing-enrolled.header'));
const channel = ({ network, fork }) => `nacre/${network}/${fork}/blocks`;

for (const [wire, header, size] of [[skippedWire, skippedHeader, 5632], [enrolledWire, enrolledHeader, 5729]]) {
  const { inv, inline } = readGossip(channel(header), gossip(wire, 6, undefined, header));
  check(wire.length === size && header.packageBytes === BigInt(size), 'mined package length');
  check(b4a.equals(header.bodyId, inv.id) && b4a.equals(inline, wire), 'mined body inline and committed ID');
  const get = { request: 1n, kind: 6, id: inv.id, offset: 0n, length: size };
  const packet = { type: 'Data', data: { get, total: BigInt(size), content: wire } };
  const { data } = decodeTransfer(encodeTransfer(packet));
  checkHistoricalCopy(inv, header, header, 6, data.content);
  check(b4a.equals(encodeBlockBody(decodeBlockBody(data.content)), wire), 'mined body bulk round trip');
}

const skipped = decodeBlockBody(skippedWire);
const enrolled = decodeBlockBody(enrolledWire);
const commit = enrolled.registrations[0];
const empty = skipped.registrations[0].declaration;
check(b4a.equals(empty, b4a.from([2, ...Array(12).fill(0)])), '13-byte empty declaration framed');
check(!accepts(() => decodeDeclaration(empty)), 'empty declaration is ineligible');
const declaration = read('./fixtures/rank-one-declaration.nbe');
check(BigInt(decodeDeclaration(declaration).length) === MIN_IMPROVEMENT_DECLARATION_BYTES, '40-byte rank-one declaration');
const minimum = encodeCommitment({ ...commit, declaration, bounty: null, expected: null, sponsor: null });
check(minimum.length === 5652 && decodeCommitment(minimum).declaration.length === 40, '5652-byte commitment');

for (const exponent of [29n, 30n, 40n]) {
  const registration = { registrationUnits: 2n ** exponent };
  const options = { registrationLimits: start => start === commit.start ? registration : undefined };
  check(b4a.equals(encodeBlockBody(decodeBlockBody(enrolledWire, options), options), enrolledWire),
    `wide start allowance at exponent ${exponent}`);
  check(b4a.equals(encodeCommitment(decodeCommitment(minimum, registration), registration), minimum),
    `wide commitment allowance at exponent ${exponent}`);
}
const unknownStart = { registrationLimits: () => undefined };
check(!accepts(() => decodeBlockBody(enrolledWire, unknownStart)), 'contextual decode rejects unknown start');
check(!accepts(() => encodeBlockBody(enrolled, unknownStart)), 'contextual encode rejects unknown start');

for (const count of [65535, 65536, 65537, 131071, 131072, 131073]) {
  const w = new Writer();
  w.u16(2);
  w.bool(false);
  w.u64(0n);
  w.varint(0);
  w.varint(count);
  const uses = b4a.alloc(27 * count);
  const fields = view(uses);
  for (let i = 0, offset = 0; i < count; i++, offset += 27) {
    uses[offset] = 1;
    fields.setUint32(offset + 1, i);
    uses[offset + 10] = 1;
    fields.setUint32(offset + 15, 1, true);
  }
  w.fixed(uses, uses.length);
  const decl = w.finish();
  const body = { ...enrolled, registrations: [{ ...commit, declaration: decl }] };
  const wire = encodeBlockBody(body);
  const { inv, inline } = readGossip(channel(enrolledHeader), gossip(wire, 6, undefined, enrolledHeader));
  check(b4a.equals(inline, wire) && b4a.equals(inv.id, gossipId(enrolledHeader, 6, wire)), 'context-free large body framing');
  for (const units of [1, 2, 4]) {
    const limits = { registrationUnits: units };
    const options = { registrationLimits: () => limits };
    const prefixFits = count <= 131072 * units;
    check(accepts(() => decodeBlockBody(wire, options)) === prefixFits, `body Use count ${count} / ${units}`);
    check(accepts(() => encodeBlockBody(body, options)) === prefixFits, `body writer Use count ${count} / ${units}`);
    check(accepts(() => decodeDeclaration(decl, limits)) === (count <= 65536 * units),
      `standalone declaration write count ${count} / ${units}`);
  }
}
console.log('Sidecar transport framing passed for both mined bodies, six write counts, and exponents 29/30/40');
