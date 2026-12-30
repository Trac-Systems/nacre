import b4a from 'b4a';
import { decodeParameterTable, encodeParameterTable } from '../src/nbe-objects.js';
import { Reader, Writer } from '../src/nbe-wire.js';

const fs = (typeof Bare === 'undefined' ? await import('node:fs') : await import('bare-fs')).default;
const { URL } = typeof Bare === 'undefined' ? await import('node:url') : await import('bare-url');
const trace = JSON.parse(fs.readFileSync(new URL('../../spec/traces/00-genesis.json', import.meta.url), 'utf8'));
const fixture = trace.objects.find(entry => entry.type === 'ParameterTable');
const reader = new Reader(b4a.from(fixture.nbe, 'hex'));
if (reader.u16() !== 1) throw new Error('parameter table version');
const rows = Array.from({ length: Number(reader.varint()) }, () => ({
  file: reader.u8(), name: reader.string(64), value: reader.u128(),
  low: reader.u128(), high: reader.u128(), unit: reader.string(64),
}));
reader.finish();

const workMemory = { file: 6, name: 'WorkMemory', value: 11n, low: 11n, high: 11n, unit: 'blocks' };
const workIndex = rows.findIndex(row => row.file === 6 && ['WorkMemory', 'WorkWindow'].includes(row.name));
if (rows[workIndex - 1]?.name !== 'TableBytes' || rows[workIndex + 1]?.name !== 'BlockMillis') {
  throw new Error('WorkMemory canonical row order');
}
rows[workIndex] = workMemory;
const wire = encodeParameterTable(rows);
const decoded = decodeParameterTable(wire);
if (decoded.length !== rows.length || Object.keys(workMemory).some(key => decoded[workIndex][key] !== workMemory[key]) ||
    !b4a.equals(encodeParameterTable(decoded), wire)) {
  throw new Error('WorkMemory parameter table round trip');
}

function reject(run, context) {
  try { run(); } catch { return; }
  throw new Error(context);
}

for (const [row, context] of [
  [{ ...workMemory, name: 'WorkWindow', value: 120n, low: 32n, high: 2016n }, 'retired work row'],
  [{ ...workMemory, value: 12n }, 'changed WorkMemory value'],
  [{ ...workMemory, high: 12n }, 'changed WorkMemory bound'],
]) {
  const invalidRows = rows.slice();
  invalidRows[workIndex] = row;
  reject(() => encodeParameterTable(invalidRows), context + ' encoder');
  const writer = new Writer();
  writer.u16(1);
  writer.varint(invalidRows.length);
  for (const entry of invalidRows) {
    writer.u8(entry.file);
    writer.string(entry.name, 64);
    writer.u128(entry.value);
    writer.u128(entry.low);
    writer.u128(entry.high);
    writer.string(entry.unit, 64);
  }
  reject(() => decodeParameterTable(writer.finish()), context + ' decoder');
}

console.log('parameter schema tests passed');
