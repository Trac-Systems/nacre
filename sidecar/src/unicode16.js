// Canonical decomposition, ordering and composition (UAX #15), using the
// generated Unicode 16.0.0 tables. Unassigned scalars have class zero and
// identity decomposition, regardless of the runtime's Unicode version.
import { combiningClasses, decompositions, compositions } from './unicode16-data.js';

const S_BASE = 0xac00;
const L_BASE = 0x1100;
const V_BASE = 0x1161;
const T_BASE = 0x11a7;
const L_COUNT = 19;
const V_COUNT = 21;
const T_COUNT = 28;
const N_COUNT = V_COUNT * T_COUNT;
const S_COUNT = L_COUNT * N_COUNT;

function combiningClass(cp) {
  return combiningClasses.get(cp) ?? 0;
}

function decompose(cp) {
  const s = cp - S_BASE;
  if (s >= 0 && s < S_COUNT) {
    const l = L_BASE + Math.floor(s / N_COUNT);
    const v = V_BASE + Math.floor((s % N_COUNT) / T_COUNT);
    const t = s % T_COUNT;
    return t === 0 ? [l, v] : [l, v, T_BASE + t];
  }
  return decompositions.get(cp) ?? [cp];
}

function compose(a, b) {
  const l = a - L_BASE;
  const v = b - V_BASE;
  if (l >= 0 && l < L_COUNT && v >= 0 && v < V_COUNT) {
    return S_BASE + (l * V_COUNT + v) * T_COUNT;
  }
  const s = a - S_BASE;
  const t = b - T_BASE;
  if (s >= 0 && s < S_COUNT && s % T_COUNT === 0 && t > 0 && t < T_COUNT) {
    return a + t;
  }
  return compositions.get(a * 0x110000 + b);
}

// Check scalar validity and NFC without changing the caller's text. Callers
// enforce UTF-8 byte bounds before invoking this function.
export function isNfc16(text) {
  const input = [];
  const ordered = [];
  const marks = [];
  function flushMarks() {
    // Stable sort preserves the relative order of equal combining classes.
    marks.sort((a, b) => combiningClass(a) - combiningClass(b));
    for (const mark of marks) ordered.push(mark);
    marks.length = 0;
  }

  for (const char of text) {
    const cp = char.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) return false;
    input.push(cp);
    for (const part of decompose(cp)) {
      if (combiningClass(part) === 0) {
        flushMarks();
        ordered.push(part);
      } else {
        marks.push(part);
      }
    }
  }
  flushMarks();

  const output = [];
  let starter = -1;
  let lastClass = 0;
  for (const cp of ordered) {
    const rank = combiningClass(cp);
    if (starter >= 0 && (lastClass === 0 || lastClass < rank)) {
      const composite = compose(output[starter], cp);
      if (composite !== undefined) {
        output[starter] = composite;
        continue;
      }
    }
    if (rank === 0) starter = output.length;
    output.push(cp);
    lastClass = rank;
  }
  return input.length === output.length && input.every((cp, i) => cp === output[i]);
}
