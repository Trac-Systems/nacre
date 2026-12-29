// Runtime floor for the sidecar. Peers send JSON and other data the sidecar parses, so the bundled runtime must carry
// the V8 fix for the JSON.parse memory bug (CVE-2026-143945, fixed in V8 15.7; Bare 1.37+, pinned here at Bare >= 1.40,
// whose 1.37-1.39 predecessors also exit silently during async WebAssembly work). Refuse to start on anything older.
export const MIN_BARE = [1, 40];
export const MIN_V8 = [15, 7];

function parse(version, parts) {
  if (typeof version !== 'string' || version.length > 64 || !/^[0-9]+(\.[0-9]+)*$/.test(version)) return null;
  const numbers = version.split('.').slice(0, parts).map(Number);
  if (numbers.length < parts || numbers.some(n => !Number.isSafeInteger(n))) return null;
  return numbers;
}

function atLeast(version, floor) {
  const numbers = parse(version, floor.length);
  if (!numbers) return false;
  for (let i = 0; i < floor.length; i++) {
    if (numbers[i] !== floor[i]) return numbers[i] > floor[i];
  }
  return true;
}

/** True only when both the Bare and the V8 versions are at or above the floor. Unknown or malformed means no. */
export function runtimeSupported(versions) {
  return Boolean(versions) && atLeast(versions.bare, MIN_BARE) && atLeast(versions.v8, MIN_V8);
}
