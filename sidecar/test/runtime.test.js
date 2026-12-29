import { runtimeSupported } from '../src/runtime.js';

function check(condition, name) { if (!condition) throw new Error(name); }

let runtimeFloorChecks = 0;
if (typeof Bare !== 'undefined') {
  const ok = [
    { bare: '1.40.0', v8: '15.9.128.16' },
    { bare: '1.40.1', v8: '15.7.0' },
    { bare: '2.0.0', v8: '16.0.1' },
    { bare: '1.41', v8: '15.7' },
  ];
  const refused = [
    { bare: '1.39.0', v8: '15.9.128.16' },
    { bare: '1.36.2', v8: '14.8.178.1' },
    { bare: '1.40.0', v8: '15.6.999' },
    { bare: '1.40.0', v8: '14.99.0' },
    { bare: '1.40.0' },
    { v8: '15.9.128.16' },
    { bare: '1.40.0-rc.1', v8: '15.9.128.16' },
    { bare: '1.40.0', v8: '' },
    { bare: 140, v8: '15.9' },
    { bare: '1', v8: '15.9' },
    null,
    undefined,
  ];
  for (const v of ok) check(runtimeSupported(v), 'should accept ' + JSON.stringify(v));
  for (const v of refused) check(!runtimeSupported(v), 'should refuse ' + JSON.stringify(v));
  check(runtimeSupported(Bare.versions), 'the bundled runtime must pass its own floor');
  runtimeFloorChecks = ok.length + refused.length + 1;
}

for (const [component, baseline, first, second] of [
  ['bare', { bare: '1.40', v8: '15.7' }, '1', 40],
  ['v8', { bare: '1.40', v8: '15.7' }, '15', 7],
]) {
  for (const [minor, expected] of [[second - 1, false], [second, true], [second + 1, true]]) {
    const version = first + '.' + minor;
    const accepted = runtimeSupported({ ...baseline, [component]: version });
    console.log(`runtime ${component} version=${version} expected=${expected} observed=${accepted}`);
    check(accepted === expected, 'Runtime minor floor');
  }
  for (const [length, expected] of [[63, true], [64, true], [65, false]]) {
    const version = first + '.' + String(second).padStart(length - first.length - 1, '0');
    const accepted = runtimeSupported({ ...baseline, [component]: version });
    console.log(`runtime ${component} length=${length} characters expected=${expected} observed=${accepted}`);
    check(accepted === expected, 'Runtime version length');
  }
  for (const suffix of ['\n', '\r', '.', '-rc.1']) {
    check(!runtimeSupported({ ...baseline, [component]: baseline[component] + suffix }), 'Version suffix');
  }
  for (const delta of [-1n, 0n, 1n]) {
    const major = BigInt(Number.MAX_SAFE_INTEGER) + delta;
    const expected = delta <= 0n;
    const accepted = runtimeSupported({ ...baseline, [component]: major + '.0' });
    console.log(`runtime ${component} major=${major} expected=${expected} observed=${accepted}`);
    check(accepted === expected, 'Runtime version major precision');
  }
}

const bare = typeof Bare !== 'undefined';
const process = (await (bare ? import('bare-process') : import('node:process'))).default;
if (process.argv.includes('--audit')) {
  await import('hyperdht');
  await import('sodium-native');
  await import('udx-native');
  let addons;
  if (bare) {
    await import('../main.js');
    await import('./compat.test.js');
    await import('bare-subprocess');
    const fs = (await import('bare-fs')).default;
    const path = (await import('bare-path')).default;
    const { pathToFileURL } = await import('bare-url');
    const lock = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, '../package-lock.json'), 'utf8'));
    addons = [];
    for (const key of Object.keys(lock.packages)) {
      if (!key) continue;
      const prebuilds = path.resolve(import.meta.dirname, '..', key, 'prebuilds');
      if (!fs.existsSync(prebuilds)) continue;
      for (const host of fs.readdirSync(prebuilds)) {
        if (host !== Bare.Addon.host && !host.startsWith(Bare.Addon.host + '-')) continue;
        const directory = path.join(prebuilds, host);
        for (const name of fs.readdirSync(directory)) {
          if (!name.endsWith('.bare')) continue;
          const file = path.join(directory, name);
          const real = fs.realpathSync(file);
          if (Bare.Addon.loaded(pathToFileURL(file)) || Bare.Addon.loaded(pathToFileURL(real))) addons.push(real);
        }
      }
    }
  } else {
    await import('trac-wallet');
    addons = process.report.getReport().sharedObjects.filter(file => file.endsWith('.node'));
  }
  if (process.platform !== 'win32' || bare) check(addons.length > 0, 'No native addons were observed');
  console.log(JSON.stringify({ runtime: bare ? 'Bare' : 'Node', pid: process.pid,
    arch: process.arch, executable: process.execPath, versions: process.versions, addons: addons.sort() }));
  // Keep the process available for Get-Process -Id <pid> -Module on Windows.
  if (process.argv.includes('--hold')) setInterval(() => {}, 1000);
}

if (runtimeFloorChecks) console.log('runtime floor tests passed', runtimeFloorChecks);
