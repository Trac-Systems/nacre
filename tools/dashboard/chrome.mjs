// A very small driver for headless Chromium over its debug socket. It uses a
// new temporary profile every time and never an installed browser's profile.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';

function binary() {
  if (process.env.CHROMIUM) return process.env.CHROMIUM;
  const cache = join(homedir(), 'Library/Caches/ms-playwright');
  const builds = existsSync(cache) ? readdirSync(cache).filter(name => name.startsWith('chromium_headless_shell-')).sort() : [];
  for (const build of builds.reverse()) {
    for (const folder of readdirSync(join(cache, build))) {
      for (const name of ['chrome-headless-shell', 'headless_shell']) {
        const path = join(cache, build, folder, name);
        if (existsSync(path)) return path;
      }
    }
  }
  throw new Error('Set CHROMIUM to a headless Chromium binary.');
}

export async function launch() {
  const profile = mkdtempSync(join(tmpdir(), 'nacre-shots-'));
  // Inside our own loopback sandbox the browser cannot set up a second one.
  const inner = process.env.NACRE_TEST_OUTBOUND_SANDBOX === '1' ? ['--no-sandbox'] : [];
  const child = spawn(binary(), [...inner, '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--hide-scrollbars', '--disable-gpu', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  // A script that fails must not leave its browser behind.
  process.once('exit', () => child.kill('SIGKILL'));
  const address = await new Promise((resolve, reject) => {
    let text = '';
    child.stderr.on('data', chunk => {
      text += chunk;
      const found = /ws:\/\/\S+/.exec(text);
      if (found) resolve(found[0]);
    });
    child.on('exit', () => reject(new Error(`Chromium did not start.\n${text}`)));
  });
  const socket = new WebSocket(address);
  await new Promise(resolve => socket.addEventListener('open', resolve, { once: true }));
  let next = 0;
  const waiting = new Map();
  const listeners = new Set();
  socket.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) {
      const { resolve, reject } = waiting.get(message.id);
      waiting.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result);
    } else listeners.forEach(listener => listener(message));
  });
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    waiting.set((next += 1), { resolve, reject });
    socket.send(JSON.stringify({ id: next, method, params, sessionId }));
  });

  return {
    async page({ width = 1360, height = 900, scale = 1.5, mobile = false, theme = 'dark' } = {}) {
      const { browserContextId } = await send('Target.createBrowserContext');
      const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
      const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
      const on = (method, params) => send(method, params, sessionId);
      const problems = [];
      listeners.add(({ method, params, sessionId: from }) => {
        if (from !== sessionId) return;
        if (method === 'Runtime.exceptionThrown') problems.push(params.exceptionDetails.exception?.description ?? params.exceptionDetails.text);
        if (method === 'Log.entryAdded' && params.entry.level === 'error') problems.push(`${params.entry.text} ${params.entry.url ?? ''}`);
      });
      await on('Runtime.enable');
      await on('Log.enable');
      await on('Page.enable');
      await on('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile });
      await on('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }] });
      const run = async expression => {
        const { result, exceptionDetails } = await on('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
        if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
        return result.value;
      };
      const wait = async (expression, what = expression, seconds = 5) => {
        for (let i = 0; i < seconds * 20; i += 1) {
          if (await run(expression)) return;
          await new Promise(resolve => setTimeout(resolve, 50));
        }
        throw new Error(`Timed out: ${what}\n${problems.join('\n')}`);
      };
      return {
        problems, run, wait, on,
        go: url => on('Page.navigate', { url }),
        settle: async () => {
          await wait("document.querySelectorAll('[aria-busy], .skeleton').length === 0", 'panels to load');
          await new Promise(resolve => setTimeout(resolve, 150));
        },
        shot: async (path, whole = true) => {
          // Grow the window to the content, so one picture shows the screen.
          const tall = whole ? await run("Math.ceil((document.querySelector('main')?.getBoundingClientRect().height ?? 0) + (document.querySelector('main')?.getBoundingClientRect().top ?? 0) + 60)") : height;
          await on('Emulation.setDeviceMetricsOverride', { width, height: Math.min(Math.max(height, tall), 4000), deviceScaleFactor: scale, mobile });
          await new Promise(resolve => setTimeout(resolve, 200));
          const { data } = await on('Page.captureScreenshot', { format: 'png' });
          writeFileSync(path, Buffer.from(data, 'base64'));
          await on('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile });
        },
        close: () => send('Target.disposeBrowserContext', { browserContextId }),
      };
    },
    async close() {
      child.removeAllListeners('exit');
      const gone = new Promise(resolve => child.once('exit', resolve));
      child.kill();
      await gone;
      rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
    },
  };
}
