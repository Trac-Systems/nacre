// Hold one real node open for a browser script and drive the page on it.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Run the ignored test `name` of a test binary. It serves a node on loopback,
 * writes one JSON record and waits for `stop`. On macOS SANDBOX_PROFILE keeps
 * the node on loopback networking, unless this script runs in that sandbox already.
 */
export async function hold(binary, name) {
  const folder = mkdtempSync(join(tmpdir(), 'nacre-live-'));
  const link = join(folder, 'link');
  const command = [resolve(binary), '--ignored', '--exact', name];
  if (process.env.SANDBOX_PROFILE) command.unshift('sandbox-exec', '-f', process.env.SANDBOX_PROFILE);
  const node = spawn(command[0], command.slice(1), {
    cwd: fileURLToPath(new URL('../../crates/nacre', import.meta.url)),
    env: { ...process.env, NACRE_DASHBOARD_LINK: link, NACRE_TEST_OUTBOUND_SANDBOX: process.env.SANDBOX_PROFILE || process.env.NACRE_TEST_OUTBOUND_SANDBOX === '1' ? '1' : '' },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  let output = '';
  node.stdout.on('data', chunk => (output += chunk));
  let gone = false;
  const ended = new Promise(done => node.on('exit', code => {
    gone = true;
    // The test harness keeps a panic to itself until the end.
    if (code) console.log(`The node failed.\n${output}`);
    done(code);
  }));
  const stop = async () => {
    writeFileSync(`${link}.stop`, '');
    await ended;
    rmSync(folder, { recursive: true, force: true });
  };
  const began = Date.now();
  while (!existsSync(link) || !readFileSync(link, 'utf8').endsWith('}')) {
    if (gone) {
      rmSync(folder, { recursive: true, force: true });
      throw new Error(`The node stopped.\n${output}`);
    }
    await new Promise(done => setTimeout(done, 200));
  }
  console.log(`The node was ready after ${Math.round((Date.now() - began) / 1000)} s.`);
  const run = async command => {
    rmSync(`${link}.ran`, { force: true });
    writeFileSync(`${link}.next`, JSON.stringify(command));
    renameSync(`${link}.next`, `${link}.run`);
    while (!existsSync(`${link}.ran`) || !readFileSync(`${link}.ran`, 'utf8').endsWith('}')) {
      if (gone) throw new Error(`The node stopped.\n${output}`);
      await new Promise(done => setTimeout(done, 100));
    }
    return JSON.parse(readFileSync(`${link}.ran`, 'utf8'));
  };
  return {
    ready: JSON.parse(readFileSync(link, 'utf8')),
    stop,
    /** Keep the chain where it is, or let it go on. */
    pause: on => (on ? writeFileSync(`${link}.hold`, '') : rmSync(`${link}.hold`, { force: true })),
    /**
     * Sign one action with the main key of the fixture. A person does this
     * outside of the page, which never holds that key and never asks for it.
     */
    owner: async (page, account, operation, values) => {
      const input = await page.run(`Promise.all(['/api.js', '/money.js', '/nbe.js', '/format.js'].map(path => import(path))).then(async ([api, m, n, f]) => {
        const values = ${JSON.stringify(values)};
        for (const name of ['amount', 'delay']) if (name in values) values[name] = BigInt(values[name]);
        const [at, { owner }] = await Promise.all([api.call('chain/head'), m.sessionKeys('${account}')]);
        const [units, until, rate] = [500000n, BigInt(at.height) + 36n, owner.rate * 2n || 1n];
        return {
          submit: { at, sender: '${account}', lane: 0, nonce: String(owner.lanes[0]), max_base_fee: String(rate), tip: '0', unit_limit: String(units), valid_until: String(until), sponsor: null, payer_proof: null, memo: '',
            budget: { account: '${account}', key_id: 0, fee_cap: String(f.baseFee(rate, units)), spend_cap: '100000000000', expiry: String(until + 1n), requests: 1 } },
          action: n.encodeAction('${operation}', values),
        };
      })`);
      return run({ name: operation.replace('/', ' '), input });
    },
    /** Add blocks at once, for dates that are far away. */
    mine: blocks => run({ name: 'mine', input: { blocks } }),
    /** Any other command the held node knows, such as `agent` or `payment`. */
    command: (name, input) => run({ name, input }),
  };
}

/** What a person does on a page: open a screen, click a button, fill a field. */
export const hands = page => {
  const self = {
    open: async path => {
      await page.run(`location.hash = '#/${path}'`);
      await new Promise(done => setTimeout(done, 200));
      await page.settle();
    },
    /** Press a button, once it is there. */
    click: async text => {
      const found = `[...document.querySelectorAll('dialog[open] button, main button')].filter(node => node.getClientRects().length && node.textContent.trim() === ${JSON.stringify(text)}).at(-1)`;
      await page.wait(`Boolean(${found})`, `the button ${text}`, 30).catch(async error => { throw new Error(`${error.message}\nThe screen says: ${(await self.text()).slice(0, 1500)}`); });
      await page.run(`${found}.click()`);
    },
    set: (label, value) => page.run(`(() => { const all = [...document.querySelectorAll('main label'), ...document.querySelectorAll('dialog[open] label')].filter(node => node.getClientRects().length && node.textContent === ${JSON.stringify(label)}); const field = all.find(node => node.closest('dialog')) ?? all[0]; const input = document.getElementById(field.htmlFor); if (input.type === 'checkbox') input.checked = ${JSON.stringify(value)}; else input.value = ${JSON.stringify(value)}; input.dispatchEvent(new Event('change', { bubbles: true })); })()`),
    text: () => page.run("[...document.querySelectorAll('dialog[open]')].at(-1)?.textContent ?? document.querySelector('main').textContent"),
    /** What the icons next to the labels explain, in the open dialog or on the screen. */
    why: () => page.run("[...([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.querySelector('main')).querySelectorAll('.info')].map(node => node.getAttribute('aria-label')).join(' ')"),
    /** Wait for a text in the open dialog, or on the screen when none is open. */
    see: (text, what = text, seconds = 60) => page.wait(`([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.querySelector('main')).textContent.includes(${JSON.stringify(text)})`, what, seconds),
    close: () => page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())"),
    /** What the network asks for each byte it stores, in its smallest unit. */
    storage: async () => BigInt(await page.run("import('/api.js').then(async api => (await api.call('wallet/storage-price')).per_byte)")),
    /** Choose a file in the last file field of the open dialog, or of the screen. */
    file: async path => {
      const { root } = await page.on('DOM.getDocument');
      const { nodeIds } = await page.on('DOM.querySelectorAll', { nodeId: root.nodeId, selector: await page.run("document.querySelector('dialog[open] input[type=file]') ? 'dialog[open] input[type=file]' : 'main input[type=file]'") });
      await page.on('DOM.setFileInputFiles', { nodeId: nodeIds.at(-1), files: [path] });
    },
    /**
     * Review and approve the open payment form. The test chain adds a block
     * every few seconds, and a block during the review asks for another one.
     * `says` has to stand in the review.
     */
    agree: async (yes, picture, says = '') => {
      for (let turn = 0; turn < 8; turn += 1) {
        await self.click('Review');
        await page.wait("document.querySelector('dialog.review')", 'the review', 60);
        const review = await self.text();
        if (!review.includes(says)) throw new Error(`The review does not say "${says}": ${review}`);
        if (picture) await page.shot(picture, false);
        // A new block takes the button away before anyone can press it.
        await page.run(`[...document.querySelectorAll('dialog.review footer button')].find(node => node.textContent === ${JSON.stringify(yes)})?.click()`);
        await page.wait("!document.querySelector('dialog.review') || document.querySelector('dialog.review .form-error:not([hidden])')", 'an answer', 60);
        const refusal = await page.run("document.querySelector('dialog.review .form-error')?.textContent ?? ''");
        if (!refusal) return;
        if (!/The chain moved on|A new block arrived/.test(refusal)) throw new Error(`Refused: ${refusal}`);
        console.log('A block landed during the review. Reviewing again.');
        await self.click('Close');
        await page.wait("!document.querySelector('dialog.review')", 'the form again');
      }
      throw new Error('Every review was too late.');
    },
  };
  return self;
};
