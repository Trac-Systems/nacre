// Lock money by a block, by a secret and in escrow on a real node, and get it
// out again.
//
//   node tools/dashboard/locks.mjs TEST_BINARY OUTPUT_DIR
//
// It holds the same fixture node as live.mjs and can run beside it.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

/** Where this node would ask about the other side of a swap. Nothing is asked here. */
const ENDPOINT = { endpoint: 'your Bitcoin endpoint', contract: 'the swap contract there', endpoint_unit: 'bitcoin-blocks', contract_unit: 'bitcoin-blocks' };

const { ready, stop, pause, owner } = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
const chrome = await launch();
try {
  const { url, account, provider, data } = ready;
  const page = await chrome.page();
  const shot = name => page.shot(join(out, `locks-${name}.png`), false);
  await page.go(url);
  await page.wait("document.querySelector('.shell')", 'the dashboard', 30);
  const { open, click, set, text, see, close, agree, storage } = hands(page);
  const form = (part, what) => page.wait(`document.querySelector('dialog[open]')?.textContent.includes(${JSON.stringify(part)})`, what, 60);
  /** The page sends the next payment only after the last one is in a block. */
  const landed = async () => {
    const from = await height();
    for (let turn = 0; await height() < from + 2; turn += 1) {
      if (turn > 120) throw new Error('No new block.');
      await new Promise(done => setTimeout(done, 250));
    }
  };
  const height = () => page.run("import('/api.js').then(async api => Number((await api.call('chain/head')).height))");
  const field = name => page.run(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === '${name}').htmlFor).value`);
  await open('wallet');
  await click('Watch');
  await set('Address', account);
  await set('Name', 'Fixture');
  await click('Watch account');
  await see('Balance');
  await open('wallet/scheduled');

  /** Lock money and return the transaction the page hands out. */
  const lock = async (title, yes, fields, picture) => {
    await click(title);
    await form('Highest price per unit', `the form: ${title}`);
    for (const [name, value] of Object.entries(fields)) await set(name, value);
    await agree(yes, picture && join(out, `locks-${picture}.png`));
    await see('Give the transaction ID to everyone else in it.');
    const tx = await page.run("document.querySelector('dialog[open] code.full').textContent");
    await close();
    await landed();
    return tx;
  };
  /** Open a locking transaction once it shows `wanted`. */
  const reopen = async (tx, wanted) => {
    for (let turn = 0; ; turn += 1) {
      await set('Their transaction', tx);
      await page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent.trim() === 'Locked money').querySelector('form').requestSubmit()");
      await page.wait("document.querySelector('dialog[open]') || document.querySelector('main .form-error:not([hidden])')", 'the transaction', 60);
      if (await page.run(`document.querySelector('dialog[open]')?.textContent.includes(${JSON.stringify(wanted)}) ?? false`)) return;
      await close();
      if (turn > 40) throw new Error(`Never saw ${wanted}: ${await text()}`);
      await new Promise(done => setTimeout(done, 1000));
    }
  };
  const gone = async () => { await page.wait("!document.querySelector('dialog[open]')", 'the page', 60); await landed(); };
  /** The list of the account knows that the lock is settled, and nothing is offered any more. */
  const settled = async (tx, button) => {
    await reopen(tx, 'Settled');
    assert.equal(await page.run(`[...document.querySelectorAll('dialog[open] .btn')].some(node => node.textContent === '${button}')`), false);
    await close();
  };
  const rows = "[...[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelectorAll('tbody tr')].map(row => row.querySelector('.pill').textContent)";

  // Three locks at once, so their blocks pass together.
  const now = await height();
  const timed = await lock('Lock until a block', 'Lock 0.01 NACRE', { To: provider, Amount: '0.01', 'Unlock at block': String(now + 14) }, 'time-review');
  await click('Lock with a secret');
  await form('Hash of the secret', 'the secret form');
  await click('Make a new secret');
  await see('Save this secret now');
  const secret = await page.run("document.querySelector('dialog[open] .copybox code').textContent");
  assert.equal(await field('Hash of the secret'), createHash('sha256').update(Buffer.from(secret, 'hex')).digest('hex'));
  await set('To', provider);
  await set('Amount', '0.02');
  await agree('Lock 0.02 NACRE', join(out, 'locks-secret-review.png'));
  await see('Give the transaction ID to everyone else in it.');
  assert.ok((await text()).includes(secret), 'the secret is shown once more');
  const hidden = await page.run("document.querySelector('dialog[open] code.full').textContent");
  await close();
  // Nothing else goes out before that block. Otherwise two payments would share a number.
  await open('wallet');
  await click('Send');
  await form('ready to spend', 'the send form');
  await set('To', provider);
  await set('Amount', '0.001');
  await click('Review');
  await page.wait("document.querySelector('dialog.review') || document.querySelector('dialog[open] .form-error:not([hidden])')", 'an answer', 60);
  const early = await page.run("document.querySelector('dialog[open] .form-error:not([hidden])')?.textContent ?? 'the block came first'");
  assert.match(early, /Your last payment still waits for its block|the block came first/);
  await close();
  console.log(`A payment right behind it: ${early}`);
  await open('wallet/scheduled');
  await landed();
  const late = await lock('Lock with a secret', 'Lock 0.015 NACRE', { To: provider, Amount: '0.015', Hash: 'own', 'Hash of the secret': 'cd'.repeat(32), 'Refund from block': String(await height() + 5) });
  console.log('Money was locked until a block and with two secrets.');

  await reopen(hidden, 'Waiting for the secret');
  await shot('secret');
  await click('Release');
  await form('Written as', 'the release form');
  await set('Secret', 'ab'.repeat(32));
  await click('Review');
  await form('This is not the secret of this lock', 'the wrong secret');
  await set('Secret', secret);
  await agree('Release', join(out, 'locks-release-review.png'));
  await gone();
  await reopen(late, 'Can be refunded');
  await click('Refund');
  await form('Refund a lock', 'the refund form');
  await agree('Refund');
  await gone();
  await reopen(timed, 'Can be released');
  await shot('time');
  await click('Release');
  await form('Release a lock', 'the release form');
  await agree('Release');
  await gone();
  await settled(timed, 'Release');
  await settled(late, 'Refund');
  await open('home');
  await open('wallet/scheduled');
  await page.wait(`${rows}.length === 3`, 'the list of the locks', 60);
  assert.deepEqual(await page.run(rows), ['Settled', 'Settled', 'Settled']);
  console.log('The secret released one lock, one was refunded and one opened at its block. The list shows all three as settled.');

  // Two escrows. This account funds both and is the arbiter, so it may decide either way.
  const terms = { To: provider, 'Who decides': account, 'Deadline block': String(await height() + 500) };
  const first = await lock('Pay through escrow', 'Fund escrow 0.02 NACRE', { ...terms, Amount: '0.02' }, 'escrow-review');
  const second = await lock('Pay through escrow', 'Fund escrow 0.01 NACRE', { ...terms, Amount: '0.01' });
  await reopen(second, 'Waiting for a decision');
  await close();
  // The chain stands still like it does for a stopped node.
  pause(true);
  await new Promise(done => setTimeout(done, 1500));
  const price = await storage();
  // Either side of an escrow decides with its main key, outside of the page.
  for (const [tx, action, shown] of [[first, 'release', 'Release escrow'], [second, 'refund', 'Refund escrow']]) {
    await open('home');
    await open('wallet/scheduled');
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${tx}', 0, 5))`);
    const answer = await owner(page, account, `wallet/escrow-${action}`, { id: made });
    assert.equal(answer.worked, true, answer.shown);
    assert.ok(answer.shown.includes(`${shown} ${made}`), answer.shown);
    // The deposit is the one the page showed for the 250 bytes of an escrow.
    assert.match(answer.shown, new RegExp(`Return storage deposit ${250n * price} to`), answer.shown);
    await reopen(tx, 'Settled');
    await shot(`escrow-${action}`);
    await close();
  }
  pause(false);
  console.log('One escrow was released and one sent back with the main key. The page shows both as settled.');

  // The node plans a swap only with a chain its operator set up.
  await open('wallet/scheduled');
  const ask = async () => {
    await click('Plan a swap');
    await set('Your amount', '0.05');
    await set('Your refund from block', String(await height() + 300));
    await set('Their deadline, Bitcoin block', '912345');
    await click('Show the plan');
  };
  await ask();
  await see('Bitcoin is not set up');
  await close();
  mkdirSync(join(data, 'swap-endpoints'), { mode: 0o700 });
  writeFileSync(join(data, 'swap-endpoints', 'BTC.json'), JSON.stringify(ENDPOINT), { mode: 0o600 });
  await ask();
  await see('Swap with Bitcoin');
  await shot('swap');
  assert.ok((await text()).includes('Bitcoin block 912,345'));
  await close();
  console.log('A swap was planned once Bitcoin was set up on this node.');

  // Locked with too little time left, a missing answer and a refused second try are expected.
  const wrong = page.problems.filter(line => !/status of (401|403|404|409)/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
