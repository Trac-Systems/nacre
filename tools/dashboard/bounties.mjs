// Open a bounty, show its test and pay it out on a real node, and open a tab
// with a key the node makes.
//
//   node tools/dashboard/bounties.mjs TEST_BINARY OUTPUT_DIR
//
// It holds the same fixture node as live.mjs and can run beside it. The node
// signs everything with its approved session key and checks each budget, so
// this also proves that the page works out the storage deposits right.

import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop, mine, pause } = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
const chrome = await launch();
try {
  const page = await chrome.page();
  const shot = name => page.shot(join(out, `bounties-${name}.png`), false);
  // Blocks come only when this script asks for them.
  pause(true);
  await page.go(ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard', 30);
  const { open, click, set, text, see, close, agree, file, why, storage } = hands(page);
  const fresh = async path => { await open('home'); await open(path); };
  const spendable = () => page.run(`Promise.all([import('/api.js'), import('/money.js')]).then(([, m]) => m.sessionKeys('${ready.account}')).then(({ keys: [key], spendable }) => [String(spendable), String(key.spend.cap - key.spend.left), String(key.requests.cap - key.requests.left)])`);

  await open('wallet');
  await click('Watch');
  await set('Address', ready.account);
  await set('Name', 'Fixture');
  await click('Watch account');
  await see('Balance');
  await open('wallet/security');
  await see('Spending key 0', 'the spending key', 30);
  await see('1,000 of 1,000');
  await open('wallet/scheduled');
  await click('Prepay a provider');
  await see('Highest price per unit', 'the form');
  assert.ok((await why()).includes('Leave this empty and the node makes one'));
  await set('Provider', ready.provider);
  await set('Deposit', '0.01');
  await agree('Prepay 0.01 NACRE', join(out, 'bounties-own-key.png'));
  await page.wait("!document.querySelector('dialog[open]')", 'the page', 60);
  await mine(1);
  await fresh('wallet');
  await see('Prepaid to a provider', 'the payment in the history', 30);
  await page.shot(join(out, 'bounties-wallet.png'));
  await fresh('wallet/security');
  await see('999 of 1,000');
  console.log('A tab was opened with a key the node made. The history shows what went into it.');

  const test = resolve(out, 'bounty-test.json');
  const wrong = resolve(out, 'wrong-test.json');
  // The node turns a text into tokens. The page makes the file a person keeps.
  const words = `${'The harbour master counts the boats again before the tide turns. '.repeat(30)}`;
  await open('advanced/bounties');
  await click('Open a bounty');
  await see('Smallest gain that counts');
  await click('Write one from text');
  assert.ok((await why()).includes('Use texts the model gets wrong'));
  await set('Text', words);
  await click('Add this text');
  await see('Text 1', 'the tokens', 30);
  await shot('write');
  await page.run(`window.saved = []; const make = URL.createObjectURL; URL.createObjectURL = blob => { blob.text().then(raw => saved.push(raw)); return make.call(URL, blob); }; true`);
  await click('Save the test and use it');
  await page.wait('saved.length === 1', 'the saved test');
  const written = await page.run('saved[0]');
  const [ids] = JSON.parse(written);
  assert.ok(ids.length > 129 && new Set(ids).size < 40, `the same words give the same tokens: ${ids.length}`);
  writeFileSync(test, written);
  await close();
  console.log(`A text of ${words.length} letters became a test of ${ids.length} tokens.`);
  writeFileSync(wrong, JSON.stringify([Array(129).fill(8)]));
  const [, before] = await spendable();
  await open('advanced/bounties');
  await click('Open a bounty');
  await see('Smallest gain that counts');
  await set('Reward', '0.02');
  await set('Smallest gain that counts', '1');
  await file(test);
  const until = Number(await page.run("document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === 'Open until block').htmlFor).value"));
  await agree('Open bounty with 0.02 NACRE', join(out, 'bounties-open.png'));
  await see('Keep the test file');
  await close();
  await mine(1);
  // The node counted the reward and the deposit of 589 bytes, exactly the budget of the request.
  const [, after] = await spendable();
  assert.equal(BigInt(after) - BigInt(before), 2000000n + 589n * await storage());
  await fresh('advanced/bounties');
  await see('0.02 NACRE', 'the bounty in the list', 30);
  await click('Details');
  await see('Test can be shown');
  assert.equal(await page.run("[...document.querySelectorAll('dialog[open] .btn')].some(node => /Show the test|Pay it out/.test(node.textContent))"), false, 'nothing to do yet');
  await shot('details');
  await close();

  const height = () => page.run("import('/api.js').then(async api => Number((await api.call('chain/head')).height))");
  await mine(until - await height());
  await fresh('advanced/bounties');
  await click('Details');
  await see('Waiting for the test');
  await click('Show the test');
  await see('Test file');
  await file(wrong);
  await click('Review');
  await see('This is not the test of this bounty. Nothing was sent.');
  await file(test);
  await agree('Show test', join(out, 'bounties-reveal.png'));
  await page.wait("!document.querySelector('dialog[open]')", 'the page', 60);
  await mine(1);
  await fresh('advanced/bounties');
  await see('Test shown', 'the shown test', 30);
  await click('Details');
  await see('Goes back to whoever funded it');
  const [had] = await spendable();
  await click('Pay it out');
  await see('Pay out a bounty');
  await agree('Pay out', join(out, 'bounties-payout.png'));
  await page.wait("!document.querySelector('dialog[open]')", 'the page', 60);
  await mine(1);
  const [has] = await spendable();
  assert.ok(BigInt(has) > BigInt(had) + 1000000n, `the reward came back: ${had} to ${has}`);
  await fresh('advanced/bounties');
  await see('No open bounties', 'the empty list', 30);
  console.log(`A bounty was opened, its test was shown and it was paid out. ${(await spendable())[2]} payments were counted.`);

  // Reviews are answered with 403 on purpose. This account is no provider, which reads as 404.
  // Paid answers are closed here, which the tab form asks about.
  const bad = page.problems.filter(line => !/status of (403|404)|serve\/request$/.test(line));
  if (bad.length) console.log(`Browser errors:\n${bad.join('\n')}`);
  process.exitCode = bad.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
