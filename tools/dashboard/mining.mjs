// Watch the shipping miner through its own dashboard.
//
//   node tools/dashboard/mining.mjs TEST_BINARY OUTPUT_DIR
//
// TEST_BINARY is the `ops_matrix` integration test binary. Its ignored test
// `op07::hold_a_miner_for_a_browser` starts `nacre mining run`, a miner that is
// one program with its node. Set SANDBOX_PROFILE on macOS.

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop } = await hold(binary, 'op07::hold_a_miner_for_a_browser');
const chrome = await launch();
try {
  const page = await chrome.page();
  await page.go(ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard of the miner', 30);
  const { open, click, see } = hands(page);
  const config = JSON.parse(readFileSync(ready.config, 'utf8'));
  assert.equal(await page.run("sessionStorage.getItem('nacre-payout')"), config.payout);
  // Home asks once about private improvements. This node only knows the public payout.
  await see('You do not take part yet');
  await open('mining');
  await see('Mining is ', 'the miner', 60);
  // It ends with its node, so there is one button for both.
  await see('Stop mining and the node');
  // The speed is measured while the miner searches, not while it prepares the next block. Until then the page says so, and never zero.
  const speed = "[...document.querySelectorAll('main .stat')].find(node => node.querySelector('span')?.textContent.startsWith('Speed'))?.querySelector('b').textContent";
  assert.match(await page.run(`${speed} ?? 'Getting ready'`), /^(Getting ready|No reading|[1-9][\d.,]*[KM]? H\/s)$/);
  await page.wait(`/^[1-9].* H\\/s$/.test(${speed})`, 'the first speed', 600);
  await page.wait("document.querySelector('svg[aria-label=\"Mining speed\"]')", 'the speed over time', 600);
  await page.shot(join(out, 'mining-speed.png'), false);
  // The miner found its first block once it shows up as won.
  await page.wait("[...document.querySelectorAll('main .pill')].some(node => node.textContent.startsWith('Ready'))", 'a mined block', 1150);
  await see('Blocks you found');
  await page.shot(join(out, 'mining.png'));
  console.log(`The miner: ${await page.run("[...document.querySelectorAll('main .card .stat')].slice(0, 3).map(node => node.textContent).join(' | ')")}`);
  await open('mining/history');
  await see('Found', 'the history');
  await click('Details');
  await see('Block before');
  // Only an attempt whose block is in the chain has a payout.
  const work = await page.run("({ state: document.querySelector('dialog[open] .pill').textContent, text: document.querySelector('dialog[open]').textContent })");
  for (const part of ['Paid to', 'Ready to spend']) assert.equal(work.text.includes(part), work.state === 'Found', `${work.state}: ${work.text}`);
  await page.shot(join(out, 'mining-work.png'), false);
  await page.run("document.querySelector('dialog[open]').close()");
  console.log(`Blocks this miner made: ${await page.run("[...document.querySelectorAll('.stat')].find(node => node.textContent.includes('Found')).querySelector('b').textContent")}`);
  // The explorer marks its blocks, though the key of the account it pays is not on this node.
  await open('blocks');
  await page.wait("document.querySelectorAll('.cube.own').length > 0", 'the own blocks', 60);
  await page.shot(join(out, 'mining-blocks.png'));
  // The miner can replace its state during a status read. The node then refuses that read once, and the page repeats it.
  const errors = page.problems.filter(line => !/status of 404/.test(line) && !/status of 409\b.*\/v1\/work\/mining-status$/.test(line));
  assert.equal(errors.length, 1, `Expected only the private improvements refusal.\n${errors.join('\n')}`);
  assert.match(errors[0], /status of 403\b.*\/v1\/work\/my-edits$/);
} finally {
  await chrome.close();
  await stop();
}
