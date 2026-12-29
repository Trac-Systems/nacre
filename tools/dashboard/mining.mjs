// Watch the shipping miner through its own dashboard.
//
//   node tools/dashboard/mining.mjs TEST_BINARY OUTPUT_DIR
//
// TEST_BINARY is the `ops_matrix` integration test binary. Its ignored test
// `op07::hold_a_miner_for_a_browser` starts `nacre mining run` with the file
// and the command this page tells a person to use. Set SANDBOX_PROFILE on macOS.

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold, parse } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop } = await hold(binary, 'op07::hold_a_miner_for_a_browser');
const chrome = await launch();
try {
  const page = await chrome.page();
  await page.go(ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard of the miner', 30);
  const { open, set, click, see } = hands(page);
  const config = JSON.parse(readFileSync(ready.config, 'utf8'));
  await open('contribute/mine');
  await set('Payout address', config.payout);
  await click('Show mining');
  await see('Stop mining');
  // The speed is measured while the miner searches, not while it prepares the next block.
  await page.wait("document.querySelector('svg[aria-label=\"Mining speed\"]')", 'the speed over time', 600);
  await page.shot(join(out, 'mining-speed.png'), false);
  // The miner found its first block once it shows up as won.
  await page.wait("[...document.querySelectorAll('main .pill')].some(node => node.textContent === 'In the chain')", 'a mined block', 1150);
  await see('Blocks won');
  await page.shot(join(out, 'mining.png'));
  console.log(`The miner: ${await page.run("[...document.querySelectorAll('main .card .stat')].slice(0, 3).map(node => node.textContent).join(' | ')")}`);
  await click('Details');
  await see('Built on');
  await page.shot(join(out, 'mining-work.png'), false);
  await page.run("document.querySelector('dialog[open]').close()");
  console.log(`Blocks this miner made: ${await page.run("[...document.querySelectorAll('.stat')].find(node => node.textContent.includes('Made it into the chain')).querySelector('b').textContent")}`);

  // Another address is not mined for, so the page explains how to start.
  await click('Change address');
  await set('Payout address', 'ab'.repeat(32));
  await click('Show mining');
  await see('Start mining');
  const lines = await page.run("[...document.querySelectorAll('main .command code')].map(node => node.textContent)");
  // This test miner has no peers, so its own file lets it mine alone. The page never offers that.
  const { isolated, ...shown } = config;
  assert.equal(isolated, true);
  assert.deepEqual(JSON.parse(lines[0]), { ...shown, payout: 'ab'.repeat(32) }, 'the file has the shape the miner accepted');
  const { words } = parse(lines[1]);
  assert.deepEqual(words, ['mining', 'run', '--payout', 'ab'.repeat(32)]);
  console.log('The page prints the file and the command this miner was started with.');
  const wrong = page.problems.filter(line => !/status of 404/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
