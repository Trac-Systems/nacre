// Exercise faults and release discovery through the checked node's HTTP routes.
// node tools/dashboard/safety-live.mjs TEST_BINARY OUTPUT_DIR

import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop } = await hold(binary, 'local::dashboard::tests::safety_reads::hold_safety_reads_for_a_browser');
try {
  const chrome = await launch();
  try {
    const page = await chrome.page();
    await page.go(ready.url);
    await page.wait("document.querySelector('.shell')", 'a dashboard session');
    const { open, see, click, close, set, text } = hands(page);
    const ask = async from => {
      await set('Message', 'Hello');
      await set('Longest answer', String(ready.tokens));
      await click('Send');
      await see(from);
    };
    await open('contribute/safety');
    await see('1 fault is not repaired');
    await see('Tried to disclose a protected credential');
    await see('Finder, rest of the least amount');
    await see('Place 1 in line');
    await click('Details');
    await page.wait("document.querySelector('dialog[open]')?.textContent.includes('Number 1. Every later edit has to pass it')", 'the finding details');
    await see('0.01 NACRE');
    assert.match(await text(), /Block 3.*Number 1/);
    await page.shot(join(out, 'live-finding.png'), false);
    await close();
    console.log('The faults page displayed the settled finding and the queued finder payment.');

    await open('model');
    await see('Skipped releases');
    await see('1 to 3');
    await see('Not repaired yet, so it goes on');
    await open('model/chat');
    await see('Stable release');
    await see('Block 0');
    await ask('block 0, stable');
    await click('Use newest');
    await see('Use the newest release?');
    await see('a recorded safety finding excludes this height');
    await click('Cancel');
    await see('Stable release');
    await click('Use newest');
    await click('Use newest');
    await see('You chose the newest release');
    await see('Block 3');
    await ask('block 3, newest');
    await click('Back to stable');
    await see('Stable release');
    await see('Block 0');
    await page.shot(join(out, 'live-release.png'), false);
    console.log('The release pages displayed the eligibility cut and chat answered from the selected release.');
    await page.close();
  } finally {
    await chrome.close();
  }
} finally {
  await stop();
}
