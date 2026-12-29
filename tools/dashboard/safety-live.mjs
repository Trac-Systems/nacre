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
    await open('advanced/safety');
    await see('1 fault is not repaired');
    await see('Tried to disclose a protected credential');
    await see('Finder, rest of the least amount');
    await see('Place 1 in line');
    await click('Details');
    await page.wait("document.querySelector('dialog[open]')?.textContent.includes('Number 1')", 'the finding details');
    await see('0.01 NACRE');
    assert.match(await text(), /Block 3.*Number 1/);
    await page.shot(join(out, 'live-finding.png'), false);
    await close();
    console.log('The faults page displayed the settled finding and the queued finder payment.');

    await open('advanced/files');
    await see('Versions with a fault');
    await see('1 to 3');
    await see('Not repaired yet');
    await open('training/model');
    await see('Version from block 0');
    await see('Reviewed');
    await open('training/chat');
    await ask('Version from block 0, reviewed');
    await open('training/model');
    await click('Use newest');
    await see('Use the newest version?');
    await click('Cancel');
    await see('Reviewed');
    await click('Use newest');
    await see('Use the newest version?');
    await click('Use newest');
    await see('You chose the newest version');
    await see('Version from block 3');
    await open('training/chat');
    await ask('Version from block 3, newest');
    await open('training/model');
    await click('Back to the reviewed one');
    await see('Version from block 0');
    await page.shot(join(out, 'live-release.png'), false);
    console.log('The model pages showed the versions with a fault, and chat answered from the chosen version.');
    await page.close();
  } finally {
    await chrome.close();
  }
} finally {
  await stop();
}
