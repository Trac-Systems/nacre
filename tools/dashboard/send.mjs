// Verify the default send form on a checked loopback node.
import assert from 'node:assert/strict';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary] = process.argv.slice(2);
const node = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
let chrome;
try {
  node.pause(true);
  chrome = await launch();
  const page = await chrome.page();
  const { open, click, set, see, agree } = hands(page);
  await page.go(node.ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard');
  await open('wallet');
  await click('Watch an account');
  await set('Address', node.ready.account);
  await set('Name', 'Sender');
  await click('Watch account');
  await see('Session key 0');

  const recipient = 'cd'.repeat(32);
  await click('Send');
  await page.wait("document.querySelector('dialog[open]')?.textContent.includes('spendable')", 'the send form');
  await set('To', recipient);
  await set('Amount', '0.002');
  await agree('Send 0.002 NACRE', undefined, 'Highest fees0.00000004 NACRE');
  await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent.startsWith('Submitted'))", 'the node to queue the payment');
  assert.deepEqual(await node.command('land-payment', { to: recipient }), { reserve: '2' });
  console.log('The default dashboard payment credited 200,000 units to a new account and reserved 2 units for fees.');
} finally {
  if (chrome) await chrome.close();
  await node.stop();
}
