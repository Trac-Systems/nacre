// Approve and deny an agent's requests on a real node through the page.
//
//   node tools/dashboard/approvals.mjs TEST_BINARY OUTPUT_DIR
//
// It holds the same fixture node as live.mjs and can run beside it. The node
// refuses the agent, keeps its request for the page, and accepts the approved
// request once with the reference the page shows. Set
// NACRE_TEXT_TOKENIZER_DIR. On macOS pass SANDBOX_PROFILE, or run this whole
// script inside the loopback sandbox.

import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop, pause, command } = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
const chrome = await launch();
try {
  const page = await chrome.page();
  const shot = name => page.shot(join(out, `approvals-${name}.png`), false);
  await page.go(ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard', 30);
  const { open, click, see, close } = hands(page);
  const main = "document.querySelector('main').textContent";
  // A decision is about one checked block, so the chain waits while a person decides.
  pause(true);

  // The agent pays from the funded account with its session key. Unattended,
  // the node refuses it and keeps the request for the page.
  const payment = JSON.stringify(await command('payment', { to: 'cd'.repeat(32), amount: '250000' }));
  const send = decision => command('agent', { path: '/v1/wallet/send', body: payment, decision });
  assert.equal((await send(null)).error.code, 'human-action-required');
  await open('approvals');
  await page.wait(`${main}.includes('Send money') && ${main}.includes('signed in as assistant')`, 'the waiting payment', 30);
  await shot('waiting');
  await click('Review');
  await see('Approve this request?', 'the review of the node');
  const review = await page.run("[...document.querySelectorAll('dialog[open]')].at(-1).textContent");
  for (const part of ['An agent, signed in as assistant', 'Send money', 'wallet/send', 'Signs a payment and sends it', '0.0025 NACRE', 'Only this exact request is approved']) {
    assert.ok(review.includes(part), `the review shows ${part}: ${review}`);
  }
  await shot('review');
  await click('Approve once');
  await see('Give this reference to whoever asked', 'the reference');
  const reference = await page.run("document.querySelector('dialog[open] code.reference').textContent");
  assert.match(reference, /^[0-9a-f]{64}$/);
  await shot('reference');
  await close();
  console.log('The page approved the payment once.');

  // The agent sends the same request with the reference: once, and never again.
  const sent = await send(reference);
  assert.equal(sent.ok, true, JSON.stringify(sent));
  assert.equal((await send(reference)).error.code, 'stale-reference');
  await page.wait(`${main}.includes('Approved and used')`, 'the used approval', 30);
  console.log('The agent sent it once with the reference.');

  // A read of the agent, denied on the page. Its retry is cancelled.
  const read = () => command('agent', { path: '/v1/node/peers', body: '{"limit":1}', decision: null });
  assert.equal((await read()).error.code, 'human-action-required');
  await page.wait(`${main}.includes('Reads private data')`, 'the waiting read', 30);
  await click('Deny');
  await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Denied. Nothing was sent.')", 'the denial', 30);
  assert.equal((await read()).error.code, 'cancelled');
  await page.wait(`${main}.includes('You denied it.')`, 'the denied request', 30);
  await shot('denied');
  console.log('The page denied the read, and its retry was cancelled.');
  pause(false);

  // Each decision's first step answers 403 with the confirmation, a used
  // reference 409, and a node that does not serve 404 to its status.
  const wrong = page.problems.filter(line => !/status of (401|403|404|409)/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
