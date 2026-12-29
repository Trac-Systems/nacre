// Publish, check proofs and report a score on the shipping node.
//
//   node tools/dashboard/checks.mjs TEST_BINARY OUTPUT_DIR
//
// TEST_BINARY is the `ops_matrix` integration test binary. Its ignored test
// `op07::hold_a_node_for_a_browser` starts `nacre node start` on a checked
// chain with the approval from the manual. Set SANDBOX_PROFILE on macOS.

import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop } = await hold(binary, 'op07::hold_a_node_for_a_browser');
const chrome = await launch();
try {
  const page = await chrome.page();
  const shot = name => page.shot(join(out, `checks-${name}.png`), false);
  await page.go(ready.url);
  await page.wait("document.querySelector('.shell')", 'the dashboard', 30);
  const { open, click, set, text, see, close } = hands(page);

  // Nobody is named as a publisher yet. Building alone needs only the grant.
  await open('model/publish');
  await set('Block', String(ready.height));
  await set('Publish', true);
  await click('Build release');
  await see('This node may not publish models for you.');
  await shot('publish-refused');
  await set('Publish', false);
  await click('Build release');
  await see('It is not published.');
  await close();
  writeFileSync(ready.publishers, ready.policy, { mode: 0o600 });
  const published = async () => {
    await see('model-publications/');
    const [, name] = /model-publications\/([0-9a-f]{64})/.exec(await text());
    const { length } = readFileSync(join(ready.data, 'model-publications', name));
    await close();
    return length;
  };
  await set('Publish', true);
  await click('Build release');
  await shot('publish');
  assert.equal(await published(), 82, 'a release has its fixed size');
  await page.run("[...document.querySelectorAll('.card')].at(-1).querySelector('[type=checkbox]').checked = true");
  await set('From block', '1');
  await set('To block', String(ready.height));
  await click('Build patch');
  const patch = await published();
  assert.ok(patch > 82, 'the patch is on disk');
  console.log(`A release and a patch of ${patch} bytes were published.`);

  await open('network/chain');
  const { root } = await page.on('DOM.getDocument');
  const choose = async (type, file) => {
    await page.run(`(() => { const card = [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check a proof'); card.querySelector('select').value = '${type}'; })()`);
    const { nodeId } = await page.on('DOM.querySelector', { nodeId: root.nodeId, selector: 'main input[type=file]' });
    await page.on('DOM.setFileInputFiles', { nodeId, files: [file] });
    await click('Check proof');
  };
  // A file from somewhere else is not read behind the person's back.
  const elsewhere = resolve(out, 'elsewhere.nbe');
  writeFileSync(elsewhere, readFileSync(join(ready.data, 'state.nbe')));
  await choose('BalanceProof', elsewhere);
  await see('The file is not in the import folder.');
  for (const [type, file, detail] of [['BalanceProof', 'state.nbe', 'Verified state absence.'], ['Ancestry', 'ancestry.nbe', 'Verified ancestry']]) {
    await choose(type, join(ready.data, file));
    await see('The proof is good');
    assert.ok((await text()).includes(detail), await text());
    await shot(type.toLowerCase());
    await close();
  }
  console.log('A state proof and a chain of blocks were imported and checked.');

  await choose('ItemDispute', join(ready.data, 'report.nbe'));
  await see('The score in the block is wrong');
  await shot('report');
  // This node runs without a network, so the last step says that.
  await click('Send to the network');
  await page.wait("document.querySelector('.toast.bad')", 'the reason it was not sent', 30);
  console.log(`Sending without a network: ${await page.run("document.querySelector('.toast.bad').textContent")}`);
  await shot('report-offline');
  await close();
  await open('contribute/check');
  await page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Report a wrong score').querySelector('input').id = 'report-block'");
  await page.run(`document.getElementById('report-block').value = '${ready.height}'`);
  await set('Comparison', '1');
  await click('Score it again');
  await see('The score is right');
  await shot('score-right');
  console.log('A wrong score was found, and a right one was left alone.');

  // The connection log of this node, and what it says about itself.
  await close();
  await open('network/logs');
  // This fixture has no transport, and the node says so.
  await see('Transport unavailable (sidecar bundle missing).');
  await page.shot(join(out, 'checks-log.png'));
  await open('home');
  await see('Memory of the node');
  assert.match(await page.run("[...document.querySelectorAll('.stat')].find(node => node.textContent.includes('Memory of the node')).querySelector('b').textContent"), /^[\d.]+ [MG]B$/);
  await open('settings');
  await see('May use');
  await page.shot(join(out, 'checks-settings.png'));
  console.log(`The log says why there is no connection. ${await page.run("[...document.querySelectorAll('.kv')].find(node => node.textContent.startsWith('May use')).textContent")}.`);

  // Refusals above are part of the run. Nothing else may fail.
  const wrong = page.problems.filter(line => !/status of (403|404)/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
