// Open the dashboard on a real node in headless Chromium.
//
//   node tools/dashboard/live.mjs TEST_BINARY OUTPUT_DIR
//
// TEST_BINARY is the `nacre` unit test binary. Its ignored test
// `hold_a_node_for_a_browser` serves the checked fixture node on loopback and
// writes one link. Set NACRE_TEXT_TOKENIZER_DIR. On macOS pass
// SANDBOX_PROFILE to run the node with loopback networking only.

import assert from 'node:assert/strict';
import { existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out] = process.argv.slice(2);
if (!out) throw new Error('Name the test binary and an output directory.');
mkdirSync(out, { recursive: true });

const { ready, stop, pause, terminal } = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
try {
  const { url, account, provider, tab_key: tabKey, import: folder } = ready;
  const chrome = await launch();
  const page = await chrome.page();
  await page.go(url);
  await page.wait("document.querySelector('.shell, .gate')", 'the first screen');
  assert.equal(await page.run("Boolean(document.querySelector('.shell'))"), true, 'the ticket opened a session');
  assert.equal(await page.run('location.hash'), '#/home');
  assert.equal(await page.run('document.cookie'), '');
  await page.run('location.reload()');
  await page.wait("document.querySelector('.shell')", 'the page after a reload');
  await page.run(`sessionStorage.setItem('nacre-payout', '${account}'); location.reload()`);
  await new Promise(done => setTimeout(done, 500));
  await page.wait("document.querySelector('.shell')", 'the page with a payout');
  const { open, click, set, text, see, close, agree, line, file } = hands(page);

  // Watch the funded account, then pay with its session key. Every byte of
  // this goes through the daemon's own checks.
  await open('wallet');
  await click('Watch an account');
  await set('Address', account);
  await set('Name', 'Fixture');
  await click('Watch account');
  await page.wait("document.querySelector('main').textContent.includes('Session key 0')", 'the session key of the account');
  await click('Send');
  await page.wait("document.querySelector('dialog[open]')?.textContent.includes('spendable')", 'the send form');
  await set('To', 'cd'.repeat(32));
  await set('Amount', '0.0025');
  await agree('Send 0.0025 NACRE', join(out, 'live-send-review.png'));
  await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent.startsWith('Submitted'))", 'the node to take the payment');
  await page.wait("[...document.querySelectorAll('td')].some(node => node.textContent === 'Sent')", 'the payment in the history', 30);
  console.log('A payment was approved, sent and landed.');

  await click('Check on the chain');
  await see('This balance is on the chain');
  await page.shot(join(out, 'live-balance-check.png'), false);
  await close();
  console.log('The balance was proven against the checked state.');

  const form = (text, what) => page.wait(`document.querySelector('dialog[open]')?.textContent.includes('${text}')`, what, 60);
  const tab = (deposit, what) => page.wait(`!document.querySelector('dialog[open]') && document.querySelector('main .line.tab b')?.textContent === '${deposit}'`, what, 60);
  // Prepay a registered provider, then add to the tab it opened.
  await click('Open a tab');
  await form('Tab key', 'the tab form');
  await set('Provider', provider);
  await set('Deposit', '0.01');
  await set('Tab key', tabKey);
  await agree('Open tab with 0.01 NACRE', join(out, 'live-tab-review.png'), 'Paid answers are closed on this node');
  await tab('0.01 NACRE', 'the open tab');
  await click('Add');
  await form('Add to a tab', 'the top-up form');
  await set('Amount', '0.005');
  await agree('Add 0.005 NACRE');
  await tab('0.015 NACRE', 'the larger deposit');
  await page.shot(join(out, 'live-tab.png'));
  console.log('A tab was opened and topped up on the chain.');

  // Pay this account itself over 120 blocks, collect a part, then cancel.
  const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent === '${title}')`;
  /** Open the first payment of the list, once it is there. */
  const payment = async what => {
    await page.wait(`${card('Payments over time')}?.querySelector('tbody tr .btn')`, what, 60);
    await page.run(`${card('Payments over time')}.querySelector('tbody tr .btn').click()`);
    await form('Earned so far', what);
  };
  await click('Pay over time');
  await form('First payout at block', 'the payment form');
  const from = Number(await page.run("document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === 'From block').htmlFor).value"));
  await set('To', account);
  await set('Total amount', '0.012');
  await set('Until block', String(from + 120));
  await agree('Start paying 0.012 NACRE', join(out, 'live-overtime-review.png'));
  await see('it is listed under Payments over time');
  const opened = /[0-9a-f]{64}/.exec(await text())[0];
  await close();
  await payment('the payment on the chain');
  assert.ok((await text()).includes('0 NACRE of 0.012 NACRE'), 'nothing is collected yet');
  await page.shot(join(out, 'live-payment.png'), false);
  await click('Collect');
  await form('Collect a payment', 'the collect form');
  await agree('Collect', join(out, 'live-collect-review.png'));
  await page.wait("!document.querySelector('dialog[open]')", 'the page', 60);
  // The chain stands still like it does for a stopped node.
  const settle = async () => { pause(true); await new Promise(done => setTimeout(done, 1500)); await open('home'); await open('wallet'); };
  await new Promise(done => setTimeout(done, 7000));
  await settle();
  await payment('the payment again');
  const collected = /Collected[\d.]+%([\d.]+) NACRE of 0\.012 NACRE/.exec(await text());
  assert.ok(Number(collected?.[1]) > 0, `the list knows what was collected: ${await text()}`);
  await click('Cancel payment');
  await see('Comes back to you');
  await page.shot(join(out, 'live-cancel.png'), false);
  const back = /Comes back to you([\d.]+) NACRE/.exec(await text())[1];
  const cancelled = await terminal(await line());
  assert.equal(cancelled.worked, true, cancelled.shown);
  // The page and the private review name the same amount.
  assert.equal(Number(/Unearned remainder (\d+) to creator/.exec(cancelled.shown)[1]), Math.round(Number(back) * 1e8), cancelled.shown);
  await close();
  await settle();
  await page.wait(`${card('Payments over time')}?.textContent.includes('No payments right now')`, 'the empty list', 60);
  await page.run(`import('/tx.js').then(tx => tx.openTx('${opened}'))`);
  await see('It was paid out in full or cancelled in an earlier block.');
  await close();
  console.log(`A payment over time was opened, ${collected[1]} NACRE were collected, and it was cancelled. ${back} NACRE came back.`);

  // Register a name with the main key. The page makes one command, with a cap the node checks.
  const act = async (press, fields, wanted) => {
    await settle();
    await press();
    await page.wait("document.querySelector('dialog[open] form')", `the form for ${wanted}`, 60);
    for (const [name, value] of Object.entries(fields)) await set(name, value);
    await click('Make the command');
    await see(`nacre ${wanted}`);
  };
  const row = part => `[...${card('Stakes, names and assets')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${part}'))`;
  await act(() => click('New'), { 'What to do': 'wallet/name-register', Name: 'coffee-bar' }, 'wallet name-register');
  await page.shot(join(out, 'live-name.png'), false);
  const named = await terminal(await line());
  assert.equal(named.worked, true, named.shown);
  assert.equal(named.deposits, String((171 + 10) * 64), 'the page and the node agree on the size of a name');
  assert.ok(named.shown.includes('Register name coffee-bar for 1 year'), named.shown);
  await close();
  // It is in the list now, and the row knows what can be done with it.
  await settle();
  await page.wait(row('coffee-bar'), 'the name in the list', 60);
  await page.run(`${card('Stakes, names and assets')}.scrollIntoView()`);
  await page.shot(join(out, 'live-holdings.png'), false);
  await act(() => page.run(`[...${row('coffee-bar')}.querySelectorAll('.btn')].find(node => node.textContent === 'Point').click()`), { Account: provider }, 'wallet name-set-target');
  const pointed = await terminal(await line());
  assert.equal(pointed.worked, true, pointed.shown);
  await close();
  await settle();
  await set('Look up a name', 'coffee-bar');
  await click('Look up');
  // The list behind it uses the same words.
  await form('Points to', 'the name');
  assert.ok((await text()).includes(await page.run(`import('/format.js').then(f => f.address('${provider}', ${await page.run("import('/state.js').then(s => s.node.network)")}))`)));
  await close();
  // A stake and a session key. Both put down exactly what the page allows at most.
  await act(() => click('New'), { 'What to do': 'wallet/stake', Amount: '0.01' }, 'wallet stake');
  const staked = await terminal(await line());
  assert.equal(staked.worked, true, staked.shown);
  assert.equal(staked.deposits, String(164 * 64), 'the page and the node agree on the size of a stake');
  await close();
  await settle();
  await page.wait(row('Ask back'), 'the stake in the list', 60);
  await act(() => click('Add a key'), { 'Public key': tabKey, 'Can spend each day': '0.05', 'Can pay only': provider, 'Ends at block': '20000' }, 'wallet session-key-add');
  await page.shot(join(out, 'live-key-add.png'), false);
  const cap = /"spend_cap":"(\d+)"/.exec(await line())[1];
  const added = await terminal(await line());
  assert.equal(added.worked, true, added.shown);
  assert.equal(added.deposits, cap, 'the page and the node agree on the size of a session key');
  await close();
  await settle();
  await page.wait(`${card('Session keys')}?.textContent.includes('Session key 1')`, 'the new key', 60);
  await page.run(`[...${card('Session keys')}.querySelectorAll('.btn')].filter(node => node.textContent === 'End').at(-1).click()`);
  await see('nacre wallet session-key-revoke');
  const revoked = await terminal(await line());
  assert.equal(revoked.worked, true, revoked.shown);
  await close();
  await settle();
  await page.wait(`${card('Session keys')} && !${card('Session keys')}.textContent.includes('Session key 1')`, 'the list without it', 60);
  console.log('A name was registered and pointed, a stake was made, and a session key was added and ended, each with one command.');
  pause(false);

  // Files about an older block, one of each kind.
  await open('network/chain');
  for (const [type, name] of [['BalanceProof', 'balance'], ['TxProof', 'transaction'], ['ReceiptProof', 'receipt'], ['Ancestry', 'blocks']]) {
    await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check a proof').querySelector('select').value = '${type}'`);
    await file(join(folder, `older-${name}.nbe`));
    await click('Check proof');
    await page.wait("document.querySelector('dialog[open]') || document.querySelector('main .form-error:not([hidden])')", `the ${name} proof`, 60);
    assert.ok((await text()).includes('The proof is good'), `${name}: ${await text()}`);
    if (name === 'receipt') await page.shot(join(out, 'live-older-proof.png'), false);
    await close();
  }
  console.log('Balance, transaction, receipt and block proofs about an older block were checked.');

  // Paid answers are closed here. Each request the page can find that out with gets the same answer and starts nothing.
  const said = await page.run(`Promise.all([import('/service.js'), import('/api.js')]).then(async ([{ PROBES }, api]) => {
    const all = [];
    for (const [name, input] of PROBES) all.push([name, await api.propose(name, input).then(() => 'taken', error => error.code)]);
    return all;
  })`);
  assert.deepEqual(said, [['serve/request', 'unsupported'], ['serve/set-price', 'unsupported'], ['serve/start', 'unsupported']]);
  await open('serve');
  await see('Paid answers are closed on this node');
  assert.equal(await page.run("document.querySelectorAll('main .card').length"), 1, 'the note is the whole screen');
  console.log('The node says that paid answers are closed, whichever way the page asks.');

  for (const path of ['home', 'wallet', 'model', 'model/versions', 'model/copy', 'contribute/trials', 'contribute/mine', 'contribute/train', 'contribute/check', 'contribute/capacity', 'contribute/exams', 'contribute/bounties', 'serve', 'network/chain', 'network/peers', 'settings', 'settings/upgrades', 'settings/operations']) {
    await open(path);
    await page.shot(join(out, `live-${path.replace('/', '-')}.png`));
    const states = await page.run("[...document.querySelectorAll('.card .state')].map(node => node.textContent).join(' | ')");
    console.log(`${path}: ${states || 'all cards have data'}`);
  }
  await open('contribute/exams');
  if (await page.run("[...document.querySelectorAll('main button')].some(node => node.textContent === 'Show posted questions')")) {
    await click('Show posted questions');
    await see('Added to pool');
    await page.shot(join(out, 'live-exam-list.png'), false);
    await close();
  } else console.log('No trial on this chain has closed its questions yet.');
  await open('network/chain');
  await page.run("[...document.querySelectorAll('tr')].find(row => row.textContent.includes('Open') && row.children[3]?.textContent === '1')?.querySelector('button.btn').click()");
  await page.wait("document.querySelector('dialog[open]')?.textContent.includes('Done')", 'the block with the payment');
  await page.shot(join(out, 'live-block.png'), false);
  await page.run("document.querySelector('dialog[open]').close()");
  // Leave through the page, so the real sign-out path runs too.
  await page.run("location.hash = '#/settings'");
  await page.settle();
  await page.run("[...document.querySelectorAll('button')].find(node => node.textContent === 'Sign out').click()");
  await page.wait("document.querySelector('.gate')", 'the sign-in screen');
  // The review of a money request is answered with 403 on purpose, and one
  // that a new block overtook with 409, like everything paid. Asking for
  // things that do not exist here is part of drawing an empty card.
  const wrong = page.problems.filter(line => !/status of (403|404|409)/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
  await chrome.close();
} finally {
  await stop();
}
