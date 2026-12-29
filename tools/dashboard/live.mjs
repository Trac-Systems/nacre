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

const { ready, stop, pause, owner, mine } = await hold(binary, 'local::dashboard::tests::hold_a_node_for_a_browser');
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
  const { open, click, set, text, see, close, agree, file } = hands(page);

  // Watch the funded account, then pay with its session key. Every byte of
  // this goes through the daemon's own checks.
  await open('wallet');
  await click('Watch');
  await set('Address', account);
  await set('Name', 'Fixture');
  await click('Watch account');
  await see('Balance');
  await open('wallet/security');
  await see('Spending key 0', 'the spending key of the account');
  await click('Check my balance');
  await see('This balance is right');
  await page.shot(join(out, 'live-balance-check.png'), false);
  await close();
  console.log('The balance was proven against the checked state.');
  await open('wallet');
  await click('Send');
  await page.wait("document.querySelector('dialog[open]')?.textContent.includes('ready to spend')", 'the send form');
  await set('To', 'cd'.repeat(32));
  await set('Amount', '0.0025');
  await agree('Send 0.0025 NACRE', join(out, 'live-send-review.png'));
  await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent.startsWith('Sent.'))", 'the node to take the payment');
  await page.wait("[...document.querySelectorAll('td')].some(node => node.textContent === 'Sent')", 'the payment in the history', 30);
  console.log('A payment was approved, sent and landed.');

  const form = (text, what) => page.wait(`document.querySelector('dialog[open]')?.textContent.includes('${text}')`, what, 60);
  const tab = (deposit, what) => page.wait(`!document.querySelector('dialog[open]') && document.querySelector('main .line.tab b')?.textContent === '${deposit}'`, what, 60);
  // Prepay a registered provider, then add to the tab it opened.
  await open('wallet/scheduled');
  await click('Prepay a provider');
  await form('Prepay a provider', 'the form');
  await set('Provider', provider);
  await set('Deposit', '0.01');
  await set('Key', tabKey);
  await agree('Prepay 0.01 NACRE', join(out, 'live-tab-review.png'), 'Paid answers are not open yet');
  await tab('0.01 NACRE', 'the open tab');
  await click('Add');
  await form('Add to a prepaid balance', 'the top-up form');
  await set('Amount', '0.005');
  await agree('Add 0.005 NACRE');
  await tab('0.015 NACRE', 'the larger deposit');
  await page.shot(join(out, 'live-tab.png'));
  console.log('A tab was opened and topped up on the chain.');

  // Pay this account itself over 120 blocks, collect a part, then cancel.
  const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === '${title}')`;
  /** Open the first payment of the list, once it is there. */
  const payment = async what => {
    await page.wait(`${card('Scheduled payments')}?.querySelector('tbody tr .btn')`, what, 60);
    await page.run(`${card('Scheduled payments')}.querySelector('tbody tr .btn').click()`);
    await form('Earned so far', what);
  };
  await click('Pay over time');
  await form('First payout at block', 'the payment form');
  const from = Number(await page.run("document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === 'From block').htmlFor).value"));
  await set('To', account);
  await set('Total amount', '0.012');
  await set('Until block', String(from + 120));
  await agree('Start paying 0.012 NACRE', join(out, 'live-overtime-review.png'));
  await see('It starts with the next block.');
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
  const settle = async () => { pause(true); await new Promise(done => setTimeout(done, 1500)); await open('home'); await open('wallet/scheduled'); };
  await new Promise(done => setTimeout(done, 7000));
  await settle();
  await payment('the payment again');
  const collected = /Collected[\d.]+%([\d.]+) NACRE of 0\.012 NACRE/.exec(await text());
  assert.ok(Number(collected?.[1]) > 0, `the list knows what was collected: ${await text()}`);
  await page.shot(join(out, 'live-collected.png'), false);
  const made = await page.run(`import('/hash.js').then(all => all.objectId('${opened}', 0, 6))`);
  await close();
  // Only the main key ends it early. The page then says that it is over.
  const cancelled = await owner(page, account, 'wallet/stream-cancel', { id: made });
  assert.equal(cancelled.worked, true, cancelled.shown);
  await settle();
  await page.wait(`${card('Scheduled payments')}?.textContent.includes('No scheduled payments')`, 'the empty list', 60);
  await page.run(`import('/tx.js').then(tx => tx.openTx('${opened}'))`);
  await see('Ended');
  await close();
  console.log(`A payment over time was opened, ${collected[1]} NACRE were collected, and the page noticed its end.`);

  // Names and stakes are made with the main key as well. The page lists them and finds a name.
  for (const [operation, values] of [['wallet/name-register', { name: 'coffee-bar', years: 1 }], ['wallet/name-set-target', { name: 'coffee-bar', to: provider }], ['wallet/stake', { provider: false, amount: '1000000', delay: '1008' }]]) {
    const done = await owner(page, account, operation, values);
    assert.equal(done.worked, true, done.shown);
    await settle();
  }
  await open('wallet/assets');
  const row = part => `[...${card('Names, stakes and assets')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${part}'))`;
  await page.wait(row('coffee-bar'), 'the name in the list', 60);
  assert.ok((await page.run(`${row('0.01 NACRE')}.textContent`)).includes('Staked'));
  await page.shot(join(out, 'live-holdings.png'), false);
  await set('Look up a name', 'coffee-bar');
  await click('Look up');
  await form('Points to', 'the name');
  assert.ok((await text()).includes(await page.run(`import('/format.js').then(f => f.address('${provider}', ${await page.run("import('/state.js').then(s => s.node.network)")}))`)));
  await close();
  console.log('A name and a stake were found in the list, and the name led to its account.');

  // The explorer on a few dozen blocks: the strip, a block, a payment, an account, and the one box that finds each of them.
  await mine(36);
  await open('home');
  await open('blocks');
  await page.wait("document.querySelectorAll('.cube').length > 20", 'the strip', 60);
  const top = Number(await page.run("import('/api.js').then(async api => (await api.call('chain/head')).height)"));
  await see(top.toLocaleString('en-US'), 'the newest block');
  await page.shot(join(out, 'live-explorer.png'));
  const find = async what => { await page.run(`(() => { const box = document.getElementById('find'); box.value = ${JSON.stringify(what)}; box.form.requestSubmit(); })()`); };
  await find(opened);
  await page.wait("document.querySelector('dialog[open]')?.textContent.includes('Payment over time')", 'the payment behind its ID', 60);
  await page.shot(join(out, 'live-transaction.png'), false);
  await close();
  await page.wait(`${card('Transactions in this block')}?.querySelector('tbody a')`, 'the block that has it', 60);
  await page.shot(join(out, 'live-block.png'));
  const [, height] = /^#\/blocks\/(\d+)$/.exec(await page.run('location.hash'));
  const block = await page.run(`import('/api.js').then(async api => (await api.call('chain/block', { source: { height: '${height}' } })).id)`);
  await open('blocks');
  await find(block);
  await page.wait(`location.hash === '#/blocks/${height}'`, 'the block behind its ID', 60);
  await find(await page.run(`import('/format.js').then(f => f.address('${account}', ${await page.run("import('/state.js').then(s => s.node.network)")}))`));
  await page.wait(`${card('Activity')}?.querySelector('tbody tr')`, 'the account behind its address', 60);
  await page.shot(join(out, 'live-account.png'));
  await find('coffee-bar');
  await page.wait(`location.hash === '#/blocks/${await page.run(`import('/format.js').then(f => f.address('${provider}', ${await page.run("import('/state.js').then(s => s.node.network)")}))`)}'`, 'the account behind its name', 60);
  // A payment that no block has yet is in the next block of the strip.
  await open('wallet');
  await click('Send');
  await form('ready to spend', 'the send form');
  await set('To', 'cd'.repeat(32));
  await set('Amount', '0.003');
  await agree('Send 0.003 NACRE');
  await page.wait("!document.querySelector('dialog[open]')", 'the page', 60);
  await open('blocks/next');
  await page.wait(`${card('Waiting for the next block')}?.textContent.includes('0.003 NACRE')`, 'the waiting payment', 60);
  assert.ok(await page.run("document.querySelector('.cube.next').getAttribute('aria-label').startsWith('Next block, 1 waiting')"));
  await page.shot(join(out, 'live-next.png'));
  await mine(1);
  await page.wait(`${card('Waiting for the next block')}?.textContent.includes('Nothing is waiting')`, 'the empty next block', 60);
  console.log(`The explorer found a transaction, its block ${height}, an account and a name, and showed a waiting payment.`);
  pause(false);

  // Files about an older block, one of each kind.
  await open('advanced/checks');
  for (const [type, name] of [['BalanceProof', 'balance'], ['TxProof', 'transaction'], ['ReceiptProof', 'receipt'], ['Ancestry', 'blocks']]) {
    await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent.trim() === 'Check a proof').querySelector('select').value = '${type}'`);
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
  await open('advanced/answers');
  await see('The network has not turned on paid answers.');
  assert.equal(await page.run("document.querySelectorAll('main .card').length"), 1, 'the note is the whole screen');
  console.log('The node says that paid answers are closed, whichever way the page asks.');

  const paths = ['home', 'blocks', 'wallet', 'wallet/earnings', 'wallet/scheduled', 'wallet/assets', 'wallet/security', 'mining', 'mining/history', 'mining/stake', 'training', 'training/results', 'training/data', 'training/model', 'training/chat', 'settings', 'settings/connection', 'settings/updates', 'settings/advanced',
    ...['files', 'publish', 'answers', 'rounds', 'improvements', 'bounties', 'questions', 'safety', 'checks', 'limits', 'node', 'log', 'functions'].map(name => `advanced/${name}`), 'approvals'];
  for (const path of paths) {
    await open(path);
    await page.shot(join(out, `live-${path.replace('/', '-')}.png`));
    assert.equal(await page.run("/\\bnacre [a-z]+[ -][a-z-]+|(^|\\s)--[a-z]/.test(document.body.innerText)"), false, `${path} shows no command`);
    const states = await page.run("[...document.querySelectorAll('.card .state b')].map(node => node.textContent).join(' | ')");
    console.log(`${path}: ${states || 'all cards have data'}`);
  }
  await open('advanced/questions');
  if (await page.run("[...document.querySelectorAll('main button')].some(node => node.textContent === 'Show questions of people')")) {
    await click('Show questions of people');
    await see('Added to');
    await page.shot(join(out, 'live-exam-list.png'), false);
    await close();
  } else console.log('No round on this chain has closed its questions yet.');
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
