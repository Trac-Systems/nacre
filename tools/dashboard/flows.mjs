// Use the dashboard like a person would, against the fake node.
//
//   node tools/dashboard/flows.mjs OUTPUT_DIR [FLOW...]
//
// Each flow checks what the page says and what the node was asked to do.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { WAITS, fake } from './fake.mjs';
import { TRAINING } from './training.mjs';

const [out, ...only] = process.argv.slice(2);
if (!out) throw new Error('Name an output directory.');
mkdirSync(out, { recursive: true });

const HELP = `
  window.t = {
    seen: node => node.getClientRects().length > 0,
    button: (text, root = document) => [...root.querySelectorAll('button, a.btn')].filter(t.seen).find(node => node.textContent.trim() === text),
    click: (text, root) => { const node = t.button(text, root ? document.querySelector(root) : document); if (!node) throw new Error('No button ' + text); node.click(); },
    // The open dialog first, then the first card that has the field.
    set: (label, value) => {
      const fields = [...document.querySelectorAll('main label'), ...document.querySelectorAll('dialog[open] label')].filter(t.seen).filter(node => node.textContent === label);
      const field = fields.find(node => node.closest('dialog')) ?? fields[0];
      if (!field) throw new Error('No field ' + label);
      const input = document.getElementById(field.htmlFor);
      input.value = value; input.dispatchEvent(new Event('input', { bubbles: true })); input.dispatchEvent(new Event('change', { bubbles: true }));
    },
    top: () => [...document.querySelectorAll('dialog[open]')].at(-1)?.textContent ?? '',
    asked: [],
    money: new Set(),
  };
  const real = window.fetch;
  // Keep the next answers of an operation back until they are let go. The node has already given them.
  t.held = new Map();
  t.hold = name => { let free; const gate = new Promise(resolve => { free = resolve; }); t.held.set('/v1/' + name, { gate, free, waiting: 0 }); };
  t.free = name => { const { free } = t.held.get('/v1/' + name); t.held.delete('/v1/' + name); free(); };
  // Money requests go out twice: a check without effect, then the approved one.
  t.checked = [];
  window.fetch = async (url, options) => {
    if (options?.body) (options.headers['X-Nacre-Consent'] || !t.money.has(String(url)) ? t.asked : t.checked).push([String(url), JSON.parse(options.body)]);
    const reply = await real(url, options);
    const held = t.held.get(String(url));
    if (held) { held.waiting += 1; await held.gate; }
    return reply;
  };
  // Decisions on the requests of others take the same two steps.
  fetch('/operations.json').then(reply => reply.json()).then(({ operations }) => { t.money = new Set(Object.entries(operations).filter(([name, row]) => row.money || ['approval/approve', 'approval/deny', ...${JSON.stringify(TRAINING)}].includes(name)).map(([name]) => '/v1/' + name)); });
  true`;

const chrome = await launch();
const problems = [];

async function session(options = {}, view) {
  const node = await fake(options);
  const page = await chrome.page(view);
  await page.go(node.link());
  await page.wait("document.querySelector('.shell, .gate')", 'the first screen');
  await page.run(`sessionStorage.setItem('nacre-payout', '${node.account}'); location.reload()`);
  await page.wait("document.querySelector('.shell') && performance.getEntriesByType('navigation')[0].type === 'reload'", 'the page after a reload');
  await page.run(HELP);
  await page.wait('t.money.size > 0', 'the operation list');
  /** Load the page again in the same browser tab. */
  const again = async () => {
    await page.run('window.old = true; location.reload()');
    await page.wait("!window.old && document.querySelector('.shell')", 'the page after another reload');
    await page.run(HELP);
    await page.wait('t.money.size > 0', 'the operation list');
  };
  const open = async path => {
    await page.run(`location.hash = '#/${path}'`);
    await new Promise(resolve => setTimeout(resolve, 150));
    await page.settle();
  };
  const asked = name => page.run(`t.asked.filter(([url]) => url === '/v1/${name}').at(-1)?.[1] ?? null`);
  return { node, page, open, again, asked, shot: name => page.shot(join(out, `flow-${name}.png`), false), end: async () => {
    // Asking whether a job is an agent has "no" as a normal answer. The first
    // of the two money requests is always answered with 403.
    // A closed service and a node without a provider answer the Serve screen the same way every time.
    problems.push(...page.problems.filter(text => !['work/agent-status', '403', 'serve/request', 'serve/status'].some(part => text.includes(part)))); await page.close(); node.close(); } };
}

// The miner on Home and on its own screen, and what the pills of either say.
const MINES = "[...document.querySelectorAll('.roles li')].find(item => item.querySelector('b').textContent === 'Mine blocks')";
const MINER = "[...document.querySelectorAll('main .card')].find(item => item.querySelector('h2')?.textContent === 'Miner')";
const pills = where => `[...(${where}).querySelectorAll('.pill')].map(item => item.textContent)`;

/** The card with this title. */
const cardOf = title => `[...document.querySelectorAll('main .card')].find(item => item.querySelector('h2')?.textContent === ${JSON.stringify(title)})`;

const flows = {
  // Stop and start the training program, and change what it may use. Each change is one reviewed request.
  async training() {
    const { node, page, open, asked, shot, end } = await session();
    await open('contribute/training');
    const text = title => page.run(`${cardOf(title)}.textContent`);
    for (const part of ['Training', 'studio', 'Running', 'From block 51,228']) assert.ok((await text('Training on this machine')).includes(part), part);
    for (const part of ['Gradient training', 'Planned by planner-large', 'The exam is weakest on long texts', 'Short stories40%', 'My own letters10%']) assert.ok((await text('Current plan')).includes(part), part);
    for (const part of ['+18.8K ticks', '8,000 ticksThe network needs', 'Enough to submit', '2.914', '2.842', 'Lower by 0.072']) assert.ok((await text('Results on this machine')).includes(part), part);
    for (const part of ['21 GB of 48 GB', '$1.37 of $4.00', '$0.42 of $1.00']) assert.ok((await text('What it uses today')).includes(part), part);
    await page.run("t.click('Stop training')");
    await page.wait("t.top().includes('Stop training?')", 'the question');
    assert.ok((await page.run('t.top()')).includes('The attempt it works on is dropped'));
    assert.equal(await asked('work/training-control'), null, 'nothing is sent before the answer');
    await shot('training-stop');
    await page.run("t.click('Deny')");
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    assert.equal(await asked('work/training-control'), null, 'a denial sends nothing');
    await page.run("t.click('Stop training')");
    await page.wait("t.top().includes('Stop training?')", 'the question again');
    await page.run("t.click('Stop training', 'dialog[open] footer')");
    await page.wait("t.button('Start training')", 'the other button');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'auto' });
    assert.ok((await text('Training on this machine')).includes('It stops with its next step.'));
    // The limits keep the switch where it is.
    await open('home');
    await open('contribute/training');
    await page.run("t.set('Memory limit', '32'); t.set('Plans come from', 'off'); t.click('Review')");
    await page.wait("t.top().includes('Change how it trains?')", 'the review');
    for (const part of ['TrainingStops', '32 GB', 'Nobody, built-in plans only']) assert.ok((await page.run('t.top()')).includes(part), part);
    await page.run("t.click('Save')");
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'off', max_memory: '32000000000' });
    // A program that writes nothing any more does not look like one that trains.
    node.training.silent = 40;
    await open('home');
    assert.ok((await page.run("[...document.querySelectorAll('.roles li')].find(item => item.textContent.includes('Improve the model')).textContent")).includes('No answer from the training program'));
    await open('contribute/training');
    assert.ok((await text('Training on this machine')).includes('It said nothing for 40 minutes'));
    await shot('training-silent');
    await end();
  },
  async attempts() {
    const { page, open, shot, end } = await session();
    await open('contribute/attempts');
    const text = title => page.run(`${cardOf(title)}.textContent`);
    for (const part of ['15Attempts', '5 of 7Accepted by the network', '0.01570586 NACREAwards']) assert.ok((await text('Gain of each attempt')).includes(part), `${part}: ${await text('Gain of each attempt')}`);
    // Every way an attempt can end has its own words.
    for (const part of ['Landed', 'Did not land', 'Not registered', 'Failed the local exam', 'No gain', 'Refused by the trainer', 'Ran out of time', 'Interrupted', 'The model moved on', 'Failed']) assert.ok((await text('All attempts')).includes(part), part);
    await page.run(`[...${cardOf('All attempts')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('Missed the window')).querySelector('.btn').click()`);
    await page.wait("t.top().includes('On the network')", 'the attempt');
    for (const part of ['Did not land', 'Lower by 0.047', 'Lower is better', 'Missed the window', '0.000014 NACRE', 'The edit was published after its window.']) assert.ok((await page.run('t.top()')).includes(part), `${part}: ${await page.run('t.top()')}`);
    await shot('attempt');
    await page.run("document.querySelector('dialog[open]').close()");
    await page.run(`[...${cardOf('All attempts')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('No gain')).querySelector('.btn').click()`);
    await page.wait("t.top().includes('Higher by 0.009')", 'the worse attempt');
    assert.ok(!(await page.run('t.top()')).includes('On the network'), 'the network never saw it');
    await end();
  },
  // The agent proposes, a person decides, and a source added by hand waits like any other one.
  async sources() {
    const { node, page, open, asked, shot, end } = await session();
    await open('contribute/sources');
    const list = () => page.run(`${cardOf('Data the training may use')}.textContent`);
    assert.ok((await list()).includes('The agent may propose sources. You decide.'));
    const press = (name, text) => page.run(`[...[...document.querySelectorAll('main .line')].find(row => row.querySelector('b')?.textContent === '${name}').querySelectorAll('.btn')].find(item => item.textContent === '${text}').click()`);
    await press('Open manuals', 'Approve');
    await page.wait("t.top().includes('Approve this source?')", 'the question');
    for (const part of ['Open manuals', 'apache-2.0', 'https://example.org/data/open-manuals', 'Proposed by the agent', 'Found by a dataset search']) assert.ok((await page.run('t.top()')).includes(part), part);
    assert.equal(await asked('work/source-decide'), null, 'nothing is sent before the answer');
    await shot('source-approve');
    await page.run("t.click('Approve source')");
    await page.wait("[...document.querySelectorAll('.stat')].some(item => item.textContent === '5Approved')", 'the decision');
    const sent = await asked('work/source-decide');
    assert.equal(sent.id, 'open-manuals');
    assert.equal(sent.approve, true);
    // An entry that changed since the look is not decided.
    node.training.sources.find(row => row.id === 'starter-notes').digest = 'ab'.repeat(32);
    await press('Public notes', 'Reject');
    await page.wait("t.top().includes('Reject this source?')", 'the other question');
    await page.run("t.click('Reject source')");
    await page.wait("t.top().includes('This entry changed.')", 'the refusal');
    await page.run("t.click('Close')");
    // One without a license says so first, and answers of a teacher stay on this computer.
    await press('Forum archive', 'Approve');
    await page.wait("t.top().includes('This source names no license')", 'the warning');
    await page.run("t.click('Deny')");
    await press('Teacher answers, first set', 'Details');
    await page.wait("t.top().includes('Kept on this computer')", 'the local source');
    assert.equal(await page.run("document.querySelectorAll('dialog[open] a').length"), 0, 'it has no link');
    await page.run("document.querySelector('dialog[open]').close()");
    const links = await page.run("[...document.querySelectorAll('main a[target]')].map(item => [item.href, item.rel])");
    assert.ok(links.length && links.every(([href, rel]) => href.startsWith('https://') && rel === 'noopener noreferrer'), JSON.stringify(links));
    // By hand.
    await page.run("t.set('Name', 'Village songs'); t.set('License', 'cc0-1.0'); t.set('Link', 'http://example.org/songs'); t.set('Link that shows the license', 'https://example.org/songs/license'); t.set('Version', '2026-12'); t.set('Size', '12'); t.click('Review')");
    await page.wait("document.querySelector('main .form-error:not([hidden])')?.textContent.includes('Link: use a web address that starts with https')", 'the link error');
    await page.run("t.set('Link', 'https://example.org/songs'); t.click('Review')");
    await page.wait("t.top().includes('Add this source?')", 'the review');
    assert.ok((await page.run('t.top()')).includes('Training uses it once you approve it.'));
    await page.run("t.click('Add source')");
    await page.wait("[...document.querySelectorAll('main .line b')].some(item => item.textContent === 'Village songs')", 'the new source');
    assert.deepEqual(await asked('work/source-add'), { name: 'Village songs', license: 'cc0-1.0', url: 'https://example.org/songs', license_evidence_url: 'https://example.org/songs/license', revision: '2026-12', size: '12000000' });
    assert.ok((await page.run("[...document.querySelectorAll('main .line')].find(row => row.textContent.includes('Village songs')).textContent")).includes('Added by you'));
    await shot('source-added');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  // Someone who opens this for the first time gets a next step on every screen and never a bare refusal.
  async newcomer() {
    const { node, page, open, shot, end } = await session({ scene: 'empty', served: 'today' });
    const main = "document.querySelector('main').textContent";
    await open('home');
    assert.ok((await page.run(main)).includes('First step: mine blocks'), await page.run(main));
    await shot('newcomer-home');
    await page.run("t.click('Set up mining')");
    await page.wait("location.hash === '#/contribute/mine'", 'the mining section');
    // The node keeps edits of other accounts to itself.
    node.fail('work/my-edits', 'permission-denied');
    await open('contribute/train');
    const train = await page.run(main);
    assert.ok(train.includes('No edits of yours yet') && train.includes('Start a training machine'), train);
    assert.ok(!train.includes('Permission denied') && !train.includes('does not allow'), train);
    await shot('newcomer-edits');
    await page.run("t.click('Choose another account')");
    await page.wait(`${main}.includes('Author account')`, 'the account form');
    // Serving is closed and there is nothing to show, so the note is all there is.
    await open('serve');
    assert.equal(await page.run("document.querySelectorAll('main .card').length"), 1);
    assert.ok((await page.run(main)).includes('Paid answers are closed on this node'));
    await shot('newcomer-serve');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409') && !text.includes('404')));
    await end();
  },
  // A training program that is set up and stopped is the first step before mining.
  async startstep() {
    const { node, page, open, end } = await session({ waits: null });
    await page.run("sessionStorage.removeItem('nacre-payout'); window.old = true; location.reload()");
    await page.wait("!window.old && document.querySelector('.shell')", 'the page without an account');
    node.training.status.loop.state = 'stopped';
    node.finishAgents();
    await open('settings');
    await open('home');
    const main = "document.querySelector('main').textContent";
    await page.wait(`${main}.includes('First step: start training')`, 'the first step');
    node.training.status.loop.state = 'training';
    await open('settings');
    await open('home');
    assert.ok(!(await page.run(main)).includes('First step'), 'a node that trains needs no first step');
    await end();
  },
  // Six words explain themselves where a screen first uses them, and only there.
  async words() {
    const { node, page, open, shot, end } = await session();
    const all = () => page.run("[...document.querySelectorAll('main .term')].map(item => item.dataset.term)");
    const found = new Set();
    for (const path of ['home', 'wallet', 'contribute/trials', 'contribute/mine', 'contribute/training', 'contribute/attempts', 'contribute/exams', 'serve']) {
      await open(path);
      await page.run('new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))');
      const terms = await all();
      assert.equal(new Set(terms).size, terms.length, `${path} explains a word once: ${terms}`);
      terms.forEach(term => found.add(term));
      assert.equal(await page.run("document.querySelectorAll('button .term, a .term, label .term, code .term').length"), 0, `${path} leaves controls alone`);
    }
    assert.deepEqual([...found].sort(), ['enroll', 'exam draw', 'landing', 'stake', 'tab', 'trial']);
    await open('contribute/trials');
    await page.wait("document.querySelector('main .term[data-term=\"exam draw\"]')", 'the word');
    const place = await page.run("(() => { const box = document.querySelector('main .term[data-term=\"exam draw\"]').getBoundingClientRect(); return { x: box.left + box.width / 2, y: box.top + box.height / 2 }; })()");
    await page.on('Input.dispatchMouseEvent', { type: 'mouseMoved', ...place });
    await page.wait("!document.querySelector('.tip').hidden && document.querySelector('.tip').textContent.includes('the network picks the test questions')", 'the sentence');
    await shot('words');
    await page.on('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 5, y: 5 });
    await page.wait("document.querySelector('.tip').hidden", 'the end of it');
    // A tap and the keyboard work too, and new blocks do not lose or double the hint.
    await page.run("document.querySelector('main .term[data-term=trial]').focus()");
    await page.wait("!document.querySelector('.tip').hidden && document.querySelector('.tip').textContent.startsWith('A round in which')", 'the sentence by keyboard');
    await page.run('document.activeElement.blur()');
    for (let i = 0; i < 3; i += 1) node.tick();
    await open('home');
    await open('contribute/trials');
    await page.wait("document.querySelectorAll('main .term[data-term=trial]').length === 1", 'one hint after new blocks');
    await end();
  },
  // The manual opens at the part about the section it is opened from.
  async help() {
    const { page, open, end } = await session();
    const places = await page.run("import('/views/contribute.js').then(({ HELP }) => HELP)");
    const manual = readFileSync(new URL('../../docs/manual.md', import.meta.url), 'utf8').split(/\n(?=## )/).find(part => part.startsWith('## Dashboard')).replaceAll('`', '').replaceAll(/\s+/g, ' ');
    for (const [section, words] of Object.entries(places)) assert.ok(manual.includes(words), `${section}: ${words}`);
    for (const section of ['trials', 'mine', 'training', 'attempts', 'sources', 'train', 'check', 'safety', 'capacity', 'exams', 'bounties']) {
      await open(`contribute/${section}`);
      await page.run("t.click('Manual', 'main')");
      await page.wait("document.querySelector('dialog[open] select')?.value === 'Dashboard'", `the manual from ${section}`);
      if (places[section]) await page.wait(`(() => { const top = document.querySelector('dialog[open]').getBoundingClientRect(); return [...document.querySelectorAll('dialog[open] .host > *')].some(part => { const box = part.getBoundingClientRect(); return part.textContent.includes(${JSON.stringify(places[section])}) && box.top < top.bottom && box.bottom > top.top; }); })()`, `the part about ${section}`);
      await page.run("document.querySelector('dialog[open]').close()");
    }
    await end();
  },
  async earning() {
    const { page, open, shot, end } = await session();
    await open('home');
    const text = await page.run(`${cardOf('How you earn')}.textContent`);
    for (const part of ['0.25 NACRE for each block', 'one eighth', 'after 100 blocks', '0.004 NACRE', '50 NACRE at the 12,960th', '1% for the safety fund', '25% after a two-week review', 'six monthly parts', 'test network']) assert.ok(text.includes(part), part);
    // The manual opens in the page. Any section of it can be read there.
    await page.run("t.click('All roles and their pay')");
    await page.wait("document.querySelector('dialog[open] select')", 'the manual');
    assert.equal(await page.run("document.querySelector('dialog[open] select').value"), 'Roles and pay');
    await page.run("t.set('Section', 'Dashboard')");
    await page.wait("t.top().includes('The node serves its own dashboard')", 'another section');
    assert.equal(await page.run("document.querySelectorAll('dialog[open] a').length"), 0);
    await shot('manual');
    await shot('earning');
    await end();
  },
  async send() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the send form');
    const to = await page.run("import('/format.js').then(f => f.address('ab'.repeat(32), 4))");
    // A wrong address and a mistyped amount never reach the review.
    await page.run(`t.set('To', '${to.slice(0, -1)}q'); t.set('Amount', '12.5'); t.click('Review')`);
    await page.wait("t.top().includes('a registered name')", 'the address error');
    await page.run(`t.set('To', '${to}'); t.set('Amount', '12.123456789'); t.click('Review')`);
    await page.wait("t.top().includes('up to 8 decimals')", 'the amount error');
    await shot('send-error');
    await page.run("document.querySelector('dialog[open] details').open = true; t.set('Amount', '12.5'); t.set('Tip', '0.001'); t.set('Note', 'Rent'); t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const text = await page.run('t.top()');
    for (const part of ['12.5 NACRE', to, '0.0010001 NACRE', '12.5010001 NACRE', 'Rent', 'Network 4, fork 0']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.equal(await asked('wallet/send'), null, 'nothing is sent before the last button');
    await shot('send-review');
    // Closing the review costs nothing. The form keeps what was typed.
    await page.run("t.click('Deny', 'dialog.review')");
    await page.wait("t.top().includes('spendable')", 'the form again');
    assert.equal(await asked('wallet/send'), null, 'a closed review sends nothing');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the second review');
    await page.run("t.click('Send 12.5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Submitted')", 'the confirmation');
    const { submit, action } = await asked('wallet/send');
    assert.deepEqual(await page.run("t.checked.at(-1)[1]"), { submit, action }, 'the approved request is the reviewed one');
    // Tag 0, recipient, asset zero, then the amount as 16 little-endian bytes.
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `00${'ab'.repeat(32)}${'00'.repeat(32)}807c814a${'00'.repeat(12)}`);
    // The key, its lane, the next number and the price come from the node.
    assert.deepEqual([submit.nonce, submit.lane, submit.max_base_fee, submit.tip, submit.unit_limit, submit.budget.key_id, submit.budget.requests], ['14', 2, '6', '100000', '1600000', 0, 4]);
    // The budget ends right after this payment: 3 requests, 0.054 NACRE of fees and 12.5 NACRE were used before.
    assert.deepEqual([submit.budget.fee_cap, submit.budget.spend_cap], [String(5400000 + 10 + 100000), '2500000000']);
    assert.equal(submit.valid_until, String(Number(submit.at.height) + 36));
    assert.equal(submit.budget.expiry, String(Number(submit.at.height) + 37));
    // Limits count over all payments, so a second one has to work as well.
    await page.run("t.asked.length = 0; t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the form for a second payment');
    await page.run(`t.set('To', '${to}'); t.set('Amount', '0.25'); t.click('Review')`);
    // Both would get the same number, so the second one waits for the block of the first.
    await page.wait("t.top().includes('A payment of this session key is waiting for its block')", 'the wait for the first payment');
    node.tick();
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the review of the second payment');
    assert.ok((await page.run('t.top()')).includes('0.2500001 NACRE'), 'the most that can leave covers this payment only');
    await page.run("t.click('Send 0.25 NACRE')");
    await page.wait("!document.querySelector('dialog[open]')", 'the second confirmation');
    const { submit: second } = await asked('wallet/send');
    assert.deepEqual([second.nonce, second.budget.requests, second.budget.spend_cap], ['15', 5, '2525000000']);
    // The page says which limit is too small before the node is asked at all.
    node.tick();
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the form for a large payment');
    const before = await page.run('t.checked.length');
    await page.run(`t.set('To', '${to}'); t.set('Amount', '199'); t.click('Review')`);
    await page.wait("t.top().includes('may spend 174.75 NACRE more today')", 'the daily limit');
    assert.equal(await page.run('t.checked.length'), before, 'the node is not asked');
    await shot('send-limit');
    await end();
  },
  async name() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the send form');
    await page.run("t.set('To', 'nobody'); t.set('Amount', '1'); t.click('Review')");
    await page.wait("t.top().includes('Nobody has this name')", 'the unknown name');
    // A name in its grace time is refused, and the person stays signed in.
    await page.run("t.set('To', 'old-shop'); t.click('Review')");
    await page.wait("t.top().includes('This name has run out')", 'the name in its grace time');
    assert.ok(await page.run("document.querySelector('.shell') !== null && document.querySelector('dialog[open]') !== null"), 'still signed in');
    await page.run("t.set('To', 'coffee-bar'); t.click('Review')");
    await page.wait("t.top().includes('coffee-bar') && t.top().includes('Highest fees')", 'the review');
    const owner = await page.run("import('/format.js').then(async f => f.address([...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('other account')))].map(b => b.toString(16).padStart(2, '0')).join(''), 4))");
    assert.ok((await page.run('t.top()')).includes(owner), 'the review shows the account behind the name');
    await shot('send-name');
    // The name changes hands while the question is open.
    node.moveName();
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('now belongs to another account')", 'the refusal');
    assert.equal(await asked('wallet/send'), null, 'nothing goes to the old account');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404') && !text.includes('401')));
    await end();
  },
  async lock() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const named = name => createHash('sha256').update(name).digest('hex');
    const find = async tx => { await page.run(`t.set('Transaction that locked it', '${tx}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Locks and escrow').querySelector('form').requestSubmit()`); };
    const tag = async operation => Buffer.from((await asked(operation)).action, 'base64url');
    await open('wallet');
    await page.run("t.click('Lock until a block')");
    await page.wait("t.top().includes('Unlock at block')", 'the lock form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '3'); t.set('Unlock at block', '60000'); t.click('Review')`);
    await page.wait("t.top().includes('Unlocks at')", 'the review');
    // The record is 98 + 121 bytes at 1000 a byte.
    for (const part of ['0.00219 NACRE', '3.00219004 NACRE', 'Nobody can take it back']) assert.ok((await page.run('t.top()')).includes(part), `review shows ${part}: ${await page.run('t.top()')}`);
    await shot('lock-review');
    await page.run("t.click('Lock 3 NACRE')");
    await page.wait("t.top().includes('Everyone else in it needs this transaction ID')", 'the ID to pass on');
    assert.equal((await tag('wallet/time-lock'))[0], 9);
    await page.run("document.querySelector('dialog[open]').close()");

    node.tick();
    // A lock with a secret this page made. The hash follows the kind of hash.
    await page.run("t.click('Lock with a secret')");
    await page.wait("t.top().includes('Hash of the secret')", 'the secret form');
    const field = name => page.run(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === '${name}').htmlFor).value`);
    await page.run("t.click('Make a new secret')");
    await page.wait("t.top().includes('Save this secret now')", 'the secret');
    const secret = await page.run("document.querySelector('dialog[open] .command code').textContent");
    assert.match(secret, /^[0-9a-f]{64}$/);
    const sha = createHash('sha256').update(Buffer.from(secret, 'hex')).digest('hex');
    assert.equal(await field('Hash of the secret'), sha);
    await page.run("t.set('Hash', 'own')");
    await page.wait(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === 'Hash of the secret').htmlFor).value !== '${sha}'`, 'the other hash');
    await page.run("t.set('Hash', 'sha')");
    await page.wait(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === 'Hash of the secret').htmlFor).value === '${sha}'`, 'the first hash again');
    await shot('secret-form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '8'); t.set('Refund from block', '51600'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review of the secret lock');
    assert.ok(!(await page.run('t.top()')).includes(secret), 'the review does not show the secret');
    await shot('secret-review');
    await page.run("t.click('Lock 8 NACRE')");
    await page.wait(`t.top().includes('${secret}') && t.top().includes('Everyone else in it needs')`, 'the secret once more');
    assert.equal((await tag('wallet/hash-lock')).toString('hex'), `0a${'00'.repeat(32)}0008af2f${'00'.repeat(12)}${'ab'.repeat(32)}00${sha}90c9000000000000`);
    assert.ok(!JSON.stringify(await page.run('t.asked')).includes(secret) && !JSON.stringify(await page.run('t.checked')).includes(secret), 'the secret never goes to the node');
    await page.run("document.querySelector('dialog[open]').close()");

    node.tick();
    // Someone locked money for this account. The wrong secret stays here, the right one releases it.
    await find(named('secret lock tx'));
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock');
    assert.equal(await page.run("Boolean(t.button('Refund'))"), false, 'too early to refund');
    await shot('lock-in');
    await page.run("t.click('Release')");
    await page.wait("t.top().includes('Written as')", 'the release form');
    await page.run("t.set('Secret', 'open sesame'); t.click('Review')");
    await page.wait("t.top().includes('use pairs of hex digits')", 'the wrong form');
    await page.run("t.set('Written as', 'plain'); t.set('Secret', 'open barley'); t.click('Review')");
    await page.wait("t.top().includes('This is not the secret of this lock')", 'the wrong secret');
    assert.equal(await page.run("t.checked.some(([url]) => url === '/v1/wallet/claim')"), false, 'a wrong secret is not even checked by the node');
    await page.run("t.set('Secret', 'open sesame'); t.click('Review')");
    await page.wait("t.top().includes('Everyone can read it on the chain')", 'the warning about the secret');
    const [mine, theirs] = await page.run(`import('/format.js').then(f => ['${node.account}', '${named('other account')}'].map(who => f.address(who, 4)))`);
    assert.ok((await page.run('t.top()')).includes(`Goes to${mine}`), 'the review names the recipient');
    await shot('release-review');
    await page.run("t.click('Release', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/claim')", 'the release');
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${named('secret lock tx')}', 0, 4))`);
    assert.equal((await tag('wallet/claim')).toString('hex'), `0b${made}010b${Buffer.from('open sesame').toString('hex')}`);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');

    node.tick();
    // Every space of a plain text counts. Hex digits may have some around them.
    await find(named('spaced lock tx'));
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock with a space in its secret');
    await page.run("t.click('Release')");
    await page.wait("t.top().includes('Written as')", 'its release form');
    await page.run("t.set('Written as', 'plain'); t.set('Secret', ' open sesame '); t.click('Review')");
    await page.wait("t.top().includes('It has a space at one of its ends, and that counts.')", 'the space too many');
    await page.run(`t.set('Written as', 'hex'); t.set('Secret', ' ${Buffer.from('open sesame ').toString('hex')} '); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review of the same secret in hex');
    await page.run("t.click('Deny', 'dialog.review')");
    await page.run("t.set('Written as', 'plain'); t.set('Secret', 'open sesame '); t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the review of the secret that ends in a space');
    await page.run("t.click('Release', 'dialog.review')");
    await page.wait("t.asked.filter(([url]) => url === '/v1/wallet/claim').length === 2", 'the release with the space');
    assert.ok((await tag('wallet/claim')).toString('hex').endsWith(`010c${Buffer.from('open sesame ').toString('hex')}`));
    await page.wait("!document.querySelector('dialog[open]')", 'the page once more');

    node.tick();
    // A time lock past its block needs no secret, and an old lock can be refunded.
    await find(named('time lock tx'));
    await page.wait("t.top().includes('Can be released')", 'the open lock');
    await page.run("t.click('Release')");
    await page.wait("t.top().includes('Release a lock')", 'the plain release');
    assert.equal(await page.run("t.top().includes('Written as')"), false);
    // The form belongs to this lock. Another ID never gets to a review that shows this one's amount.
    const own = await field('Lock');
    assert.equal(own, await page.run(`import('/hash.js').then(all => all.objectId('${named('time lock tx')}', 0, 4))`));
    assert.equal(await page.run("document.querySelector('dialog[open] input[name=id]').readOnly && document.activeElement.name !== 'id'"), true, 'the ID cannot be typed over');
    const checks = await page.run("t.checked.length");
    await page.run(`t.set('Lock', '${'cd'.repeat(32)}'); t.click('Review')`);
    await page.wait("t.top().includes('This form is only for the lock you opened')", 'the refused ID');
    await shot('lock-other-id');
    assert.deepEqual([await page.run("t.checked.length"), await page.run("Boolean(document.querySelector('dialog.review'))")], [checks, false], 'no review and no request');
    await page.run(`t.set('Lock', '${own}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review of the release');
    await page.run("t.click('Release', 'dialog.review')");
    await page.wait("t.asked.filter(([url]) => url === '/v1/wallet/claim').length === 3", 'the third release');
    assert.equal((await tag('wallet/claim')).length, 34);
    await page.wait("!document.querySelector('dialog[open]')", 'the page again');
    node.tick();
    await find(named('late lock tx'));
    await page.wait("t.top().includes('Can be refunded')", 'the late lock');
    assert.equal(await page.run("Boolean(t.button('Release'))"), false, 'too late for the secret');
    await page.run("t.click('Refund')");
    await page.wait("t.top().includes('Refund a lock')", 'the refund form');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the refund review');
    assert.ok((await page.run('t.top()')).includes(`Goes to${mine}`) && mine !== theirs, 'a refund goes back to the sender');
    await page.run("t.click('Refund', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/refund')", 'the refund');
    assert.equal((await tag('wallet/refund'))[0], 12);
    await page.wait("!document.querySelector('dialog[open]')", 'the page at the end');
    // The list of what this account locked says which ones are settled, also in the transaction.
    const row = text => `[...document.querySelectorAll('main tr')].find(row => row.textContent.includes('${text}'))`;
    assert.deepEqual(await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Locks and escrow').querySelectorAll('tbody tr .pill').length`), 4);
    node.settle('late lock tx');
    node.tick();
    await page.wait(`${row('8 NACRE')}?.textContent.includes('Settled')`, 'the settled lock', 12);
    await shot('lock-list');
    await page.run(`${row('8 NACRE')}.querySelector('.btn').click()`);
    await page.wait("t.top().includes('The money went out in an earlier block')", 'the settled lock in full');
    assert.equal(await page.run("Boolean(t.button('Refund', document.querySelector('dialog[open]')))"), false, 'nothing is left to do with it');
    await page.run("document.querySelector('dialog[open]').close()");
    await find(named('late lock tx'));
    await page.wait("t.top().includes('The money went out in an earlier block')", 'the same from its transaction');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async escrow() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    await page.run("t.click('Pay through escrow')");
    await page.wait("t.top().includes('Deadline block')", 'the escrow form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '40'); t.set('Arbiter', '${'cd'.repeat(32)}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const [to, arbiter] = await page.run(`import('/format.js').then(f => ['${'ab'.repeat(32)}', '${'cd'.repeat(32)}'].map(who => f.address(who, 4)))`);
    for (const part of [to, arbiter, '0.0025 NACRE', 'Deadline', '30 days']) assert.ok((await page.run('t.top()')).includes(part), `review shows ${part}: ${await page.run('t.top()')}`);
    await shot('escrow-review');
    await page.run("t.click('Fund escrow 40 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/escrow-open')", 'the escrow');
    assert.equal(Buffer.from((await asked('wallet/escrow-open')).action, 'base64url')[0], 13);
    await page.wait("t.top().includes('Everyone else in it needs')", 'the ID to pass on');
    await page.run("document.querySelector('dialog[open]').close()");
    // The account that funded it can release it. Sending it back is up to the others until the deadline.
    const tx = createHash('sha256').update('escrow tx').digest('hex');
    await page.run(`t.set('Transaction that locked it', '${tx}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Locks and escrow').querySelector('form').requestSubmit()`);
    await page.wait("t.top().includes('Waiting for a decision')", 'the escrow on the chain');
    assert.equal(await page.run("Boolean(t.button('Send it back'))"), false);
    await shot('escrow');
    await page.run("t.click('Release it')");
    await page.wait("t.top().includes('nacre wallet escrow-release')", 'the command');
    const line = await page.run("[...document.querySelectorAll('dialog[open] .command code')].at(-1).textContent");
    const [, submit, action] = /^nacre wallet escrow-release --submit '(.*)' --action ([\w-]+)$/.exec(line);
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${tx}', 0, 5))`);
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `0e${made}`);
    assert.equal(JSON.parse(submit).lane, 0);
    await shot('escrow-release');
    assert.deepEqual(await page.run("t.asked.filter(([url]) => /escrow-re/.test(url))"), [], 'the page never asks the node for it');
    await end();
  },
  async sides() {
    // This person controls both sides of a lock. Only one of the accounts has a session key here.
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const named = text => createHash('sha256').update(text).digest('hex');
    const [mine, theirs] = await page.run(`import('/format.js').then(f => ['${node.account}', '${named('other account')}'].map(who => f.address(who, 4)))`);
    const find = tx => page.run(`t.set('Transaction that locked it', '${named(tx)}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Locks and escrow').querySelector('form').requestSubmit()`);
    const lines = "[...document.querySelectorAll('dialog[open] .line')].map(line => [line.querySelector('b').textContent + ', ' + line.querySelector('small').textContent, [...line.querySelectorAll('button.btn')].map(node => node.textContent)])";
    node.both();
    await open('wallet');
    await find('secret lock tx');
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock');
    assert.deepEqual(await page.run(lines), [['Cold storage, Locked it', ['Release']], ['Operator, Recipient', ['Release']]], 'one offer for each account');
    await shot('lock-both');
    // The first one has no key. The second one can still do it.
    await page.run("document.querySelectorAll('dialog[open] .line button.btn')[0].click()");
    await page.wait("t.top().includes('This account has no session key')", 'the account without a key');
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    await find('secret lock tx');
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock again');
    await page.run("document.querySelectorAll('dialog[open] .line button.btn')[1].click()");
    await page.wait("t.top().includes('Written as')", 'the release form');
    await page.run("t.set('Written as', 'plain'); t.set('Secret', 'open sesame'); t.click('Review')");
    await page.wait("t.top().includes('Everyone can read it on the chain')", 'the review');
    assert.ok((await page.run('t.top()')).includes(`Paid by${mine}`), 'the recipient pays for it');
    await page.run("t.click('Release', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/claim')", 'the release');
    assert.equal((await asked('wallet/claim')).submit.sender, node.account);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    // Before the deadline the creator and the arbiter can release an escrow. Only the arbiter of these two can send it back.
    await find('shared escrow tx');
    await page.wait("t.top().includes('Waiting for a decision')", 'the escrow');
    assert.deepEqual(await page.run(lines), [['Cold storage, Locked it', ['Release it']], ['Operator, Arbiter', ['Release it', 'Send it back']]]);
    await shot('escrow-both');
    for (const [at, who, command] of [[0, theirs, 'escrow-release'], [1, mine, 'escrow-release'], [2, mine, 'escrow-refund']]) {
      if (at) { await find('shared escrow tx'); await page.wait("t.top().includes('Waiting for a decision')", 'the escrow again'); }
      await page.run(`document.querySelectorAll('dialog[open] .line button.btn')[${at}].click()`);
      await page.wait(`t.top().includes('nacre wallet ${command}')`, `the command of button ${at}`);
      assert.ok((await page.run('t.top()')).includes(`Signed by${who}`), `button ${at} is about its own account`);
      await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    }
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async receipts() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    const named = text => createHash('sha256').update(text).digest('hex');
    const find = tx => page.run(`t.set('Transaction that locked it', '${named(tx)}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Locks and escrow').querySelector('form').requestSubmit()`);
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${named('time lock tx')}', 0, 4))`);
    const shows = async () => ({ id: await page.run(`Boolean(document.querySelector('dialog[open] [title^="${made}"]'))`), act: await page.run("Boolean(t.button('Release', document.querySelector('dialog[open]')))"), failed: await page.run("t.top().includes('It failed')") });
    await open('wallet');
    // 230 transactions of the block come before this one.
    node.crowd(230);
    await find('time lock tx');
    await page.wait("t.top().includes('Can be released')", 'the lock behind many others', 15);
    assert.deepEqual(await shows(), { id: true, act: true, failed: false });
    const cursors = await page.run("t.asked.filter(([url]) => url === '/v1/chain/receipts').map(([, input]) => input.cursor ?? null)");
    assert.equal(cursors.length, 12, 'the pages up to its receipt');
    assert.equal(cursors[0], null);
    await page.run("document.querySelector('dialog[open]').close()");
    // Without a receipt it neither worked nor failed. The ID stays, and nothing is offered.
    node.crowd(3, true);
    await find('time lock tx');
    await page.wait("t.top().includes('Nobody can say yet whether it worked')", 'the unknown outcome');
    assert.deepEqual(await shows(), { id: true, act: false, failed: false });
    assert.ok((await page.run('t.top()')).includes('ResultNot known'));
    await shot('receipt-unknown');
    // The receipt is there on the next look.
    node.crowd(3);
    await page.run("t.click('Look again')");
    await page.wait("document.querySelectorAll('dialog[open]').length === 1 && t.top().includes('Can be released')", 'the second look');
    assert.deepEqual(await shows(), { id: true, act: true, failed: false });
    await page.run("document.querySelector('dialog[open]').close()");
    // A failed one says so.
    await find('failed tx');
    await page.wait("t.top().includes('It failed, so this payment does not exist.')", 'the failure');
    assert.equal(await page.run("t.top().includes('Nobody can say yet')"), false);
    await end();
  },
  async swap() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    await page.run("t.click('Plan a swap')");
    await page.wait("t.top().includes('Their deadline, Bitcoin block')", 'the plan form');
    await page.run("t.set('Your amount', '12.5'); t.set('Your refund from block', '51600'); t.set('Their deadline, Bitcoin block', '912,345'); t.click('Show the plan')");
    await page.wait("t.top().includes('Swap with Bitcoin')", 'the plan');
    assert.deepEqual(await asked('wallet/swap-plan'), { chain: 'BTC', amount: '1250000000', refund_height: '51600', counter_deadline: '912345', limit: 100 });
    for (const part of ['12.5 NACRE', 'Block 51,600', 'Bitcoin block 912,345', 'Slow blocks', 'Undone blocks', 'Late moves']) assert.ok((await page.run('t.top()')).includes(part), `plan shows ${part}`);
    await shot('swap-plan');
    // The plan fills in the lock on this side.
    await page.run("t.click('Lock with a secret', 'dialog[open]')");
    await page.wait("t.top().includes('Hash of the secret')", 'the lock form');
    assert.deepEqual(await page.run("['Amount', 'Refund from block'].map(name => document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === name).htmlFor).value)"), ['12.5', '51600']);
    await page.run("document.querySelector('dialog[open]').close()");
    // Ethereum counts in seconds, so the page asks for a time.
    await page.run("t.click('Plan a swap')");
    await page.run("t.set('Other chain', 'ETH'); t.set('Your amount', '1'); t.set('Their deadline, your local time', '2027-01-02T12:30'); t.click('Show the plan')");
    await page.wait("t.top().includes('Swap with Ethereum')", 'the plan with a time');
    assert.equal((await asked('wallet/swap-plan')).counter_deadline, String(await page.run("Date.parse('2027-01-02T12:30') / 1000")));
    await page.run("document.querySelector('dialog[open]').close()");
    // A chain nobody set up says what is missing.
    await page.run("t.click('Plan a swap')");
    await page.run("t.set('Other chain', 'TNK'); t.set('Your amount', '1'); t.set('Their deadline, Trac block', '5'); t.click('Show the plan')");
    await page.wait("t.top().includes('swap-endpoints/TNK.json')", 'the missing setup');
    await shot('swap-setup');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async halted() {
    for (const [kind, title] of [['superior-history', 'The other history'], ['proven-error', 'Proven wrong']]) {
      const { node, page, open, shot, end } = await session({ served: 'today' });
      await open('home');
      node.halt(kind);
      await page.wait("document.querySelector('.hero')?.textContent.includes('Stopped at block')", 'the stop', 12);
      const text = await page.run("document.querySelector('.hero').textContent");
      for (const part of [title, kind === 'proven-error' ? 'Last block before the error' : 'Last block they share', 'Recorded as final', 'Someone has to choose a history on this computer']) assert.ok(text.includes(part), `${kind} shows ${part}: ${text}`);
      assert.equal(await page.run("[...document.querySelectorAll('.hero button.btn')].map(node => node.textContent).join()"), 'Stop node', 'the page offers no choice of its own');
      // One command for each history a person can choose. After a proven error only the good part is left.
      const { selected, alternative } = await page.run("import('/state.js').then(s => s.node.status.finality_conflict)");
      const commands = await page.run("[...document.querySelectorAll('.hero .command code')].map(node => node.textContent)");
      assert.deepEqual(commands.map(line => JSON.parse(/^nacre node finality-recover --history '(.*)'$/.exec(line)[1])), kind === 'proven-error' ? [alternative] : [selected, alternative]);
      assert.ok(text.includes(kind === 'proven-error' ? 'undoes its last 27 blocks for good' : 'undoes its last 31 blocks for good'), `${kind} says what is undone: ${text}`);
      assert.equal(await page.run("document.querySelector('.chain').textContent.includes('Stopped')"), true);
      await page.wait("[...document.querySelectorAll('.roles .pill')].filter(node => node.textContent === 'Stopped').length === 4", 'every role that needs the chain');
      await shot(`halted-${kind}`);
      await end();
    }
  },
  async outcomes() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('contribute/train');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'What became of your edits')";
    await page.wait(`${card}?.textContent.includes('Still open')`, 'the outcomes');
    const text = await page.run(`${card}.textContent`);
    // 37 edits have ended: 27 landed, 6 missed, 4 were cancelled. One is open.
    for (const part of ['27 of 37', 'Missed', 'Cancelled']) assert.ok(text.includes(part), `the card shows ${part}: ${text}`);
    await page.run(`${card}.scrollIntoView()`);
    await shot('outcomes');
    // A switch takes one of them away. It stays findable, with what is known about it.
    node.undo();
    node.tick();
    await page.wait(`${card}.textContent.includes('No longer on the chain')`, 'the undone edit', 15);
    await page.run(`${card}.querySelector('.paged .btn').click()`);
    await page.wait("t.top().includes('The chain switched and this edit fell out')", 'its evidence');
    await shot('undone');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async landing() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('contribute/train');
    // A landed edit that this node knows from the chain only.
    const commit = await page.run("import('/api.js').then(async api => (await api.collect('work/my-edits', { account: sessionStorage.getItem('nacre-payout') }, 400)).find(row => row.kind === 'landed').id)");
    await page.run(`import('/edits.js').then(edits => edits.showEdit('${commit}'))`);
    await page.wait("t.top().includes('Reward2.17 NACRE')", 'the landing');
    // The next block brings another branch. Its answers take a while, and what the last block said goes at once.
    await page.run("t.hold('work/parent-status')");
    node.tick();
    await page.wait("t.held.get('/v1/work/parent-status').waiting === 1", 'the reads of the new block', 12);
    assert.deepEqual(await page.run("['Reward', 'Accepted gain', 'Landed'].filter(text => t.top().includes(text))"), [], 'nothing of the last block is left');
    await shot('landing-reading');
    // That answer still says landed. The switch comes before it arrives, so it is an answer about an earlier block.
    node.erase(commit);
    node.tick();
    await page.wait("t.held.get('/v1/work/parent-status').waiting === 2", 'the reads of the branch', 12);
    await page.run("t.free('work/parent-status')");
    await page.wait("t.top().includes('This edit is no longer on the chain')", 'the state off the chain');
    await new Promise(resolve => setTimeout(resolve, 400));
    assert.deepEqual(await page.run("['Reward', 'Accepted gain', 'Lands', 'Unlock'].filter(text => t.top().includes(text))"), []);
    await shot('landing-gone');
    // The other branch takes it in as well, and the dialog follows.
    node.erase(null);
    node.tick();
    await page.wait("t.top().includes('Reward2.17 NACRE')", 'the landing on this branch', 12);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async outdated() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/train');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check an edit before you register it')";
    await page.wait(`${card}?.textContent.includes('Built on the newest block')`, 'the builds', 15);
    await page.run(`t.button('Check', ${card}).click()`);
    const ask = async () => { await page.run("t.click('Check it', 'dialog[open]')"); await page.wait("t.top().includes('uses one request')", 'the question'); };
    const offered = () => page.run("t.top().includes('nacre work commit-prepare') || t.top().includes('This edit fits the rules')");
    const later = () => new Promise(resolve => setTimeout(resolve, 1200));
    // Another tip while the check runs. Its answer comes later and is dropped.
    await ask();
    await page.run("t.hold('jobs/status'); t.click('Check it', 'dialog.review')");
    await page.wait("t.held.get('/v1/jobs/status').waiting === 1", 'the running check');
    await page.run("t.set('Tips in the block it lands in', '0.7')");
    await page.wait("t.top().includes('The tips changed.')", 'the dropped check');
    await page.run("t.free('jobs/status')");
    await later();
    assert.deepEqual([await offered(), await page.run("t.top().includes('The tips changed.')")], [false, true], 'the late report stays away');
    // A block that arrives while the report is put together. The page has not heard of it yet.
    await ask();
    await page.run("t.hold('exam/plan'); t.click('Check it', 'dialog.review')");
    await page.wait("t.held.get('/v1/exam/plan').waiting === 1", 'the report');
    node.tick();
    await page.run("t.free('exam/plan')");
    await page.wait("t.top().includes('A new block arrived.')", 'the live head', 12);
    assert.equal(await offered(), false, 'an old build is not offered');
    await later();
    assert.equal(await offered(), false);
    await shot('review-late');
    // A block while the question is open. The check is not sent at all.
    await page.wait("import('/state.js').then(async s => s.node.status.head.block_id === (await (await import('/api.js')).call('chain/head')).block_id)", 'the page to catch up', 12);
    await ask();
    const runs = (await page.run("t.asked.filter(([url]) => url === '/v1/work/check-local').length"));
    node.tick();
    await page.wait("import('/state.js').then(async s => s.node.status.head.block_id === (await (await import('/api.js')).call('chain/head')).block_id)", 'the next block', 12);
    await page.wait("t.top().includes('A new block arrived. Nothing was sent. Close this and review again.')", 'the outdated question');
    assert.equal(await page.run("Boolean(t.button('Check it', document.querySelector('dialog.review')))"), false, 'it cannot be approved any more');
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/work/check-local').length"), runs, 'no request is used');
    assert.ok(await asked('work/check-local'));
    await end();
  },
  async picker() {
    // The build of the newest block is on the second page of the jobs.
    const { node, page, open, end } = await session({ served: 'today' });
    node.fillJobs();
    await page.wait("import('/state.js').then(s => s.node.jobs.length === 100)", 'the first page of jobs', 12);
    assert.equal(await page.run(`import('/state.js').then(s => s.node.jobs.some(job => job.operation === 'work/build' && job.at.block_id === s.node.status.head.block_id))`), false, 'the build is not on it');
    await open('contribute/train');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check an edit before you register it')";
    await page.wait(`${card}?.textContent.includes('Built on the newest block')`, 'the build behind 120 other jobs', 20);
    assert.equal(await page.run(`[...${card}.querySelectorAll('button')].filter(node => node.textContent === 'Check').length`), 2);
    assert.ok(await page.run("t.asked.some(([url, input]) => url === '/v1/jobs/list' && input.cursor)"), 'the next page was read');
    await end();
  },
  async review() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/train');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check an edit before you register it')";
    await page.wait(`${card}?.textContent.includes('Built on the newest block')`, 'the builds', 15);
    await page.run(`t.button('Check', ${card}).click()`);
    await page.wait("t.top().includes('Tips in the block it lands in')", 'the check form');
    await page.run("t.set('Tips in the block it lands in', '0.5'); t.click('Check it', 'dialog[open]')");
    await page.wait("t.top().includes('uses one request of your training approval')", 'the question');
    assert.equal(await asked('work/check-local'), null, 'nothing runs before the last button');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('This edit fits the rules')", 'the verdict');
    const { source, payload, proposed_tips: tips } = await asked('work/check-local');
    assert.deepEqual([payload.type, tips, 'at' in source], ['EditPayload', '50000000', true]);
    await page.wait("t.top().includes('nacre work commit-prepare')", 'the next step');
    const text = await page.run('t.top()');
    for (const part of ['1,180,000,000,000', '0.84 NACRE', '1.04 NACRE', 'Needs a stake', 'Exam of the trial from block', 'Calculated from the rules', '12 checked', 'Family', 'Payload bytes24,006', 'fits score allowanceYes']) assert.ok(text.includes(part), `the report shows ${part}: ${text}`);
    await page.run("document.querySelector('dialog[open] .command').scrollIntoView()");
    await shot('review-register');
    await page.run("document.querySelector('dialog[open] .notice.ok').scrollIntoView()");
    await shot('review-growth');
    // Another tip needs another check, and so does another block.
    await page.run("t.set('Tips in the block it lands in', '0.6')");
    await page.wait("t.top().includes('The tips changed.')", 'the dropped report');
    assert.equal(await page.run("t.top().includes('nacre work commit-prepare')"), false);
    await page.run("t.click('Check it', 'dialog[open]')");
    await page.wait("t.top().includes('uses one request')", 'the second question');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('nacre work commit-prepare')", 'the second report');
    node.tick();
    await page.wait("t.top().includes('A new block arrived.')", 'the outdated report', 12);
    await shot('review-outdated');
    await page.run("document.querySelector('dialog[open]').close()");
    // A build the rules refuse, on an older block.
    await page.run(`[...${card}.querySelectorAll('button')].filter(node => node.textContent === 'Check').at(-1).click()`);
    await page.run("t.click('Check it', 'dialog[open]')");
    await page.wait("t.top().includes('uses one request')", 'the question about the older build');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('The chain would refuse this edit')", 'the refusal');
    assert.equal(await page.run("t.top().includes('nacre work commit-prepare')"), false);
    await end();
  },
  async planned() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/exams');
    await page.run("t.click('Next to start')");
    await page.wait("document.querySelector('main').textContent.includes('Takes edits with the next block')", 'the next trial');
    const plan = await asked('exam/plan');
    assert.equal(Number(plan.start), Number(plan.source.at.height) + 1, 'seen from the block right before it');
    // The details and the costs belong to that same block.
    for (const name of ['exam/plan-view', 'compute/budget']) assert.deepEqual([(await asked(name)).source.at, (await asked(name)).start], [plan.source.at, plan.start], name);
    const text = await page.run("document.querySelector('main').textContent");
    for (const part of ['2 of 3 on', 'Scale 2', 'Register until', 'Publish from', '41,800,000,000', '16,384 in', '512 in', 'Off']) assert.ok(text.includes(part), `the plan shows ${part}: ${text}`);
    await shot('plan');
    // At scale zero nothing generated earns credit, and its work is zero.
    node.scaleOff();
    await page.run("t.click('Next to start')");
    await page.wait("[...document.querySelectorAll('main .kv')].some(node => node.textContent.startsWith('Credit for generated answersOff'))", 'the credit switched off');
    // An open edit shows the exam it was registered for.
    await open('contribute/train');
    await page.run("[...document.querySelectorAll('tr')].find(row => row.textContent.includes('Live')).querySelector('.btn').click()");
    await page.wait("t.top().includes('Exam of this trial')", 'the exam of an edit');
    const { deadline } = await page.run(`import('/api.js').then(async api => api.call('work/parent-status', { commit: t.asked.filter(([url]) => url === '/v1/work/parent-status').at(-1)[1].commit, source: { head: true } }))`);
    assert.equal((await asked('exam/plan')).start, deadline.start, 'the start it was registered for');
    assert.equal(deadline.start, String(Number((await asked('exam/plan')).source.at.height) - 2));
    await page.run("document.querySelector('dialog[open] details').open = true");
    await shot('edit-exam');
    await end();
  },
  async tab() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    await page.run("t.click('Open a tab', 'main')");
    await page.wait("t.top().includes('Tab key')", 'the tab form');
    const provider = await page.run("import('/format.js').then(f => f.address('ab'.repeat(32), 4))");
    await page.run(`t.set('Provider', '${provider}'); t.set('Deposit', '5'); t.set('Tab key', 'AAAA'); t.click('Review')`);
    await page.wait("t.top().includes('This is not a tab key')", 'the key error');
    const key = Buffer.concat([Buffer.from([0]), Buffer.alloc(1984, 9)]);
    await page.run(`t.set('Tab key', '${key.toString('base64url')}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const text = await page.run('t.top()');
    // The record is 98 + 88 + 2 + 1985 bytes at 1000 a byte. BLAKE3 of the key names it.
    for (const part of ['5 NACRE', provider, '0.02173 NACRE', '5.02173009 NACRE', 'Can be closed from']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('tab-review');
    assert.equal(await asked('wallet/tab-open'), null, 'nothing is sent before the last button');
    await page.run("t.click('Open tab with 5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Submitted')", 'the confirmation');
    const { submit, action } = await asked('wallet/tab-open');
    assert.deepEqual([submit.max_base_fee, submit.unit_limit], ['6', '1500000']);
    const expiry = Buffer.alloc(8);
    expiry.writeBigUInt64LE(BigInt(Number(submit.at.height) + 1008));
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `24${'ab'.repeat(32)}0065cd1d${'00'.repeat(12)}${expiry.toString('hex')}c10f${key.toString('hex')}`);
    node.tick();
    // A running tab takes more money, an ended one waits, and an old one closes.
    const rows = "[...document.querySelectorAll('.line')].filter(node => node.textContent.includes('Provider '))";
    assert.deepEqual(await page.run(`${rows}.map(node => [node.querySelector('.pill').textContent, [...node.querySelectorAll('.btn')].map(item => item.textContent).join()])`), [['Open', 'Add'], ['Ended', ''], ['Can be closed', 'Close tab']]);
    await page.run("t.click('Add', 'main')");
    await page.wait("t.top().includes('Add to a tab')", 'the top-up form');
    await page.run("t.set('Amount', '1'); t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the top-up review');
    await page.run("t.click('Add 1 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-top-up')", 'the top-up');
    assert.equal(Buffer.from((await asked('wallet/tab-top-up')).action, 'base64url')[0], 37);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    node.tick();
    await page.run("t.click('Close tab', 'main')");
    await page.wait("t.top().includes('Close a tab')", 'the close form');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the close review');
    await shot('tab-close');
    await page.run("t.click('Close tab', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-close')", 'the close');
    const close = await asked('wallet/tab-close');
    assert.equal(Buffer.from(close.action, 'base64url').length, 33);
    await end();
  },
  async prepay() {
    const { page, open, shot, end } = await session({ served: 'today' });
    await open('serve');
    await page.run("t.click('Open a tab', 'main')");
    // This page has a session key for one account, so there is nothing to choose.
    await page.wait("t.top().includes('Tab key')", 'the tab form');
    assert.match(await page.run("[...document.querySelectorAll('dialog[open] input')][0].value"), /^pnacre1/);
    await shot('tab-form');
    await end();
  },
  async report() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/check');
    const again = async position => {
      await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Report a wrong score').querySelector('input').id = 'report-block'`);
      await page.run(`document.getElementById('report-block').value = '51000'; t.set('Item', '${position}'); t.click('Score it again')`);
    };
    await again(0);
    await page.wait("t.top().includes('The score is right')", 'the matching score');
    assert.equal(await page.run("Boolean(t.button('Send to the network'))"), false, 'a right score cannot be reported');
    await page.run("document.querySelector('dialog[open]').close()");
    await again(1);
    await page.wait("t.top().includes('The score in the block is wrong')", 'the wrong score');
    assert.equal(await asked('chain/relay-dispute'), null, 'nothing is sent before the last button');
    await shot('report');
    await page.run("t.click('Send to the network')");
    await page.wait("t.top().includes('The report is on the network')", 'the receipt');
    assert.deepEqual(await asked('chain/relay-dispute'), await asked('verify/dispute'), 'the sent proof is the checked one');
    assert.equal((await asked('chain/item-proof')).at.height, '51000');
    await shot('report-sent');
    await end();
  },
  async proof() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('network');
    const pick = (type, bytes) => page.run(`(() => {
      const card = [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check a proof');
      card.querySelector('select').value = '${type}';
      const files = new DataTransfer();
      files.items.add(new File([Uint8Array.from(atob('${Buffer.from(bytes).toString('base64')}'), c => c.charCodeAt(0))], 'proof.nbe'));
      card.querySelector('input[type=file]').files = files.files;
      t.click('Check proof', 'main');
    })()`);
    const at = await page.run("import('/api.js').then(api => api.call('chain/head'))");
    const old = await page.run("import('/api.js').then(async api => (await api.call('chain/blocks', { source: { head: true }, limit: 4 })).items[3])");
    const file = block => Buffer.concat([Buffer.from([3, 0]), Buffer.from(block.block_id, 'hex'), Buffer.from('rest of the proof')]);
    // A proof about a block that is not the newest works the same way.
    await pick('ReceiptProof', Buffer.concat([Buffer.from([3, 0]), file(old)]));
    await page.wait("t.top().includes('At block')", 'the proof about an older block');
    assert.deepEqual((await asked('verify/receipt')).at, old);
    assert.notDeepEqual(old, at);
    await page.run("document.querySelector('dialog[open]').close()");
    // The same goes for a balance.
    await pick('BalanceProof', file(old));
    await page.wait("t.top().includes('The proof is good')", 'the older balance');
    assert.deepEqual((await asked('verify/state')).at, old);
    await page.run("document.querySelector('dialog[open]').close()");
    await pick('BalanceProof', file(at));
    await page.wait("t.top().includes('The proof is good')", 'the newest balance');
    await page.run("document.querySelector('dialog[open]').close()");
    await pick('TxProof', file(at));
    await page.wait("t.top().includes('The proof is good')", 'the good proof');
    const { digest, ...given } = await asked('jobs/import');
    assert.deepEqual(given, { path: 'proof.nbe', type: 'TxProof', bytes: '51' });
    assert.deepEqual(await asked('verify/transaction'), { proof: { id: digest, bytes: '51', type: 'TxProof' }, at });
    await shot('proof');
    await page.run("document.querySelector('dialog[open]').close()");
    await pick('ReceiptProof', Buffer.concat([Buffer.from([3, 0]), file(at)]));
    await page.wait("t.top().includes('The proof is wrong')", 'the wrong proof');
    await shot('proof-wrong');
    await page.run("document.querySelector('dialog[open]').close()");
    // A chain of three blocks after an older one ends at the newest.
    await pick('Ancestry', Buffer.concat([file(old).subarray(0, 34), Buffer.from([3])]));
    await page.wait("t.top().includes('The proof is good')", 'the chain of blocks');
    assert.deepEqual((await asked('verify/ancestry')).at, at);
    await page.run("document.querySelector('dialog[open]').close()");
    await open('wallet');
    await page.run("t.click('Check on the chain')");
    await page.wait("t.top().includes('This balance is on the chain')", 'the balance check');
    await shot('balance-check');
    await end();
  },
  async publish() {
    const { page, open, asked, shot, end } = await session({ scene: 'trouble' });
    await open('model/publish');
    const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === '${title}')`;
    await page.run(`${card('Release a version')}.querySelector('[type=checkbox]').click(); t.click('Build release')`);
    await page.wait("document.querySelector('main').textContent.includes('This node may not publish models for you.')", 'the refusal');
    await page.run(`${card('Release a version')}.querySelector('[type=checkbox]').click(); t.click('Build release')`);
    await page.wait("t.top().includes('It is not published.')", 'the release');
    assert.deepEqual(Object.keys(await asked('model/release')), ['source', 'publish']);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
    const other = await session();
    await other.open('model/publish');
    await other.page.run(`t.set('From block', '51000'); ${card('Patch between two versions')}.querySelector('[type=checkbox]').click(); t.click('Build patch')`);
    await other.page.wait("t.top().includes('model-publications/')", 'the patch');
    const { from, to, publish } = await other.asked('model/patch');
    assert.deepEqual([from.height, Number(to.height) > 51000, publish], ['51000', true, true]);
    await other.shot('patch');
    await other.end();
  },
  async budgetless() {
    // Without these lines in its approval the page says what to add, and asks the node nothing.
    const { page, open, shot, end } = await session({ served: 'today', without: ['bounty/open', 'bounty/settle', 'node/logs', 'wallet/time-lock'] });
    await open('network/logs');
    await page.wait("document.querySelector('main').textContent.includes('Add node/logs to the grant of the dashboard')", 'the missing approval');
    await shot('not-approved');
    await open('contribute/bounties');
    assert.equal(await page.run("Boolean(t.button('Open a bounty'))"), false);
    await open('wallet');
    await page.wait("document.querySelector('main').textContent.includes('Add wallet/time-lock to the grant')", 'the missing lock approval');
    await open('settings/operations');
    await page.run("t.set('Find an operation', 'node/logs')");
    assert.equal(await page.run("document.querySelector('.ops .pill').textContent"), 'Not approved here');
    await end();
  },
  async logs() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('network/logs');
    const first = () => page.run("document.querySelector('main td:last-child').textContent + document.querySelectorAll('main tbody tr').length");
    assert.equal(await first(), 'Home router mode: off20');
    assert.deepEqual(await asked('node/logs'), {});
    await page.run("t.click('Next')");
    await page.wait("document.querySelector('.pager span').textContent === 'Page 2'", 'the second page');
    assert.deepEqual(await asked('node/logs'), { cursor: '20' });
    // The newest message is on the last of four pages.
    await page.run("t.click('Newest')");
    await page.wait("document.querySelector('.pager span').textContent === 'Page 4'", 'the last page');
    assert.equal(await page.run("t.button('Next').disabled && t.button('Newest').disabled && document.querySelectorAll('main tbody tr').length"), 3);
    await shot('log-newest');
    await page.run("t.asked.length = 0; t.click('Refresh')");
    await page.wait("document.querySelector('.pager span').textContent === 'Page 1'", 'a fresh list');
    assert.deepEqual(await asked('node/logs'), {}, 'without the old cursor');
    await end();
  },
  async upgrade() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const hero = () => page.run("document.querySelector('.hero').textContent");
    await open('home');
    node.rules('coming');
    await page.wait("document.querySelector('.hero').textContent.includes('New network rules are accepted')", 'the accepted upgrade', 12);
    assert.equal(await page.run("document.querySelector('.chain').textContent.includes('Up to date')"), true, 'known rules are no problem');
    node.rules('lacking');
    await page.wait("document.querySelector('.hero').textContent.includes('This version does not know the rules from block')", 'the warning', 12);
    assert.ok((await hero()).includes('7:BaseMax, 6:TrialBlocks'));
    assert.equal(await page.run("document.querySelector('.chain').textContent.includes('Needs attention')"), true);
    await shot('upgrade-lacking');
    node.rules('stopped');
    await page.wait("document.querySelector('.hero').textContent.includes('Read-only at block')", 'the stop', 12);
    const text = await hero();
    for (const part of ['Network 4, fork 0', 'Checked', 'Missing here7:BaseMax, 6:TrialBlocks', 'Install a version of Nacre that knows the new rules']) assert.ok(text.includes(part), `Home shows ${part}: ${text}`);
    await page.run("document.querySelector('.hero details').open = true");
    const line = await page.run("document.querySelector('.hero .command code').textContent");
    const [, proposal, at] = /^nacre upgrade reject ([0-9a-f]{64}) --at '(.*)'$/.exec(line);
    assert.ok(text.includes(proposal), 'the whole ID is on the page');
    assert.deepEqual(JSON.parse(at), await page.run("import('/state.js').then(s => s.node.status.head)"));
    assert.equal(await page.run("t.button('Stop node').disabled"), false);
    await page.run("document.querySelector('.scroller').scrollTop = 0");
    await shot('upgrade-stopped');
    assert.equal(await page.run("[...document.querySelectorAll('.roles .pill')].filter(node => node.textContent === 'Stopped').length"), 4);
    // Nothing that writes to the chain can be pressed. Reading goes on.
    const off = async (path, ...names) => { await open(path); for (const name of names) assert.equal(await page.run(`t.button('${name}', document.querySelector('main'))?.disabled`), true, `${name} is off`); };
    await off('wallet', 'Send', 'Pay over time', 'Lock until a block', 'Open a tab');
    await shot('upgrade-wallet');
    await off('contribute/bounties', 'Open a bounty');
    await off('contribute/train', 'Review');
    await off('settings/upgrades', 'Save vote');
    assert.equal(await page.run("t.button('Details').disabled"), false);
    // A request from another place in the page is refused by the node and explained.
    const why = await page.run("Promise.all([import('/api.js'), import('/ui.js')]).then(([api, ui]) => api.call('node/sync').catch(error => ui.explain(error).title))");
    assert.equal(why, 'The node is read-only.');
    assert.equal(await asked('wallet/send'), null);
    node.rules('refused');
    await open('home');
    await page.wait("document.querySelector('.hero').textContent.includes('This node leaves the others at block')", 'the refused upgrade', 12);
    assert.ok((await page.run("document.querySelector('main').textContent")).includes('Own branch'));
    await open('wallet');
    assert.equal(await page.run("t.button('Send', document.querySelector('main')).disabled"), false, 'the controls are back');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async combined() {
    // The sentences of the node, moved to a block that is still to come here.
    const { warnings: say } = JSON.parse(readFileSync(new URL('records.json', import.meta.url), 'utf8').replaceAll('10081', '52366'));
    const split = 'ab'.repeat(32);
    const hero = "document.querySelector('.hero').textContent";
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('home');
    // The work check is being prepared, and the node has more to say in the same text.
    node.say([say.known[1], say.lacking, `Selected split ${split}.`, say.known[7], say.yours, 'The clock is off by 90 seconds.'].join(' '));
    await page.wait(`${hero}.includes('Preparing the work check')`, 'the first warning', 12);
    const text = await page.run(hero);
    for (const part of ['This version does not know the rules from block 52,366', '7:BaseMax, 6:TrialBlocks', 'This node is on its own branch', split, 'Training work is still open', '7 of your filings are not settled', 'The clock is off by 90 seconds.']) assert.ok(text.includes(part), `Home shows ${part}: ${text}`);
    await page.run("document.querySelector('.scroller').scrollTop = 0");
    await shot('combined');
    // Between two final histories the page shows the same next to the choice.
    node.halt('superior-history');
    await page.wait(`${hero}.includes('Stopped at block')`, 'the stop', 12);
    const stopped = await page.run(hero);
    for (const part of ['Someone has to choose a history on this computer', 'This version does not know the rules from block 52,366', split, 'The clock is off by 90 seconds.']) assert.ok(stopped.includes(part), `the stop shows ${part}: ${stopped}`);
    // So does the read-only stop.
    node.halt(null);
    node.say([say.known[2], say.stopped, `Selected split ${split}.`, 'The clock is off by 90 seconds.'].join(' '));
    await page.wait(`${hero}.includes('Read-only at block')`, 'the read-only stop', 12);
    const reading = await page.run(hero);
    for (const part of ['The work check could not start', split, 'The clock is off by 90 seconds.']) assert.ok(reading.includes(part), `the read-only stop shows ${part}: ${reading}`);
    await end();
  },
  async follow() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('network');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Follow the network')";
    await page.wait(`${card}.textContent.includes('Another program on this computer started it')`, 'a follower of someone else');
    node.idle('waiting-for-peer');
    await page.wait(`${card}.textContent.includes('as soon as a peer connects')`, 'the reason', 15);
    assert.equal(await page.run(`Boolean(t.button('Start following', ${card}))`), false, 'starting it again would not help');
    node.idle('not-started');
    await page.wait(`t.button('Start following', ${card})`, 'the start', 15);
    await shot('follow');
    await page.run("t.click('Start following')");
    await page.wait(`${card}.textContent.includes('Following the network')`, 'its job', 12);
    assert.deepEqual(await asked('node/sync'), {});
    await end();
  },
  async archive() {
    const { page, open, shot, end } = await session({ served: 'today', kind: 'archive' });
    await open('network');
    const line = () => page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Check this archive').querySelector('.command code').textContent");
    await page.wait("document.querySelector('main').textContent.includes('Check this archive')", 'the check');
    const [, challenge, genesis, at] = /^nacre --json archive check --challenge ([0-9a-f]{64}) --genesis ([0-9a-f]{64}) --split null --at '(.*)'$/.exec(await line());
    assert.equal(genesis, createHash('sha256').update('block 0').digest('hex'));
    assert.deepEqual(JSON.parse(at), await page.run("import('/state.js').then(s => s.node.status.verified)"));
    await open('home');
    await open('network');
    assert.notEqual(/--challenge (\w+)/.exec(await line())[1], challenge, 'a new number each time');
    await end();
    const sampler = await session({ served: 'today', kind: 'sampler' });
    await sampler.open('network');
    await sampler.page.wait("document.querySelector('main').textContent.includes('archive-three')", 'the sources');
    const text = await sampler.page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Archive sources').textContent");
    for (const part of ['Has all its dataNo', 'Can hand it outYes', 'Checked by itselfYes', 'What it said before no longer counts']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    await sampler.page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Archive sources').scrollIntoView()");
    await sampler.shot('archive-sources');
    await sampler.end();
  },
  async ownkey() {
    // The tab key can come from the node. It is made once and offered again until a tab uses it.
    const { node, page, open, again, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    const fill = async () => {
      await page.run("t.click('Open a tab', 'main')");
      await page.wait("t.top().includes('Leave this empty and the node makes one')", 'the tab form');
      await page.run(`t.set('Provider', '${'ab'.repeat(32)}'); t.set('Deposit', '5'); t.click('Review')`);
      await page.wait("t.top().includes('Made and kept by this node')", 'the review');
      assert.equal(await page.run("document.querySelector('dialog.review .sum + .notice b').textContent"), 'Paid answers are closed on this node', 'a tab is of no use while the service is closed, and that comes first');
    };
    await fill();
    await shot('tab-own-key');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    await fill();
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/serve/tab-key-create').length"), 1, 'an unused key is offered again');
    await page.run("t.click('Open tab with 5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Submitted')", 'the tab');
    const action = Buffer.from((await asked('wallet/tab-open')).action, 'base64url');
    assert.equal(action.subarray(-1985).toString('hex'), Buffer.concat([Buffer.from([0]), Buffer.alloc(1984, 11)]).toString('hex'));
    // The node lists the key as unused until the tab is on the chain. The page does not take it twice, not even after it was loaded again.
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    await again();
    node.tick();
    await fill();
    await page.run("t.click('Open tab with 5 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-open')", 'the second tab');
    assert.equal(Buffer.from((await asked('wallet/tab-open')).action, 'base64url').at(-1), 12, 'another key');
    // An answer that got lost leaves open whether the tab went out. Its key counts as sent.
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    node.tick();
    await fill();
    await page.run(`{ const real = window.fetch; window.fetch = async (url, options) => { const reply = await real(url, options); if (String(url).endsWith('wallet/tab-open') && options.headers['X-Nacre-Consent']) { window.fetch = real; throw new TypeError('lost'); } return reply; }; t.click('Open tab with 5 NACRE'); }`);
    await page.wait("t.top().includes('It may have gone out all the same.')", 'the lost answer');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    node.tick();
    await fill();
    await page.run("t.click('Open tab with 5 NACRE')");
    await page.wait("!document.querySelector('dialog[open]')", 'the fourth tab');
    assert.equal(Buffer.from((await asked('wallet/tab-open')).action, 'base64url').at(-1), 14, 'neither the first, the second nor the lost key');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async bounty() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const sha = text => createHash('sha256').update(text).digest('hex');
    const file = text => page.run(`(() => { const files = new DataTransfer(); files.items.add(new File([${JSON.stringify(text)}], 'test.json')); [...document.querySelectorAll('dialog[open] input[type=file]')].at(-1).files = files.files; })()`);
    const good = JSON.stringify([Array(129).fill(0)]);
    await open('contribute/bounties');
    await page.run("t.click('Open a bounty')");
    await page.wait("t.top().includes('Smallest gain that counts')", 'the form');
    const value = name => page.run(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === '${name}').htmlFor).value`);
    const next = node.height() + 1;
    // Edits land 18 blocks after they start, and the test has 16 more.
    assert.deepEqual([await value('Takes edits until block'), await value('Show the test by block'), await value('Most work to score it')], [String(next + 26), String(next + 34), '4000000000000000']);
    assert.ok((await page.run('t.top()')).includes('The next block takes at most 4,000,000,000,000,000.'));
    await page.run("t.set('Reward', '25'); t.set('Smallest gain that counts', '1200')");
    for (const [text, says] of [['[[1,2,3]]', 'needs at least 129 tokens'], ['words', 'This is not a bounty test'], [JSON.stringify([Array(129).fill(154880)]), 'This is not a bounty test'], [JSON.stringify(Array(2).fill(Array(2049).fill(1))), 'can have 4,096 tokens']]) {
      await file(text);
      await page.run("t.click('Review')");
      await page.wait(`t.top().includes('${says}')`, says);
    }
    await file(good);
    // The next block can hold less by the time it comes, so the node has the last word.
    await page.run("t.set('Most work to score it', '5000000000000000'); t.click('Review')");
    await page.wait("t.top().includes('Lower the most work to score it')", 'the refusal of the node');
    await page.run("t.set('Most work to score it', '3900000000000000')");
    await page.run(`t.set('Show the test by block', '${next + 35}'); t.click('Review')`);
    await page.wait("t.top().includes('at the latest')", 'the late date');
    await shot('bounty-form');
    await page.run(`t.set('Show the test by block', '${next + 34}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const text = await page.run('t.top()');
    // The record is 589 bytes at 1000 a byte.
    for (const part of ['25 NACRE', '0.00589 NACRE', 'First edit can land at', 'Takes edits until', 'Show the test by', '3,900,000,000,000,000 raw work', 'Keep the test file']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('bounty-review');
    await page.run("t.click('Open bounty with 25 NACRE')");
    await page.wait("t.top().includes('It is open when a block takes it')", 'the bounty');
    const { submit, action } = await asked('bounty/open');
    const bytes = Buffer.from(action, 'base64url');
    assert.deepEqual([bytes[0], bytes.length, bytes.readBigUInt64LE(1), bytes.readBigUInt64LE(65), bytes.readBigUInt64LE(73), bytes.readBigUInt64LE(81)], [22, 89, 2500000000n, 1200n, BigInt(next + 26), BigInt(next + 34)]);
    assert.equal(submit.valid_until, String(next + 8), 'it expires before its dates stop fitting');
    assert.ok(!JSON.stringify(await page.run('t.checked')).includes(good), 'the test stays in the browser');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    node.tick();
    // Each state offers only what the next block takes.
    const details = async (name, state) => {
      await page.run(`[...document.querySelectorAll('main tr')].find(row => row.querySelector('[title^="${sha(`bounty ${name}`)}"]')).querySelector('.btn').click()`);
      await page.wait(`t.top().includes('${state}')`, state);
      return page.run("['Show the test', 'Pay it out'].filter(name => t.button(name))");
    };
    assert.deepEqual(await details('open', 'Takes edits'), []);
    await page.run("document.querySelector('dialog[open]').close()");
    assert.deepEqual(await details('waiting', 'Waiting for the test'), ['Show the test']);
    await shot('bounty-waiting');
    await page.run("t.click('Show the test')");
    await page.wait("t.top().includes('Test file')", 'the test form');
    await file(JSON.stringify([Array(129).fill(1)]));
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('This is not the test of this bounty')", 'the wrong test');
    await file(good);
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Matches the bounty')", 'the right test');
    await page.run("t.click('Show test', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/bounty/reveal')", 'the shown test');
    const shown = Buffer.from((await asked('bounty/reveal')).action, 'base64url');
    // Tag 23, the bounty, version 1, one text of 129 tokens, and the first scored place.
    assert.equal(shown.toString('hex'), `17${sha('bounty waiting')}0100018101${'00'.repeat(516)}01000000`);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    node.tick();
    // 10.00000001 NACRE split two to one: the odd unit goes to the larger rest.
    assert.deepEqual(await details('shown', 'Test shown'), ['Pay it out']);
    const table = await page.run("t.top()");
    for (const part of ['2,400 ticks', '1,200 ticks', '6.66666667 NACRE', '3.33333334 NACRE']) assert.ok(table.includes(part), `shares show ${part}: ${table}`);
    await shot('bounty-shown');
    await page.run("t.click('Pay it out')");
    await page.wait("t.top().includes('Pay out a bounty')", 'the payout form');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the payout review');
    assert.ok((await page.run('t.top()')).includes('6.66666667 NACRE'));
    await shot('bounty-payout');
    await page.run("t.click('Pay out', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/bounty/settle')", 'the payout');
    assert.equal(Buffer.from((await asked('bounty/settle')).action, 'base64url').toString('hex'), `18${sha('bounty shown')}`);
    await page.wait("!document.querySelector('dialog[open]')", 'the page again');
    assert.deepEqual(await details('silent', 'Test never shown'), ['Pay it out']);
    assert.ok((await page.run('t.top()')).includes('The whole reward goes back'));
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('400')));
    await end();
  },
  async write() {
    // A test written as text. The node makes the tokens, the person keeps the file.
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/bounties');
    await page.run(`window.saved = []; const make = URL.createObjectURL; URL.createObjectURL = blob => { blob.text().then(raw => saved.push(raw)); return make.call(URL, blob); }; true`);
    await page.run("t.click('Open a bounty')");
    await page.wait("t.button('Write one from text')", 'the form');
    await page.run("t.click('Write one from text')");
    await page.wait("t.top().includes('Use texts the model gets wrong')", 'the writer');
    const add = async text => page.run(`t.set('Text', ${JSON.stringify(text)}); t.click('Add this text')`);
    await add('too short');
    await page.wait("t.top().includes('This text has 3 tokens. It needs at least 129.')", 'the short text');
    // Spaces at the ends are part of a text.
    await add(`${'word '.repeat(120)}`);
    await page.wait("t.top().includes('Text 1')", 'the first text');
    assert.equal((await asked('bounty/tokenize')).text.length, 600);
    await add('x'.repeat(16000));
    await page.wait("t.top().includes('This text has 4,000 tokens, and 3,946 are left')", 'the text that does not fit');
    await add('y'.repeat(17000));
    await page.wait("t.top().includes('This text is too long.')", 'the text the node refuses');
    await add('z'.repeat(520));
    await page.wait("t.top().includes('280 of 4,096 tokens used, 2 of 16 texts.')", 'both texts');
    await shot('bounty-write');
    await page.run("t.click('Save the test and use it')");
    await page.wait("saved.length === 1 && t.top().includes('Smallest gain that counts')", 'the form with the file');
    assert.deepEqual(JSON.parse(await page.run('saved[0]')).map(ids => ids.length), [150, 130]);
    await page.run("t.set('Reward', '25'); t.set('Smallest gain that counts', '1200'); t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const hash = await page.run("Promise.all([import('/nbe.js'), import('/hash.js')]).then(([n, h]) => h.testHash(n.bountyTest(new TextEncoder().encode(saved[0])).bytes))");
    assert.equal(Buffer.from((await page.run("t.checked.at(-1)[1]")).action, 'base64url').subarray(17, 49).toString('hex'), hash, 'the chain gets the hash of the saved file');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('413')));
    await end();
  },
  async risk() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/train');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Fees at risk')";
    await page.wait(`${card}?.textContent.includes('Open edits')`, 'the group');
    const text = await page.run(`${card}.textContent`);
    for (const part of ['Not everything is known', '1 link is unknown', 'If the edit does not land', 'Lost for certain', 'Up to 17 later starts']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    const sent = await asked('work/predicted-risk');
    assert.deepEqual([sent.attempts.length, sent.attempts[0].depends_on, sent.complete], [1, null, false], 'the page claims nothing it does not know');
    await page.run(`${card}.scrollIntoView()`);
    await shot('risk');
    // Another model won. The deadline and the burned fee stay, and nothing is retried by itself.
    node.miss('busy');
    node.tick();
    await page.wait(`${card}.textContent.includes('Prediction missed, this attempt cannot land')`, 'the missed prediction', 15);
    const missed = await page.run(`${card}.textContent`);
    assert.ok(/Deadline block/.test(missed) && missed.includes('Cannot land'), missed);
    assert.equal(await page.run(`t.button('Register independently', ${card}).disabled`), true, 'the account has an open turn');
    node.miss('free');
    node.tick();
    await page.wait(`t.button('Register independently', ${card})?.disabled === false`, 'the separate way', 15);
    await page.run(`${card}.scrollIntoView()`);
    await shot('risk-missed');
    await page.run("t.click('Register independently')");
    await page.wait("t.top().includes('This is a new edit with its own fee')", 'the explanation');
    assert.equal(await page.run("t.top().includes('--payload REFERENCE')"), true, 'nothing is filled in from the missed one');
    assert.deepEqual(await page.run("t.asked.filter(([url]) => /work\\/commit/.test(url))"), []);
    await end();
  },
  async opening() {
    // An exam post is opened in the terminal, with a command that fits the next blocks.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    const sha = text => createHash('sha256').update(text).digest('hex');
    const row = id => `[...document.querySelectorAll('main tr')].find(row => row.querySelector('[title^="${id}"]'))`;
    const show = async id => { await page.run(`document.querySelectorAll('dialog[open]').forEach(node => node.close()); ${row(id)}.querySelector('.btn').click()`); await page.wait("document.querySelector('dialog[open] .line')", 'the post'); return page.run('t.top()'); };
    await open('contribute/exams');
    const post = 'ab'.repeat(32);
    await page.wait(row(post), 'the posts');
    // The list says what has to be done until when.
    for (const [id, text] of [[post, 'Now, until block 51,236'], [sha('returned'), 'Nothing to do'], [sha('fresh post'), 'Waiting for a block']]) assert.ok((await page.run(`${row(id)}.textContent`)).includes(text), text);
    assert.ok((await show(post)).includes('is burned at block 51,250 unless you open it in time'));
    const line = await page.run("document.querySelector('dialog[open] .command code').textContent");
    const [, seal, submit] = /^nacre exam open-seal --seal (\w+) --submit '(.*)' --disclose true$/.exec(line);
    assert.equal(seal, post);
    assert.equal(JSON.parse(submit).valid_until, '51236', 'the last block that takes an opening');
    await shot('exam-open');
    assert.ok((await show(sha('failed opening'))).includes('The opening in block 51,234 failed. The post still waits.'));
    assert.ok((await show(sha('returned'))).includes('0.013 NACRE comes back at block 51,350.'));
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    await shot('exam-posts');
    node.tick();
    node.tick();
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    await page.wait("document.querySelector('.chain').textContent.includes('51,236')", 'two more blocks', 12);
    const late = await show(post);
    assert.ok(late.includes('The time to open it is over.') && !late.includes('nacre exam open-seal'), late);
    await end();
  },
  async nokey() {
    const { page, open, shot, end } = await session();
    await open('wallet');
    await page.run("document.querySelectorAll('.picker button')[1].click()");
    await page.settle();
    assert.equal(await page.run("Boolean(t.button('Send', document.querySelector('main')))"), false, 'a watched account cannot pay');
    await shot('watched');
    await end();
  },
  async stale() {
    const { page, open, asked, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the send form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '1'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    // Another review in this session replaces the consent of this one.
    await page.run("import('/api.js').then(api => api.propose('wallet/claim', { submit: {}, action: '' }))");
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('review again')", 'the refusal');
    assert.equal(await page.run("Boolean(t.button('Send 1 NACRE'))"), false, 'a refused review cannot be approved again');
    assert.equal(await asked('wallet/claim'), null);
    await shot('send-stale');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async stop() {
    const { page, open, asked, shot, end } = await session();
    await open('home');
    await page.run("t.click('Stop node')");
    await page.wait("t.top().includes('Stop the node?')", 'the question');
    await shot('stop');
    await page.run("t.click('Cancel', 'dialog[open]')");
    assert.equal(await asked('node/stop'), null);
    await page.run("t.click('Stop node')");
    await page.run("t.click('Stop node', 'dialog[open] footer')");
    await page.wait("document.querySelector('.gate')?.textContent.includes('The node is stopped')", 'the end screen');
    await shot('stopped');
    await end();
  },
  async busy() {
    const { page, open, shot, end } = await session({ scene: 'trouble' });
    await open('home');
    await page.run("t.click('Stop node'); t.click('Stop node', 'dialog[open] footer')");
    await page.wait("t.top().includes('The node keeps running') && t.top().includes('is open until block')", 'the reason');
    await shot('stop-busy');
    // The refused stop is the one expected network error.
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async jobs() {
    const { page, open, asked, shot, end } = await session();
    await open('contribute/check');
    await page.run("t.set('Block', '51000'); t.set('How much', 'all'); t.click('Check block')");
    await page.wait("document.querySelector('.toast')?.textContent === 'Check of block 51,000 started'", 'the start message');
    assert.deepEqual(await asked('verify/block'), { source: { height: '51000' }, check: 'all' });
    await page.run("document.querySelector('[aria-label=Jobs]').click()");
    await page.wait("t.top().includes('Check of block 51,000')", 'the job list');
    await shot('jobs');
    await page.run("t.click('View result', 'dialog.sheet')");
    await page.wait("t.top().includes('Valid')", 'the result');
    await shot('job-result');
    await end();
  },
  async edit() {
    const { page, open, shot, end } = await session();
    await open('contribute/train');
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Fee burned')", 'the edit');
    assert.ok((await page.run('t.top()')).includes('A guard test got worse'), 'the reason an edit cannot land');
    await new Promise(resolve => setTimeout(resolve, 300));
    await shot('edit');
    await end();
  },
  async serving() {
    // Nobody set up a provider here, and nothing is offered that cannot work.
    const { page, open, asked, shot, end } = await session({ scene: 'empty' });
    await open('serve');
    await page.wait("document.querySelector('main').textContent.includes('No provider is set up on this node.')", 'the missing provider');
    assert.equal(await page.run("Boolean(t.button('Start serving'))"), false);
    assert.ok((await page.run("document.querySelector('main').textContent")).includes('service/policy.json'));
    await shot('serve-no-provider');
    assert.equal(await asked('serve/start'), null);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async closed() {
    // The networks of today: the node refuses paid answers, and the page says so before anyone fills in a form.
    const { page, open, shot, end } = await session({ served: 'today' });
    await open('serve');
    const main = "document.querySelector('main').textContent";
    await page.wait(`${main}.includes('Paid answers are closed on this node')`, 'the closed service');
    assert.deepEqual(await page.run("['Start serving', 'Change prices', 'Stop serving', 'Review', 'Ask an outside checker'].filter(name => t.button(name, document.querySelector('main')))"), []);
    // What can be read is still there.
    for (const part of ['0.2 NACRE', 'Set by the operator', 'Closed on this node', 'Providers on the network']) assert.ok((await page.run(main)).includes(part), `shows ${part}`);
    await shot('serve-closed');
    const asked = "t.checked.filter(([url]) => url.startsWith('/v1/serve/')).length + t.asked.filter(([url]) => /serve\\/(start|request|stop)/.test(url)).length";
    assert.equal(await page.run(asked), 1, 'one check, and nothing is started');
    await open('home');
    await open('serve');
    assert.equal(await page.run(asked), 1, 'the answer holds');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async unsure() {
    // The approval of this page leaves out every request that could tell whether paid answers are open.
    const probes = ['serve/request', 'serve/set-price', 'serve/start'];
    const review = async (page, name = 'Open a tab') => {
      await page.run(`t.click('${name}', 'main')`);
      await page.wait("document.querySelector('dialog[open] form')", 'the form');
      await page.run(name === 'Add' ? "t.set('Amount', '1'); t.click('Review')" : `t.set('Provider', '${'ab'.repeat(32)}'); t.set('Deposit', '5'); t.click('Review')`);
      await page.wait("t.top().includes('Highest fees')", 'the review');
      const text = await page.run('t.top()');
      await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
      return text;
    };
    const tight = await session({ served: 'today', without: probes });
    await tight.open('wallet');
    for (const name of ['Open a tab', 'Add']) assert.ok((await review(tight.page, name)).includes('This page cannot tell whether paid answers are open on this node'), `${name} says that it does not know`);
    await tight.open('serve');
    const main = "document.querySelector('main').textContent";
    await tight.page.wait(`${main}.includes('This page may not ask.')`, 'the reason');
    assert.deepEqual(await tight.page.run("['Start serving', 'Change prices', 'Stop serving', 'Review', 'Ask an outside checker'].filter(name => t.button(name, document.querySelector('main')))"), []);
    await tight.shot('serve-unknown');
    await tight.end();
    // Any single one of them is enough. A page that may only ask a provider is a common one.
    for (const probe of probes) {
      const one = await session({ served: 'today', without: probes.filter(name => name !== probe) });
      await one.open('wallet');
      assert.ok((await review(one.page)).includes('Paid answers are closed on this node'), `${probe} tells`);
      one.page.problems.splice(0, one.page.problems.length, ...one.page.problems.filter(text => !text.includes('409')));
      await one.end();
    }
    // An open node that cannot answer right now is not taken for an open one.
    const { node, page, open, end } = await session();
    node.fail('serve/request', 'busy');
    await open('serve');
    await page.wait(`${main}.includes('The node did not say. Open this screen again in a moment.')`, 'the missing answer');
    assert.equal(await page.run("Boolean(t.button('Start serving'))"), false);
    node.fail('serve/request', null);
    await open('home');
    await open('serve');
    await page.wait("t.button('Start serving')", 'the answer');
    await open('wallet');
    assert.equal((await review(page)).includes('aid answers are'), false, 'no warning where they are open');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async checker() {
    // Someone else looks at a paid answer. The page says what they see before anything leaves.
    const { page, open, asked, shot, end } = await session();
    await open('serve');
    await page.wait("t.button('Ask an outside checker')", 'the offer');
    const ask = async who => {
      await page.run("t.click('Ask an outside checker')");
      await page.wait("t.top().includes('One that service/policy.json lists for this page.')", 'the form');
      await page.run(`(() => { const files = new DataTransfer(); files.items.add(new File([new Uint8Array(900)], 'answer.nbe')); document.querySelector('dialog[open] input[type=file]').files = files.files; t.set('Checker', '${createHash('sha256').update(who).digest('hex')}'); t.click('Next', 'dialog[open]'); })()`);
      await page.wait("t.top().includes('Show this answer to the checker?')", 'the question');
    };
    await ask('stranger');
    for (const part of ['the whole question and answer, the prices, the provider and your tab', 'answer.nbe', '900 B']) assert.ok((await page.run('t.top()')).includes(part), `shows ${part}`);
    await shot('checker');
    assert.equal(await asked('serve/check-external'), null, 'nothing is shown before the last button');
    assert.equal(await asked('jobs/import'), null);
    await page.run("t.click('Show it')");
    await page.wait("document.querySelector('.toast.bad')?.textContent.includes('The operator has not agreed to this checker.')", 'the refusal');
    const { evidence, disclose } = await asked('serve/check-external');
    assert.deepEqual([evidence.type, evidence.bytes, disclose], ['DisputeEvidence', '900', true]);
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close()); document.querySelectorAll('.toast').forEach(node => node.remove())");
    // This build has no way to reach a checker yet, not even an approved one.
    await ask('checker');
    await page.run("t.click('Show it')");
    await page.wait("document.querySelector('.toast.bad')?.textContent.includes('Nothing was started or sent.')", 'the end');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !/404|serve\/check-external/.test(text)));
    await end();
  },
  async provide() {
    // A network that opened paid answers: start at the agreed prices, change them, stop.
    const { node, page, open, asked, shot, end } = await session();
    await open('serve');
    const main = "document.querySelector('main').textContent";
    await page.wait("t.button('Start serving')", 'the start');
    await page.run("t.click('Start serving')");
    await page.wait("t.top().includes('Start serving?')", 'the question', 12);
    const release = await asked('model/release');
    assert.equal(release.publish, false);
    const text = await page.run('t.top()');
    for (const part of [`Block ${Number(release.source.height).toLocaleString('en-US')}`, '0.2 NACRE', '1 NACRE', 'can cost the stake']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('serve-start');
    await page.run("t.click('Start serving', 'dialog.review')");
    await page.wait(`t.button('Stop serving') && ${main}.includes('Paid to')`, 'the running service', 12);
    const { account, price, budget } = await asked('serve/start');
    assert.deepEqual([account, price, budget.key_id, budget.fee_cap, budget.spend_cap, budget.account], [node.account, { price_in: '20000000', price_out: '100000000' }, 0, '0', '0', node.account]);
    await shot('serve-on');
    // Prices the operator did not agree to are refused with the next step.
    const change = async (input, output) => page.run(`t.set('Per million input tokens', '${input}'); t.set('Per million output tokens', '${output}'); t.click('Review', 'dialog[open]')`);
    await page.run("t.click('Change prices')");
    await page.wait("t.top().includes('First put the new prices into service/policy.json')", 'the price form');
    await change('0.3', '1.5');
    await page.wait("t.top().includes('The operator has not agreed to this.')", 'the refusal');
    await shot('serve-price');
    node.agree('30000000', '150000000');
    await change('0.3', '1.5');
    await page.wait("t.top().includes('Change prices?')", 'the review of the prices');
    await page.run("t.click('Set prices', 'dialog.review')");
    await page.wait(`!document.querySelector('dialog[open]') && ${main}.includes('1.5 NACRE')`, 'the new prices', 12);
    await page.run("t.click('Stop serving')");
    await page.wait("t.top().includes('Stop serving?')", 'the question about the end');
    await page.run("t.click('Stop serving', 'dialog[open] footer')");
    await page.wait("t.button('Start serving') && [...document.querySelectorAll('.toast')].some(node => node.textContent === 'Serving stopped')", 'the end', 12);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async question() {
    // A question to a provider from two files. Everything it can cost stands in the review.
    const { node, page, open, asked, shot, end } = await session();
    await open('serve');
    const sha = text => createHash('sha256').update(text).digest('hex');
    const le = (value, width) => { const out = Buffer.alloc(width); let rest = BigInt(value); for (let i = 0; i < width; i += 1) { out[i] = Number(rest & 255n); rest >>= 8n; } return out; };
    const { offer, id, anchor } = await page.run(`Promise.all([import('/api.js'), import('/nbe.js'), import('/hash.js')]).then(async ([api, nbe, hash]) => {
      const [, first] = (await api.call('serve/providers', { source: api.HEAD })).items;
      const raw = await api.read(first.id, 0, Number(first.bytes));
      return { offer: nbe.base64(raw), id: hash.quoteId(raw.subarray(0, nbe.offer(raw).core)), anchor: (await api.call('chain/head')).block_id };
    })`);
    const raw = Buffer.from(offer, 'base64url');
    // Behind the version, the network, the provider, the key version, the peer and a count come the models.
    const model = raw.subarray(10 + 32 + 8 + 32 + 1, 10 + 32 + 8 + 32 + 1 + 82);
    const make = ({ tab = 'prepaid 0', prompt = 100, longest = 200, input = 20000000n, quote = id } = {}) => Buffer.concat([le(1, 2), le(4, 4), le(0, 4), Buffer.from(sha(tab), 'hex'), le(3, 8), raw.subarray(10, 42), le(1, 8), Buffer.from(anchor, 'hex'), model, Buffer.from(quote, 'hex'),
      Buffer.from([prompt]), ...Array.from({ length: prompt }, (_, i) => le(i, 4)), Buffer.from([0]), le(longest, 4), le(input, 16), le(150000000n, 16)]);
    const choose = (question, name = 'question.nbe') => page.run(`(() => { const inputs = [...[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Ask a provider').querySelectorAll('input[type=file]')]; [['${question.toString('base64')}', '${name}'], ['${raw.toString('base64')}', 'offer.nbe']].forEach(([text, name], i) => { const files = new DataTransfer(); files.items.add(new File([Uint8Array.from(atob(text), c => c.charCodeAt(0))], name)); inputs[i].files = files.files; }); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Ask a provider').querySelector('form').requestSubmit(); })()`);
    const says = (text, what) => page.wait(`document.querySelector('main').textContent.includes(${JSON.stringify(text)})`, what);
    await choose(raw);
    await says('The first file is not a question to a provider.', 'the wrong file');
    await choose(make({ quote: 'ab'.repeat(32) }));
    await says('The question belongs to another offer.', 'the other offer');
    await choose(make({ input: 100n }));
    await says('The offer costs more than the highest price in the question.', 'the price');
    await choose(make({ tab: 'tab 1' }));
    await says('None of the accounts with a session key here pays for the tab the question names.', 'the tab of someone else');
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/jobs/import').length"), 0, 'nothing is handed over before it fits');
    await choose(make());
    await page.wait("t.top().includes('Send this question?')", 'the review', 12);
    const text = await page.run('t.top()');
    // 100 tokens at 0.16666666 NACRE and 200 at 1.4 NACRE for a million, rounded up once.
    for (const part of ['0.00029667 NACRE', 'Tab with 8 NACRE', '100 tokens asked, up to 200 back', 'The provider sees the question']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.equal(text.includes('Not protected'), false);
    await shot('question');
    await page.run("t.click('Send for up to 0.00029667 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/serve/request')", 'the question');
    const sent = await asked('serve/request');
    assert.deepEqual([sent.unprotected, sent.budget.spend_cap, sent.budget.account, sent.request.type, sent.quote.type], [false, '29667', node.account, 'Request', 'Announcement']);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    // The operator approved a tab whose account has no session key for this page. The person names that account.
    const client = sha('other account');
    await page.run(`t.set('Account that pays for the tab', '${node.account}')`);
    await choose(make({ tab: 'approved tab' }));
    await says('This account does not pay for the tab the question names.', 'the wrong account');
    await page.run(`t.set('Account that pays for the tab', '${client}')`);
    await choose(make({ tab: 'approved tab' }));
    await page.wait("t.top().includes('Tab with 4 NACRE')", 'the review for the other account', 12);
    await shot('question-client');
    await page.run("t.click('Send for up to 0.00029667 NACRE')");
    await page.wait("t.asked.filter(([url]) => url === '/v1/serve/request').length === 2", 'the second question');
    assert.deepEqual([(await asked('serve/request')).budget.account, (await asked('serve/request')).budget.key_id], [client, 0]);
    await page.wait("!document.querySelector('dialog[open]')", 'the page again');
    await page.run("t.set('Account that pays for the tab', '')");
    // 14 blocks later nobody could report a wrong answer any more. That takes a tick of its own.
    for (let i = 0; i < 14; i += 1) node.tick();
    await choose(make());
    await says('tick the box to send it anyway', 'the missing protection');
    assert.equal(await page.run("[...document.querySelectorAll('input[name=open]')][0].checked"), false);
    await page.run("[...document.querySelectorAll('input[name=open]')][0].checked = true");
    await choose(make());
    await page.wait("t.top().includes('Not protected')", 'the open question', 12);
    assert.equal((await page.run("t.checked.at(-1)[1]")).unprotected, true);
    await shot('question-open');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async agent() {
    const { node, page, open, asked, shot, end } = await session({ scene: 'empty' });
    await open('contribute/train');
    const main = "document.querySelector('main').textContent";
    await page.wait("t.button('Review')", 'the form');
    // The node knows who asks, what is left and what a run may use.
    for (const part of ['Approved for operator', '7Requests left', '90 minDevice time left', 'Up to 5 s for each run']) assert.ok((await page.run(main)).includes(part), `shows ${part}: ${await page.run(main)}`);
    await page.run("t.set('Profile', '1')");
    assert.ok((await page.run(main)).includes('Up to 10 min for each run, 2 at a time, 4 processes on 2 cores, 2.1 GB memory, 268 MB disk.'), await page.run(main));
    // Blocks go by while the form is open. The start and the end of the budget are about the same block.
    await page.run("t.set('Can start within', '1')");
    node.leap(3);
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Start this run?')", 'the question');
    await shot('agent-review');
    assert.equal(await asked('work/agent-start'), null, 'nothing starts before the last button');
    await page.run("t.click('Start run')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Agent run started')", 'the start message');
    const { agent } = await asked('work/agent-start');
    assert.deepEqual([agent.profile, agent.budget.fee_cap, agent.budget.spend_cap, agent.budget.key_id, agent.signals], ['fixture', '0', '0', 0, 0]);
    assert.equal(agent.budget.account, createHash('sha256').update('work account').digest('hex'), 'the account the node names');
    assert.deepEqual([agent.source.at.height, agent.budget.expiry], [String(node.height()), String(node.height() + 1)], 'one block for both');
    await page.wait("document.querySelector('main').textContent.includes('Agent run of fixture')", 'the run');
    // After a restart it can only be stopped.
    node.pause();
    await page.wait("document.querySelector('main').textContent.includes('The node restarted during this run')", 'the paused run', 12);
    await shot('agent-paused');
    await page.run("t.click('Stop run', 'main')");
    await page.wait("t.top().includes('Stop this run?')", 'the question about the end');
    await page.run("t.click('Stop run', 'dialog[open] footer')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Run stopped')", 'the end');
    // Without an approval there is nothing to start.
    node.unapprove();
    await open('home');
    await open('contribute/train');
    await page.wait(`${main}.includes('No agent runs are set up')`, 'the missing approval');
    assert.equal(await page.run("Boolean(t.button('Review'))"), false);
    await end();
  },
  async stake() {
    const { page, open, shot, end } = await session();
    await open('contribute/mine');
    await page.run("t.click('Close this stake')");
    await page.wait("t.top().includes('nacre wallet mining-close')", 'the command');
    const line = await page.run("[...document.querySelectorAll('dialog[open] .command code')].at(-1).textContent");
    const [, submit, action] = /^nacre wallet mining-close --submit '(.*)' --action ([\w-]+)$/.exec(line);
    assert.equal(JSON.parse(submit).nonce, '0');
    assert.deepEqual([Buffer.from(action, 'base64url').length, Buffer.from(action, 'base64url')[0]], [33, 43]);
    await shot('stake-close');
    await page.run("document.querySelector('dialog[open]').close()");
    // What became of the work before, newest first.
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Built on')", 'the details of one try');
    await shot('work');
    await end();
  },
  async mine() {
    // The miner is the node itself, so starting it means restarting the node.
    const { node, page, open, shot, end } = await session({ scene: 'empty' });
    await open('contribute/mine');
    const lines = await page.run("[...document.querySelectorAll('main .command code')].map(item => item.textContent)");
    assert.deepEqual(JSON.parse(lines[0]), { version: 1, payout: node.account });
    assert.equal(lines[1], `nacre mining run --payout ${node.account}`);
    assert.equal(await page.run("document.querySelector('main').textContent.includes('Mining without the stake')"), false, 'a stopped miner has no stake problem');
    await shot('mine-setup');
    await end();
    // A miner between two blocks has no problem.
    const busy = await session();
    busy.node.between();
    await busy.open('contribute/mine');
    const now = await busy.page.run("document.querySelector('main .card').textContent");
    assert.ok(now.includes('Preparing the next block') && !now.includes('works on an old block'), now);
    await busy.end();
  },
  async waits() {
    // A miner that is on but holds its work never reads as off, and says why in plain words.
    const { mining } = JSON.parse(readFileSync(new URL('records.json', import.meta.url), 'utf8'));
    assert.deepEqual(Object.keys(WAITS), mining.waits, 'the fake node knows every reason');
    const { node, page, open, shot, end } = await session();
    const found = await page.run(`Promise.all([import('/state.js'), import('/format.js')]).then(([state, format]) => Object.fromEntries(${JSON.stringify([...mining.waits, ...mining.works])}.map(label =>
      [label, { ...state.miner({ active: false, warning: label }), says: state.minerSays(label), plain: format.words(label) }])))`);
    for (const [label, { state, says, plain }] of Object.entries(found)) {
      assert.equal(state, mining.waits.includes(label) ? 'waiting' : 'off', label);
      assert.notEqual(says, plain, `${label} has its own words`);
    }
    const states = where => page.run(pills(where));
    // Home reads the miner every 15 seconds. Coming from another screen it reads it at once.
    await open('wallet');
    for (const label of mining.waits) {
      const { problem, next, more: [href, text], plain } = found[label];
      node.wait(label);
      await open('home');
      await page.wait(`(${MINES})?.textContent.includes(${JSON.stringify(problem)})`, `${label} on Home`);
      assert.deepEqual(await states(MINES), ['Waiting'], label);
      assert.equal((await page.run(`(${MINES}).textContent`)).includes(plain), false, `${label} is not a bare label`);
      await page.run(`(${MINES}).scrollIntoView({ block: 'center' })`);
      await shot(`wait-${label}-home`);
      await open('contribute/mine');
      await page.wait(`(${MINER})?.textContent.includes(${JSON.stringify(problem)})`, `${label} on Mine`);
      const said = await page.run(`(${MINER}).textContent`);
      assert.ok(next && said.includes(next), `${label} has a next step: ${said}`);
      for (const part of ['Waiting to mine', 'Stop mining', 'Blocks won']) assert.ok(said.includes(part), `${label} shows ${part}: ${said}`);
      // No speed without work, and no steps to start what already runs.
      for (const part of ['Not mining', 'Start mining', 'Speed', plain]) assert.equal(said.includes(part), false, `${label} without ${part}: ${said}`);
      assert.deepEqual(await states(MINER), ['Waiting'], label);
      // The page learns from the next status that starting it helps.
      if (label === 'not-following') await page.wait(`t.button('Start following', ${MINER})`, 'the way out', 12);
      else assert.equal(await page.run(`t.button(${JSON.stringify(text)}, ${MINER}).getAttribute('href')`), href);
      await shot(`wait-${label}-mine`);
    }
    await end();
  },
  async waited() {
    // Following starts from the miner, and mining goes on without another click.
    const { node, page, open, asked, end } = await session({ waits: 'not-following' });
    await open('contribute/mine');
    await page.wait(`t.button('Start following', ${MINER})`, 'the start', 10);
    await page.run("t.click('Start following')");
    await page.wait("document.querySelector('.toast')?.textContent.includes('Following the network started')", 'the start of its job');
    assert.deepEqual(await asked('node/sync'), {});
    node.wait(null);
    await page.wait(`(${MINER}).querySelector('b.big').textContent === 'Mining'`, 'the miner going on', 10);
    assert.deepEqual(await page.run(pills(MINER)), ['Improvements backed by a stake']);
    await end();
    // Only a miner that does not run is off.
    const still = await session({ scene: 'empty' });
    await still.open('home');
    await still.page.wait(`(${MINES})?.textContent.includes('The miner is not running')`, 'a stopped miner');
    assert.deepEqual(await still.page.run(pills(MINES)), ['Off']);
    await still.end();
  },
  async overtime() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    await page.run("t.click('Pay over time')");
    await page.wait("t.top().includes('First payout at block')", 'the form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Total amount', '120'); t.set('First payout at block', '1'); t.click('Review')`);
    await page.wait("t.top().includes('has to be between the two blocks')", 'the wrong first payout');
    const [from, until] = await page.run("['From block', 'Until block'].map(name => { const label = [...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === name); return Number(document.getElementById(label.htmlFor).value); })");
    assert.equal(until - from, 4320, 'a month unless someone says otherwise');
    await page.run(`t.set('First payout at block', '${from + 144}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const text = await page.run('t.top()');
    // The record is 98 + 152 bytes at 1000 a byte.
    for (const part of ['120 NACRE', '0.0025 NACRE', '120.00250004 NACRE', 'First payout at', 'You can cancel later']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('overtime-review');
    assert.equal(await asked('wallet/stream-open'), null, 'nothing is sent before the last button');
    await page.run("t.click('Start paying 120 NACRE')");
    await page.wait("t.top().includes('it is listed under Payments over time')", 'where to find it');
    await shot('overtime-sent');
    const { action } = await asked('wallet/stream-open');
    const heights = [from, until, from + 144].map(height => { const out = Buffer.alloc(8); out.writeBigUInt64LE(BigInt(height)); return out.toString('hex'); }).join('');
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `10${'00'.repeat(32)}007841cb02${'00'.repeat(11)}${'ab'.repeat(32)}${heights}`);
    node.tick();
    await page.run("document.querySelector('dialog[open]').close(); t.click('Pay in installments')");
    await page.wait("t.top().includes('Number of payments')", 'the installments form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount each time', '2.5'); t.set('Number of payments', '12'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the second review');
    const second = await page.run('t.top()');
    for (const part of ['30 NACRE', '2.5 NACRE', 'Every 4,320 blocks, about 30 days', 'Last at']) assert.ok(second.includes(part), `review shows ${part}: ${second}`);
    await shot('installments-review');
    await page.run("t.click('Start paying 30 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/schedule-open')", 'the installments');
    await end();
  },
  async collect() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const named = text => createHash('sha256').update(text).digest('hex');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Payments over time')";
    const row = text => `[...${card}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${text}'))`;
    await open('wallet');
    // Someone pays this account: 3 of 12 payments are due, and 2 were collected. It pays someone else as well.
    await page.wait(row('You get'), 'the payments');
    for (const part of ['12 installments', '100 NACRE of 600 NACRE', '50 NACRE']) assert.ok((await page.run(`${row('You get')}.textContent`)).includes(part), `lists ${part}`);
    assert.ok((await page.run(`${row('You pay')}.textContent`)).includes('125 NACRE of 1,000 NACRE'));
    // Another asset counts in its own units.
    const units = `units of ${named('asset').slice(0, 6)}…${named('asset').slice(-4)}`;
    const other = await page.run(`${row(units)}.textContent`);
    for (const part of [`250 ${units} of 1,000 ${units}`, `151 ${units}`]) assert.ok(other.includes(part), `lists ${part}: ${other}`);
    assert.equal(other.includes('NACRE'), false, other);
    await page.run(`${card}.scrollIntoView()`);
    await shot('payments');
    await page.run(`${row('You get')}.querySelector('.btn').click()`);
    await page.wait("t.top().includes('Earned so far')", 'the payment');
    const text = await page.run('t.top()');
    for (const part of ['150 NACRE of 600 NACRE', '100 NACRE of 600 NACRE', '12 times, every 144 blocks', '0.0025 NACRE storage deposit on top']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    assert.equal(await page.run("Boolean(t.button('Cancel payment'))"), false, 'only the sender can cancel');
    await shot('payment-in');
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${named('salary tx')}', 0, 18))`);
    await page.run("t.click('Collect', 'dialog[open]')");
    await page.wait("t.top().includes('Collect a payment')", 'the collect form');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the review');
    assert.ok((await page.run('t.top()')).includes('At least 50 NACRE'));
    await shot('collect-review');
    await page.run("t.click('Collect', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/schedule-claim')", 'the claim');
    assert.equal(Buffer.from((await asked('wallet/schedule-claim')).action, 'base64url').toString('hex'), `14${made}`);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    // This account pays someone. The main key ends it, in the terminal. The history leads to the same payment.
    await page.run("[...document.querySelectorAll('tr')].find(row => row.textContent.includes('Put into a payment over time')).querySelector('.btn').click()");
    await page.wait("t.top().includes('Payment over time')", 'the payment from the history');
    assert.ok((await page.run('t.top()')).includes('125 NACRE of 1,000 NACRE'), 'with what was collected');
    await shot('payment-out');
    assert.equal(await page.run("Boolean(t.button('Collect', document.querySelector('dialog[open]')))"), false, 'only the recipient can collect');
    await page.run("t.click('Cancel payment')");
    await page.wait("t.top().includes('nacre wallet stream-cancel')", 'the command');
    const line = await page.run("[...document.querySelectorAll('dialog[open] .command code')].at(-1).textContent");
    const [, submit, action] = /^nacre wallet stream-cancel --submit '(.*)' --action ([\w-]+)$/.exec(line);
    const { budget, ...terms } = JSON.parse(submit);
    // The terminal refuses a budget below the highest fee, or one that ended.
    assert.equal(budget.fee_cap, String(BigInt(terms.unit_limit) * BigInt(terms.max_base_fee)));
    assert.ok(BigInt(budget.expiry) > BigInt(terms.valid_until));
    assert.deepEqual([Buffer.from(action, 'base64url').length, Buffer.from(action, 'base64url')[0]], [33, 18]);
    assert.ok((await page.run('t.top()')).includes('Comes back to you'));
    await shot('payment-cancel');
    assert.deepEqual(await page.run("t.asked.filter(([url]) => url.includes('cancel'))"), [], 'the page never asks the node for it');
    await page.run("document.querySelector('dialog[open]').close()");
    // Once it is over, it leaves the list, and its transaction says so.
    node.finish(await page.run(`import('/hash.js').then(all => all.objectId('${named('stream tx')}', 0, 6))`));
    node.tick();
    await page.wait(`!${row('You pay')}`, 'the shorter list', 12);
    await page.run(`import('/tx.js').then(tx => tx.openTx('${named('stream tx')}'))`);
    await page.wait("t.top().includes('It was paid out in full or cancelled')", 'the end of the payment');
    assert.equal(await page.run("Boolean(t.button('Cancel payment'))"), false);
    await page.run("document.querySelector('dialog[open]').close()");
    // A transaction that failed opened nothing.
    await page.run(`import('/tx.js').then(tx => tx.openTx('${named('failed tx')}'))`);
    await page.wait("t.top().includes('this payment does not exist')", 'the failed payment');
    assert.equal(await page.run("Boolean(t.button('Cancel payment'))"), false);
    await page.run("document.querySelector('dialog[open]').close()");
    // An account without an approval for this page has no such list.
    await page.run("document.querySelectorAll('.picker button')[1].click()");
    await page.wait(`${card}?.textContent.includes('This page has no approval for this account.')`, 'the other account');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404') && !text.includes('409')));
    await end();
  },
  async change() {
    // Stakes, names and assets with what the main key can do about each. Every change is one command.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('wallet');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Stakes, names and assets')";
    const row = text => `[...${card}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${text}'))`;
    await page.wait(row('coffee-bar'), 'the holdings');
    const offers = async text => page.run(`[...${row(text)}.querySelectorAll('.btn')].map(node => node.textContent)`);
    assert.deepEqual([await offers('25 NACRE'), await offers('5 NACREFor a provider'), await offers('2 NACRE'), await offers('coffee-bar'), await offers('old-shop'), await offers('Equal units'), await offers('Item 7')],
      [['Ask back'], [], ['Take back'], ['Renew', 'Point', 'Give away'], ['Renew'], ['Issue', 'Change issuer'], ['Destroy']]);
    await page.run(`${card}.scrollIntoView()`);
    await shot('holdings');
    const command = async name => {
      await page.wait(`t.top().includes('nacre ${name}')`, `the command for ${name}`);
      const line = await page.run("[...document.querySelectorAll('dialog[open] .command code')].at(-1).textContent");
      const [, submit, action] = new RegExp(`^nacre ${name} --submit '(.*)' --action ([\\w-]+)$`).exec(line);
      const terms = JSON.parse(submit);
      assert.deepEqual([terms.sender, terms.lane, terms.nonce, terms.sponsor, terms.payer_proof, terms.budget.key_id, terms.budget.account], [node.account, 0, '0', null, null, 0, node.account]);
      assert.equal(terms.budget.fee_cap, String(BigInt(terms.unit_limit) * BigInt(terms.max_base_fee)));
      const text = await page.run('t.top()');
      await page.run("document.querySelector('dialog[open]').close()");
      return { spend: terms.budget.spend_cap, action: Buffer.from(action, 'base64url'), text };
    };
    await page.run(`t.button('New', ${card}).click()`);
    await page.wait("t.top().includes('What to do')", 'the form');
    await page.run("t.set('What to do', 'wallet/name-register'); t.set('Name', 'Coffee'); t.click('Make the command')");
    await page.wait("t.top().includes('use 3 to 63 small letters')", 'the wrong name');
    await shot('change-form');
    await page.run("t.set('Name', 'tea'); t.set('Years', '2'); t.click('Make the command')");
    const name = await command('wallet name-register');
    // Two years of a three letter name cost 20 NACRE. The record is 171 bytes and the name.
    assert.equal(name.spend, String(2n * 1000000000n + 174n * 1000n));
    assert.equal(name.action.toString('hex'), `1c03${Buffer.from('tea').toString('hex')}02`);
    for (const part of ['20 NACRE', 'Burned, not returned', 'At most 0.00174 NACRE', 'Copy the command, then stop the node']) assert.ok(name.text.includes(part), `shows ${part}: ${name.text}`);
    // A row fills in what it is about, and that cannot be typed over.
    await page.run(`t.button('Point', ${row('coffee-bar')}).click()`);
    await page.wait("t.top().includes('Point a name to an account')", 'the form of the name');
    assert.equal(await page.run("[...document.querySelectorAll('dialog[open] input')].find(node => node.name === 'name').readOnly"), true);
    await page.run(`t.set('Name', 'old-shop'); t.set('Account', '${'ab'.repeat(32)}'); t.click('Make the command')`);
    await page.wait("t.top().includes('This form is only for the name you opened.')", 'the other name');
    await page.run("t.set('Name', 'coffee-bar'); t.click('Make the command')");
    const point = await command('wallet name-set-target');
    assert.deepEqual([point.spend, point.action.toString('hex')], ['0', `1f0a${Buffer.from('coffee-bar').toString('hex')}${'ab'.repeat(32)}`]);
    await page.run(`t.button('Ask back', ${row('25 NACRE')}).click()`);
    await page.wait("t.top().includes('Ask for a stake back')", 'the form of the stake');
    await page.run("t.click('Make the command')");
    assert.equal((await command('wallet unstake')).action[0], 26);
    // A new stake leaves the account, so the command has to allow it.
    await page.run(`t.button('New', ${card}).click()`);
    await page.wait("t.top().includes('What to do')", 'the form again');
    await page.run("t.set('Amount', '4'); t.click('Make the command')");
    assert.equal((await command('wallet stake')).spend, String(400000000 + 164000));
    // The page itself sends none of these.
    assert.deepEqual(await page.run("t.asked.concat(t.checked).filter(([url]) => /wallet\\/(name-|stake|unstake|asset-)/.test(url))"), []);
    // Closing sends everything that is left to another account.
    await page.run("t.click('Close account')");
    await page.wait("t.top().includes('Everything left goes to')", 'the last form');
    await page.run(`t.set('Everything left goes to', '${'cd'.repeat(32)}'); t.click('Make the command')`);
    const close = await command('wallet close-account');
    assert.deepEqual([close.spend, close.action.toString('hex')], ['128455120000', `08${'cd'.repeat(32)}`]);
    await end();
  },
  async keys() {
    // Adding and ending a session key, and what to do about a recovery.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('wallet');
    const line = () => page.run("[...document.querySelectorAll('dialog[open] .command code')].at(-1).textContent");
    const action = text => Buffer.from(/ --action ([\w-]+)$/.exec(text)[1], 'base64url');
    const close = () => page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    await page.run("t.click('Add a key')");
    await page.wait("t.top().includes('Can spend each day')", 'the form');
    // A passkey needs a second key next to it, so the chain would refuse it here.
    await page.run(`t.set('Public key', '${Buffer.concat([Buffer.from([2]), Buffer.alloc(33, 3)]).toString('base64url')}'); t.set('Can spend each day', '15'); t.click('Make the command')`);
    await page.wait("t.top().includes('A passkey cannot be a session key by itself.')", 'the passkey');
    assert.equal(await page.run("t.top().includes('nacre wallet session-key-add')"), false, 'no command');
    await shot('key-passkey');
    const key = Buffer.concat([Buffer.from([0]), Buffer.alloc(1984, 9)]);
    await page.run(`t.set('Public key', '${key.toString('base64url')}'); t.set('Can spend each day', '15'); t.set('Ends at block', '60000'); t.set('Can pay only', 'coffee-bar'); t.click('Make the command')`);
    await page.wait("t.top().includes('nacre wallet session-key-add')", 'the command');
    await shot('key-add');
    const read = await page.run(`import('/nbe.js').then(n => { const { key, ...rest } = n.decodeAction('wallet/session-key-add', '${action(await line()).toString('base64url')}'); return JSON.parse(JSON.stringify({ ...rest, key: key.length }, (_, value) => (typeof value === 'bigint' ? String(value) : value))); })`);
    const other = createHash('sha256').update('other account').digest('hex');
    // Lanes 2 and 5 are taken. Bounties are off unless someone asks for them.
    const may = [0, 1, 9, 10, 11, 12, 13, 16, 17, 19, 20, 36, 37, 39].reduce((all, tag) => all | (1n << BigInt(tag)), 0n);
    assert.deepEqual(read, { co: null, expiry: '60000', limits: [{ asset: '00'.repeat(32), limit: '1500000000' }], recipients: [other], actions: String(may), lane: 1, calls: null, key: 1985 });
    assert.equal(JSON.parse(/--submit '(.*)' --action/.exec(await line())[1]).budget.spend_cap, String((3633 + 1985 + 33) * 1000));
    await close();
    // Both keys have a number, because the list has no gap.
    assert.deepEqual(await page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Session keys').textContent.match(/ession key \\d/g)"), ['ession key 0', 'ession key 1']);
    await page.run("[...[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Session keys').querySelectorAll('button')].filter(node => node.textContent === 'End')[1].click()");
    await page.wait("t.top().includes('nacre wallet session-key-revoke')", 'the command that ends it');
    assert.equal(action(await line()).toString('hex'), `04${node.account}01000000`);
    await close();
    // Someone started a recovery.
    node.recover();
    node.tick();
    await page.wait("t.button('Cancel the recovery')", 'the recovery', 12);
    await shot('recovery');
    await page.run("t.click('Cancel the recovery')");
    await page.wait("t.top().includes('nacre wallet recovery-cancel')", 'the way to cancel it');
    assert.equal(action(await line()).toString('hex'), '06');
    await close();
    // Its time has come. The old main key can be lost, so another account signs and pays.
    await page.run("t.click('Finish it')");
    await page.wait("t.top().includes('Address of that account')", 'the choice of the account that pays');
    assert.deepEqual(await page.run("[...document.querySelectorAll('dialog[open] select option')].map(node => node.textContent)"), ['Another account', 'This account, with its old main key'], 'a watched account has no key here');
    const payer = createHash('sha256').update('other account').digest('hex');
    await page.run(`t.set('Address of that account', '${payer}'); t.click('Make the command')`);
    await page.wait("t.top().includes('nacre wallet recovery-finish')", 'the command');
    const finished = async () => { const text = await line(); const { sender, nonce, budget } = JSON.parse(/--submit '(.*)' --action/.exec(text)[1]); return [sender, budget.account, nonce, action(text).toString('hex')]; };
    assert.deepEqual(await finished(), [payer, payer, '0', `07${node.account}`], 'the other account pays, and the action names the one that recovers');
    const both = await page.run(`import('/format.js').then(f => ['${node.account}', '${payer}'].map(id => f.address(id, 4)))`);
    for (const part of ['Signed and paid by', ...both]) assert.ok((await page.run('t.top()')).includes(part), `the review shows ${part}`);
    await shot('recovery-finish');
    await close();
    // An account of this computer is offered first.
    node.both();
    await page.run("t.click('Finish it')");
    await page.wait("t.top().includes('Cold storage')", 'the own account');
    await shot('recovery-payer');
    await page.run("t.click('Make the command')");
    await page.wait("t.top().includes('nacre wallet recovery-finish')", 'the command of the own account');
    assert.deepEqual(await finished(), [payer, payer, '0', `07${node.account}`]);
    await close();
    await page.run(`t.click('Finish it')`);
    await page.wait("t.top().includes('Cold storage')", 'the form again');
    await page.run(`t.set('Signed and paid by', '${node.account}'); t.click('Make the command')`);
    await page.wait("t.top().includes('nacre wallet recovery-finish')", 'the command with the old key');
    assert.equal((await finished())[0], node.account);
    assert.equal((await page.run('t.top()')).includes('Signed and paid by'), false);
    await close();
    await page.run("t.click('Recover it')");
    await page.wait("t.top().includes('nacre wallet recovery-start')", 'the command with a rule to fill in');
    assert.match(await line(), /^nacre wallet recovery-start --submit '\{.*\}' --action ACTION$/);
    await end();
  },
  async twins() {
    // Two keys with the same lane, actions and end. Only the second is approved, and the list has gaps.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    node.twin();
    await open('wallet');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Session keys')";
    await page.wait(`${card}?.textContent.includes('Session key 0')`, 'the keys');
    const text = await page.run(`${card}.textContent`);
    // The approved key pays anyone, 200 a day. The other one pays one account, 70 a day, and has to show up as itself.
    for (const part of ['12.5 of 200', 'Can pay anyone', '0 of 70']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    assert.equal(text.match(/12\.5 of 200/g).length, 1, 'the approved key shows up once');
    assert.equal(text.match(/Another session key/g).length, 2, 'the others have no known number');
    await page.run(`${card}.scrollIntoView()`);
    await shot('twins');
    await end();
  },
  async price() {
    // Storage got dearer after the session key was made. The key still names the old price.
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    node.price(3000);
    await open('wallet');
    await page.run("t.click('Lock until a block')");
    await page.wait("t.top().includes('Unlock at block')", 'the form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '3'); t.set('Unlock at block', '60000'); t.click('Review')`);
    await page.wait("t.top().includes('Unlocks at')", 'the review');
    assert.ok((await page.run('t.top()')).includes('0.00657 NACRE'), '219 bytes at 3000');
    await shot('price');
    // A block arrives and the price goes up again. This review is about the old block, the next one is not.
    node.price(5000);
    node.tick();
    await page.run("t.click('Lock 3 NACRE')");
    await page.wait("t.top().includes('A new block arrived. Nothing was sent.') && t.top().includes('review again')", 'the end of the review');
    assert.equal(await asked('wallet/time-lock'), null, 'the old review sends nothing');
    await page.run("t.click('Close', 'dialog.review'); t.click('Review')");
    await page.wait("t.top().includes('0.01095 NACRE')", 'the new price');
    await page.run("t.click('Lock 3 NACRE')");
    await page.wait("t.asked.filter(([url]) => url === '/v1/wallet/time-lock').length === 1 && t.top().includes('Everyone else in it needs')", 'the lock');
    assert.equal((await asked('wallet/time-lock')).submit.budget.spend_cap, String(1250000000 + 300000000 + 219 * 5000));
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async halting() {
    // The chain stops while a payment is reviewed. The dialog stays readable, and nothing can be sent from it.
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet');
    const review = async () => {
      await page.run("t.click('Send', 'main')");
      await page.wait("t.top().includes('spendable')", 'the form');
      await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '1'); t.click('Review')`);
      await page.wait("t.top().includes('Highest fees')", 'the review');
    };
    await review();
    // The page has not heard of it yet. It asks the node once more before the approval goes out.
    node.halt('superior-history');
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('The node has stopped following the chain.')", 'the stop in the dialog');
    assert.equal(await asked('wallet/send'), null, 'no approval goes out');
    assert.deepEqual(await page.run("[...document.querySelectorAll('dialog[open] [data-chain]')].map(node => node.disabled)"), await page.run("[...document.querySelectorAll('dialog[open] [data-chain]')].map(() => true)"));
    await shot('halt-review');
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    // The node does not say how it is, so nobody knows whether the chain goes on. Nothing goes out either.
    node.halt(null);
    await page.wait("t.button('Send', document.querySelector('main'))?.disabled === false", 'the chain to go on', 12);
    await review();
    node.fail('node/status', 'unavailable');
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('Nothing was sent. Close this and review again.')", 'the missing answer');
    assert.equal(await asked('wallet/send'), null, 'no approval without a fresh status');
    assert.equal(await page.run("Boolean(t.button('Send 1 NACRE'))"), false, 'this review is over');
    await shot('status-missing');
    // The poll takes the same failure without a word and goes on.
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close()); window.toasts = document.querySelectorAll('.toast').length");
    await page.run("import('/app.js').then(() => new Promise(resolve => setTimeout(resolve, 5500)))");
    assert.equal(await page.run("document.querySelectorAll('.toast').length > window.toasts"), false);
    node.fail('node/status', null);
    // The chain stops again while the review is only read.
    await page.wait("t.button('Send', document.querySelector('main'))?.disabled === false", 'the chain to go on', 12);
    await review();
    node.halt('superior-history');
    await page.wait("t.top().includes('Nothing more can be sent from here.')", 'the stop from the poll', 12);
    assert.equal(await page.run("t.button('Send 1 NACRE').disabled"), true);
    assert.equal(await page.run("document.querySelectorAll('dialog.halted').length"), 2, 'the review and the form behind it');
    // What was reviewed is out of date by the time it goes on, so the dialogs go.
    node.halt(null);
    await page.wait("!document.querySelector('dialog[open]')", 'the page', 12);
    assert.equal(await asked('wallet/send'), null);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async endpoint() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('model/chat');
    const main = "document.querySelector('main').textContent";
    await page.wait(`${main}.includes('nacre node start --openai-port')`, 'instructions for enabling the chat listener');
    node.openai();
    node.tick();
    await page.wait(`${main}.includes('http://127.0.0.1:8712/v1') && ${main}.includes('nacre chat key')`, 'the address', 12);
    await shot('chat');
    await end();
  },
  async exam() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('contribute/exams');
    await page.run("t.click('Show posted questions')");
    await page.wait("t.top().includes('Added to pool')", 'the list');
    const { source, draw_height: draw } = await asked('exam/view');
    assert.equal(source.at.block_id, (await asked('exam/plan-view')).source.at.block_id, 'the list belongs to the plan on screen');
    const go = height => page.run(`document.getElementById('exam-at').value = '${height}'; document.getElementById('exam-at').form.requestSubmit()`);
    await page.run("document.querySelector('dialog[open]').close()");
    const start = Number(draw) - 4;
    await go(start - 1);
    await page.wait(`document.querySelector('main').textContent.includes('Trial from block ${(start - 1).toLocaleString('en-US')}')`, 'an older trial');
    await page.wait("[...document.querySelectorAll('main .pill')].some(node => node.textContent === 'Finished')", 'how it ended');
    await page.run("t.click('Show posted questions')");
    await page.wait("t.top().includes('Post 1') || t.top().includes('This trial used the task pool only')", 'its list');
    await shot('exam-list');
    await page.run("document.querySelector('dialog[open]').close()");
    await go(99999);
    await page.wait("document.querySelector('main').textContent.includes('No trial started at this block')", 'the missing trial');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async vote() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('settings/upgrades');
    const box = name => `document.getElementById([...document.querySelectorAll('main label')].find(node => node.textContent === '${name}').htmlFor)`;
    assert.equal(await page.run(`${box('Longer context for graded tests')}.checked`), true);
    await page.run(`${box('Cheaper storage for names')}.click(); t.click('Save vote')`);
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Vote saved')", 'the saved vote');
    const { signals, at } = await asked('upgrade/set-signals');
    assert.equal(signals, 0b100100);
    assert.deepEqual(at, (await asked('upgrade/proposals')).source.at, 'the vote names the block its list came from');
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Last window')", 'the details');
    await shot('proposal');
    await page.run("document.querySelector('dialog[open]').close()");
    // One proposal leaves the list. The vote is refused, and the page says how it ended.
    node.endVote();
    await page.run(`${box('Cheaper storage for names')}.click(); t.click('Save vote')`);
    await page.wait("[...document.querySelectorAll('.toast.bad')].some(node => node.textContent.includes('The proposals changed'))", 'the refusal');
    await open('home');
    await open('settings/upgrades');
    assert.ok(await page.run("[...document.querySelectorAll('.vote')].some(node => node.textContent.includes('Cheaper storage for names') && node.textContent.includes('Ended without a decision'))"));
    assert.equal(await page.run("[...document.querySelectorAll('main label')].some(node => node.textContent === 'Cheaper storage for names')"), false);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async records() {
    // The samples come from the node's own encoders. A Rust test keeps them so.
    const samples = readFileSync(new URL('records.json', import.meta.url), 'utf8');
    const { page, end } = await session();
    const wrong = await page.run(`Promise.all([import('/nbe.js'), import('/hash.js'), import('/money.js'), import('/state.js')]).then(async ([n, hash, { RECORD }, state]) => {
      const all = ${samples};
      const plain = value => JSON.stringify(value, (_, item) => (typeof item === 'bigint' ? String(item) : item instanceof Uint8Array ? n.base64(item) : item));
      const sorted = value => (Array.isArray(value) ? value.map(sorted) : value && typeof value === 'object' ? Object.fromEntries(Object.keys(value).sort().map(key => [key, sorted(value[key])])) : value);
      const bad = [];
      const same = (what, got, want) => { const [a, b] = [got, want].map(value => JSON.stringify(sorted(JSON.parse(plain(value) ?? 'null')))); if (a !== b) bad.push(what + ': ' + a.slice(0, 300) + ' is not ' + b.slice(0, 300)); };
      const { actions, total, ...signed } = n.signedTx(all.signed.bytes) ?? { actions: [] };
      same('signed', { ...signed, total }, all.signed.fields);
      same('count', actions.length, all.actions.length);
      all.actions.forEach(({ operation, bytes, fields }, i) => {
        same('list ' + operation, actions[i], { operation, ...fields });
        const values = n.decodeAction(operation, bytes);
        same('read ' + operation, values, fields);
        same('write ' + operation, n.encodeAction(operation, values), bytes);
      });
      all.authority.forEach(({ operation, bytes, fields }) => {
        const values = n.decodeAction(operation, bytes);
        same('read ' + operation, values, fields);
        same('write ' + operation, n.encodeAction(operation, values), bytes);
      });
      all.signed.objects.forEach(([index, space, id]) => same('object ' + space, hash.objectId(all.signed.id, index, space), id));
      const quoted = n.unbase64(all.records.offer.bytes);
      same('offer ID', hash.quoteId(quoted.subarray(0, n.offer(quoted).core)), all.quote);
      for (const [name, { bytes, fields }] of Object.entries(all.records)) same(name, n[name](bytes), fields);
      same('sizes', RECORD, all.sizes);
      const secret = n.unbase64(all.secret.plain);
      const test = n.bountyTest(new TextEncoder().encode(JSON.stringify(all.test.texts)));
      same('bounty test', [n.base64(test.bytes), test.texts, test.tokens], [all.test.bytes, 2, 329]);
      same('bounty test again', n.base64(n.bountyTest(n.unbase64(all.test.bytes)).bytes), all.test.bytes);
      // The first scored place is part of the hash, so a file with another one is refused and not corrected.
      let refused = '';
      try { n.bountyTest(n.unbase64(all.early)); } catch (error) { refused = error.message; }
      same('early test', refused, 'The network would refuse this file. Each text has to be scored from the 128th token before its end.');
      same('bounty test hash', hash.testHash(test.bytes), all.test.hash);
      const { known, shown, yours, ...rules } = all.warnings;
      const split = 'Selected split ' + 'ab'.repeat(32) + '.';
      for (const [name, warning] of Object.entries(rules)) {
        const found = state.upgrade({ warning: known[1] + ' ' + warning + ' ' + split });
        same('upgrade ' + name, [found?.state, found?.at, found?.text], [name, '10081', warning]);
        if (name === 'stopped') same('its ID', [found.id, found.missing], ['c3'.repeat(32), '7:BaseMax, 6:TrialBlocks']);
        if (name === 'lacking') same('what it lacks', found.missing, '7:BaseMax, 6:TrialBlocks');
        same('no other warning beside ' + name, state.warnings(warning + ' ' + split), []);
        // One sentence the page knows never hides another one that it does not.
        same('the rest beside ' + name, state.warnings([known[1], 'Something new. In two parts.', warning, split, shown[0]].join(' ')).map(({ title }) => title), [state.warnings(known[1])[0].title, 'Something new. In two parts.']);
      }
      same('all at once', state.warnings([...known, rules.lacking, split, yours, ...shown].join(' ')).length, known.length + 1);
      const [mine] = state.warnings(yours);
      same('own work', [mine.title, mine.next], ['7 of your filings are not settled', 'Edit 1a2b3c4d: not sent yet, lands by block 27. Exam post 2b3c4d5e: sent, not on the chain yet, drawn at block 31. Edit 3c4d5e6f: on the chain, lands by block 44. Edit 4d5e6f70: cancelled, its place is still taken. Exam post 5e6f7081: review it, the chain switched. And 2 more. Do not send them again. The node can be stopped once they are settled.']);
      same('split', state.chosenSplit({ warning: known[2] + ' ' + split }), 'ab'.repeat(32));
      for (const text of known) if (state.warnings(text).some(({ title }) => title === text) || state.warnings(text).length !== 1) bad.push('not explained: ' + text);
      for (const text of shown) same('shown elsewhere', state.warnings(text), []);
      same('own hash', await hash.lockHash(secret, true), all.secret.own);
      same('other hash', await hash.lockHash(secret, false), all.secret.sha);
      return bad;
    })`);
    assert.deepEqual(wrong, []);
    await end();
  },
  async compare() {
    const { page, open, shot, end } = await session();
    await open('model/versions');
    await page.run("t.click('Compare')");
    await page.wait("t.top().includes('Ticks gained')", 'the comparison');
    await new Promise(resolve => setTimeout(resolve, 300));
    await shot('compare');
    await page.run("document.querySelector('dialog[open]').close()");
    await open('model/copy');
    await page.run("t.set('Folder name', 'nacre-model'); t.click('Show size first')");
    await page.wait("document.querySelector('main').textContent.includes('Memory for the weights')", 'the sizes');
    await shot('export-size');
    await end();
  },
  async block() {
    const { page, open, shot, end } = await session();
    await open('network');
    await page.run("t.set('From block', '100'); document.querySelector('.jump').requestSubmit()");
    await page.wait("[...document.querySelectorAll('td')].some(node => node.textContent === '100')", 'the older blocks');
    await page.run("[...document.querySelectorAll('td button')].find(node => node.textContent === 'Open').click()");
    await page.wait("t.top().includes('A condition was not met')", 'the block with its transactions');
    await shot('block');
    await end();
  },
  async branch() {
    // The newest block is replaced by a longer branch. The page must not keep the old one under its height.
    const { node, page, open, asked, end } = await session();
    await open('network');
    const sha = text => createHash('sha256').update(text).digest('hex');
    const cell = height => `[...document.querySelectorAll('tr')].find(row => row.firstElementChild?.textContent === '${height.toLocaleString('en-US')}')`;
    const top = node.height();
    await page.wait(cell(top), 'the newest block');
    const producer = await page.run(`import('/format.js').then(f => f.address('${sha('branch producer')}', 4).slice(0, 12))`);
    assert.equal(await page.run(`${cell(top)}.textContent.includes('${producer}')`), false);
    const replaced = node.switchBranch();
    await page.wait(cell(replaced + 1), 'the other branch');
    await page.wait(`${cell(replaced)}?.textContent.includes('${producer}')`, 'the replaced block from the other branch');
    await page.run(`[...${cell(replaced)}.querySelectorAll('button')].find(node => node.textContent === 'Open').click()`);
    await page.wait("t.top().includes('A condition was not met')", 'the block with its transactions');
    const { source } = await asked('chain/receipts');
    assert.equal(source.at?.block_id, sha(`block ${replaced} b`), 'the transactions are of the block that was opened');
    await end();
  },
  async operation() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('settings/operations');
    await page.run("t.set('Find an operation', 'chain/trials')");
    await page.run("t.click('Run')");
    await page.run("t.set('Limit', '2'); t.click('Run', 'dialog[open] form')");
    await page.wait("t.top().includes('2 rows, first page')", 'the result');
    assert.deepEqual(await asked('chain/trials'), { source: { head: true }, limit: 2 });
    await shot('operation');
    await end();
  },
  async doors() {
    const node = await fake();
    const page = await chrome.page();
    const link = node.link();
    await page.go(node.origin);
    await page.wait("document.querySelector('.gate')?.textContent.includes('nacre dashboard')", 'the sign-in screen');
    await page.shot(join(out, 'flow-signed-out.png'), false);
    await page.go('about:blank');
    await page.go(link);
    await page.wait("document.querySelector('.shell')", 'the dashboard');
    assert.equal(await page.run('location.href'), `${node.origin}/#/home`);
    assert.equal(await page.run('document.cookie'), '', 'the page cannot read the cookie');
    await page.run("sessionStorage.clear()");
    await page.go('about:blank');
    await page.go(link);
    await page.wait("document.querySelector('.gate')?.textContent.includes('already used')", 'the used link message');
    await page.shot(join(out, 'flow-used-link.png'), false);
    // The refused exchange is the one expected network error.
    problems.push(...page.problems.filter(text => !text.includes('401')));
    await page.close();
    node.close();
  },
  async signout() {
    const { page, open, end } = await session();
    await open('settings');
    await page.run("t.click('Sign out')");
    await page.wait("document.querySelector('.gate')?.textContent.includes('Open the dashboard from your computer')", 'the sign-in screen');
    assert.equal(await page.run("sessionStorage.getItem('nacre-session')"), null);
    await end();
  },
  async fresh() {
    // An address that never received anything has a balance of zero and can be paid.
    const { page, open, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Watch an account')");
    await page.wait("t.top().includes('Watch account')", 'the watch form');
    const address = await page.run("import('/format.js').then(f => f.address('cd'.repeat(32), 4))");
    await page.run(`t.set('Address', '${address}'); t.set('Name', 'New address'); t.click('Watch account')`);
    await page.wait("document.querySelector('.sum')?.textContent === '0 NACRE' && t.button('Receive') !== undefined", 'the balance of zero');
    assert.ok(await page.run("t.button('Request payment') !== undefined"));
    await shot('fresh');
    await end();
  },
  async keyboard() {
    const { page, open, shot, end } = await session();
    await open('home');
    for (let i = 0; i < 4; i += 1) await page.on('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
    assert.equal(await page.run("getComputedStyle(document.activeElement).outlineStyle"), 'solid', 'focus is visible');
    await shot('keyboard');
    await end();
  },
  async reviewShowsExactEffect() {
    // A request of an agent: who asks, what leaves, to whom, the limits and the end, all from the review of the node.
    const { node, page, open, asked, shot, end } = await session();
    const { safety } = node;
    const NACRE = '00'.repeat(32);
    const [payee, provider] = ['ab'.repeat(32), 'cd'.repeat(32)];
    const address = account => page.run(`import('/format.js').then(f => f.address('${account}', 4))`);
    safety.forget();
    const coin = 100000000n;
    safety.ask('batch', 'wallet/actions', 'sign or queue a session transaction', { amount: 12n * coin, hosted: true, checked: { hosted: true, ...safety.caps(200n * coin),
      effect_details: safety.transaction([{ recipient: payee, asset: NACRE, amount: String(7n * coin) }], [{ tag: 36, arguments_digest: NACRE, provider, deposit: String(5n * coin) }], { tip: '100000' }) } });
    await page.wait("document.querySelector('aside nav a[data-screen=approvals] em').textContent === '1' && !document.querySelector('aside nav a[data-screen=approvals] em').hidden", 'the number in the menu', 12);
    await open('approvals');
    await page.wait("t.button('Review', document.querySelector('main'))", 'the request');
    await shot('approvals');
    await page.run("t.click('Review', 'main')");
    await page.wait("t.top().includes('Approve this request?')", 'the review');
    const text = await page.run('t.top()');
    for (const part of ['12 NACRE', 'An agent from AgentHub, signed in as research-agent', 'Several payments at once', 'wallet/actions', 'Signs a payment and sends it', '7 NACRE', await address(payee), 'Open a tab', '5 NACRE', await address(provider), await address(node.account),
      'Highest fees0.00100004 NACRE', 'Most that can leave12.00100004 NACRE', '200 NACRE spending, 0.5 NACRE fees', '40 requests', 'Network 4, fork 0', 'Can land untilBlock 51,270', 'Only this exact request is approved']) assert.ok(text.includes(part), `the review shows ${part}: ${text}`);
    assert.match(text, /Ends in 1:\d\d/, 'the end of the review');
    assert.equal(await asked('approval/approve'), null, 'nothing is approved by looking');
    await shot('approve');
    await page.run("t.click('Approve once')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Approved once')", 'the approval');
    assert.deepEqual([safety.state.approvals.length, Object.keys(await asked('approval/approve')).sort().join()], [1, 'id,terms'], 'one approval, bound to the terms');
    // The node's one reference goes to whoever asked, with where to put it.
    await page.wait("t.top().includes('Give this reference to whoever asked') && /^[0-9a-f]{64}$/.test(document.querySelector('dialog[open] code.reference').textContent)", 'the reference');
    assert.ok((await page.run('t.top()')).includes('as nacre/decision in the request metadata'), 'where the agent puts it');
    await shot('approved-reference');
    await page.run("t.click('Close', 'dialog[open]')");
    await page.wait("document.querySelector('main').textContent.includes('Approved, not used yet')", 'the new state', 12);
    // What the node cannot say is said, and no total is made up.
    safety.ask('unclear', 'wallet/actions', 'sign or queue a session transaction', { checked: { effect_details: safety.transaction([], [{ tag: 19, arguments_digest: NACRE, principal: { recipient: payee, asset: NACRE, amount: '100' } }, { tag: 22, arguments_digest: NACRE }]) } });
    await page.wait("t.button('Review', document.querySelector('main'))", 'the second request', 12);
    await page.run("t.click('Review', 'main')");
    await page.wait("t.top().includes('Approve this request?')", 'the second review');
    for (const part of ['The node cannot say everything this does', 'each time', 'The node gives no amount', 'Most that can leaveNot known']) assert.ok((await page.run('t.top()')).includes(part), `an unclear request shows ${part}`);
    await shot('approve-unclear');
    // An explicit no reaches the node, and only for this request.
    await page.run("t.click('Deny', 'dialog.review')");
    await page.wait("document.querySelector('main').textContent.includes('You denied it.')", 'the denial', 12);
    assert.deepEqual([safety.state.approvals.length, safety.state.denials.length], [1, 1]);
    // The same review stands before what this page asks for itself, with the exact request.
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('spendable')", 'the send form');
    await page.run(`t.set('To', '${payee}'); t.set('Amount', '1'); t.set('Note', 'Rent'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review of the payment');
    await page.run("document.querySelector('dialog.review details').open = true");
    const own = await page.run('t.top()');
    for (const part of [await address(payee), 'Exact request', 'wallet/send', '"spend_cap"', '"valid_until"', '(hidden here)']) assert.ok(own.includes(part), `the own review shows ${part}: ${own}`);
    await shot('review-exact');
    await end();
  },
  async consoleOnlyRequest() {
    // A request that needs a role the page's own grant lacks is listed, and only the host console can approve it.
    const { node, page, open, asked, shot, end } = await session();
    const { safety } = node;
    safety.forget();
    safety.ask('commit', 'work/commit', 'filing', { role: 'T', console: true });
    await open('approvals');
    const main = "document.querySelector('main').textContent";
    await page.wait(`${main}.includes('Approve it on the host console.')`, 'the note');
    assert.equal(await page.run("Boolean(t.button('Review', document.querySelector('main')))"), false, 'the page offers no approval');
    await shot('approvals-console');
    // Denying stays possible. It is a decision too, so it takes the node's two steps.
    await page.run("t.click('Deny', 'main')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Denied. Nothing was sent.')", 'the denial');
    assert.deepEqual([safety.state.denials.length, await asked('approval/approve')], [1, null]);
    assert.deepEqual(await page.run("[t.checked, t.asked].map(list => list.filter(([url]) => url === '/v1/approval/deny').length)"), [1, 1], 'checked first, then sent once');
    await end();
  },
  async cancelOrStaleHeadSendsNothing() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet');
    const sent = () => page.run("t.asked.filter(([url]) => url === '/v1/wallet/send').length");
    const closed = () => page.wait("!document.querySelector('dialog.review')", 'the end of the dialog');
    const review = async () => {
      await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
      await page.wait("!document.querySelector('dialog[open]') && t.button('Send', document.querySelector('main'))", 'the wallet');
      await page.run("t.click('Send', 'main')");
      await page.wait("t.top().includes('spendable')", 'the form');
      await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '1'); t.click('Review')`);
      await page.wait("t.top().includes('Highest fees')", 'the review');
    };
    // Once it is over there is nothing left to approve or deny, only a way out.
    const over = "t.top().includes('Nothing was sent. Close this and review again.') && !t.button('Send 1 NACRE') && !t.button('Deny') && Boolean(t.button('Close'))";
    // Denied, and closed with the keyboard.
    await review();
    await page.run("t.click('Deny', 'dialog.review')");
    await closed();
    assert.equal(await sent(), 0, 'a denied review sends nothing');
    await review();
    await page.run("[...document.querySelectorAll('dialog.review')].at(-1).close()");
    await closed();
    assert.equal(await sent(), 0, 'a closed review sends nothing');
    // Denied while the approval already waits for the fresh status of the node.
    await review();
    await page.run("t.hold('node/status'); t.click('Send 1 NACRE')");
    await page.wait("t.held.get('/v1/node/status').waiting > 0", 'the question to the node');
    await page.run("t.click('Deny', 'dialog.review')");
    await closed();
    await page.run("t.free('node/status')");
    await new Promise(resolve => setTimeout(resolve, 600));
    assert.equal(await sent(), 0, 'a denial wins over an approval that is not out yet');
    // A block this page has not heard of. It finds out before the approval goes out.
    await review();
    node.tick();
    await page.run("t.click('Send 1 NACRE')");
    await page.wait(`t.top().includes('A new block arrived.') && ${over}`, 'the new block');
    assert.equal(await sent(), 0, 'a review of an older block sends nothing');
    await shot('review-stale');
    // A block that arrives while someone reads takes the button away by itself.
    await review();
    node.tick();
    await page.wait(`t.top().includes('A new block arrived.') && ${over}`, 'the end without a click', 12);
    // Another branch at the same height counts as another block.
    await review();
    node.switchBranch();
    await page.run("t.click('Send 1 NACRE')");
    await page.wait(`t.top().includes('A new block arrived.') && ${over}`, 'the other branch');
    // Two minutes later nobody can approve it any more.
    await review();
    await page.run("{ const real = Date.now.bind(Date); window.late = 120001; Date.now = () => real() + window.late; }");
    await page.wait(`t.top().includes('The time for this review is over.') && ${over}`, 'the end of the time');
    await page.run('window.late = 0');
    assert.equal(await sent(), 0);
    // A lost answer is never sent again by the page.
    await review();
    await page.run("{ const real = window.fetch; window.fetch = async (url, options) => { const reply = await real(url, options); if (String(url).endsWith('wallet/send') && options.headers['X-Nacre-Consent']) throw new Error('gone'); return reply; }; }");
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('It may have gone out all the same.') && !t.button('Deny') && Boolean(t.button('Close'))", 'the lost answer');
    await new Promise(resolve => setTimeout(resolve, 1500));
    assert.equal(await sent(), 1, 'one try and no other');
    // The page remembers how each review ended.
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    // An agent's request goes the same way: a new block ends it, and nothing is approved.
    const { safety } = node;
    safety.forget();
    safety.ask('late', 'model/update', 'local change', { args: { to: { height: '51000' } } });
    await open('approvals');
    const main = "document.querySelector('main').textContent";
    for (const part of ['Denied', 'Closed, nothing sent', 'New block, nothing sent', 'Ran out, nothing sent', 'Not known whether it went out', 'Send']) assert.ok((await page.run(main)).includes(part), `the list shows ${part}`);
    await shot('reviews');
    await page.run("t.click('Review', 'main')");
    await page.wait("t.top().includes('To height51,000')", 'the request');
    node.tick();
    await page.run("t.click('Approve once')");
    await page.wait("t.top().includes('A new block arrived. Nothing was sent. Whoever asked has to ask again.')", 'the outdated request');
    assert.deepEqual([await asked('approval/approve'), safety.state.approvals.length], [null, 0]);
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    await page.wait(`${main}.includes('A new block arrived first.') && !t.button('Review', document.querySelector('main'))`, 'the list without it', 12);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async showPendingAndVestedSeparately() {
    const { page, open, shot, end } = await session();
    await open('wallet');
    const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === '${title}')`;
    await page.wait(`${card('Edit rewards')}?.textContent.includes('In review')`, 'the edit rewards');
    const key = name => page.run(`[...${card('Edit rewards')}.querySelectorAll('.key')].find(node => node.firstChild.nextSibling.textContent === '${name}').querySelector('b').textContent`);
    // 1.8 and 2.12 are new. 2.4 landed 7,600 blocks ago: a quarter and one sixth of the rest are paid. 1.6 and a repair of 0.02 had their quarter.
    // 2 is paid out, and 1.98000001 was cancelled before its first part.
    assert.deepEqual([await key('In review'), await key('Vesting'), await key('Paid'), await key('Cancelled')], ['3.92 NACRE', '2.715 NACRE', '3.305 NACRE', '1.98000001 NACRE']);
    const rewards = await page.run(`${card('Edit rewards')}.textContent`);
    for (const part of ['0.53 NACRENext unlockBlock 53,155, about ', '1.98000001 NACRE cancelled. A fault in this edit was proven.', 'Everything is paid out.', 'Repair payment']) assert.ok(rewards.includes(part), `shows ${part}: ${rewards}`);
    await page.run(`${card('Edit rewards')}.scrollIntoView()`);
    await shot('rewards');
    // Mining pay has a card of its own, and no sum has both.
    const mining = await page.run(`${card('Mining pay')}.textContent`);
    assert.ok(mining.includes('Producer share') && !mining.includes('Author reward') && !rewards.includes('Producer share'), mining);
    // The parts of one reward add up to it, with their blocks and days.
    const details = async text => { await page.run(`t.button('Details', [...${card('Edit rewards')}.querySelectorAll('.line')].find(node => node.textContent.includes('${text}'))).click()`); await page.wait("t.top().includes('Whole reward')", 'the parts'); };
    await details('2.4 NACRE');
    const rows = await page.run("[...document.querySelectorAll('dialog[open] tbody tr')].map(row => [...row.cells].map(cell => cell.textContent))");
    assert.deepEqual(rows.map(([, block, , units, state]) => [block, units, state]), [
      ['45,651', '0.6 NACRE', 'Paid'], ['50,034', '0.3 NACRE', 'Paid'], ['54,417', '0.3 NACRE', 'Next'], ['58,800', '0.3 NACRE', 'Later'], ['63,183', '0.3 NACRE', 'Later'], ['67,566', '0.3 NACRE', 'Later'], ['71,949', '0.3 NACRE', 'Later']]);
    await shot('reward-parts');
    await page.run("document.querySelector('dialog[open]').close()");
    await details('cancelled');
    const gone = await page.run('t.top()');
    for (const part of ['1.98000001 NACRE cancelled', 'A fault in this edit was proven', 'Taken. A fault in this edit was proven']) assert.ok(gone.includes(part), `the cancelled one shows ${part}: ${gone}`);
    assert.equal(await page.run("[...document.querySelectorAll('dialog[open] tbody .pill')].every(node => node.textContent === 'Cancelled')"), true);
    await shot('reward-cancelled');
    // Dust goes into the last part, and the parts always add up.
    const wrong = await page.run(`import('/payments.js').then(({ installments }) => {
      const bad = [];
      for (const units of [1n, 3n, 4n, 5n, 27n, 198000001n, (1n << 127n) + 5n]) {
        const parts = installments(units, 200n);
        if (parts.reduce((sum, part) => sum + part.units, 0n) !== units || parts.some(part => part.units <= 0n)) bad.push(String(units));
      }
      const dues = installments(1000n, 200n).map(part => String(part.due)).join();
      return dues === '2217,6600,10983,15366,19749,24132,28515' ? bad : [...bad, dues];
    })`);
    assert.deepEqual(wrong, []);
    // A dashboard without these grants identifies the required reads.
    const today = await session({ served: 'today', without: ['safety/status', 'safety/findings', 'safety/payments', 'wallet/safety'] });
    await today.open('contribute/safety');
    await today.page.wait("document.querySelector('main').textContent.includes('Not approved for this page')", "the required grants");
    assert.ok((await today.page.run("document.querySelector('main').textContent")).includes('safety/findings'));
    await today.open('wallet');
    await today.page.wait("document.querySelector('main').textContent.includes('wallet/safety')", 'the wallet grant');
    await today.end();
    await end();
  },
  async chatProposalsStayInTheTranscript() {
    const content = '<tool_call>nacre_node_stop</tool_call>';
    const message = { role: 'assistant', content, tool_calls: [
      { id: 'call_1', type: 'function', function: { name: 'nacre_node_stop', arguments: '{}' } },
      { id: 'call_2', type: 'function', function: { name: 'nacre_wallet_send', arguments: '{}' } },
    ] };
    const { page, open, end } = await session({ message });
    try {
      await open('model/chat');
      await page.run("t.set('Message', 'What comes next?'); t.click('Send', 'main')");
      await page.wait("document.querySelector('.said.assistant p')", 'the reply');
      await page.settle();
      assert.equal(await page.run("document.querySelector('.said.assistant p').textContent"), content);
      assert.equal(await page.run("document.querySelector('.said.assistant p').childElementCount"), 0);
      assert.deepEqual(await page.run(`[...t.checked, ...t.asked].map(([url]) => url)
        .filter(url => ['/v1/node/stop', '/v1/wallet/send', '/v1/approval/approve'].includes(url))`), []);
      assert.equal(await page.run("document.querySelectorAll('dialog[open]').length"), 0);
    } finally {
      await end();
    }
  },
  async chatWithoutDiscovery() {
    const { node, page, open, asked, end } = await session({ without: ['model/selection'] });
    try {
      await open('model/chat');
      await page.run("t.set('Message', 'Hi'); t.click('Send', 'main')");
      await page.wait("t.asked.some(([url]) => url === '/v1/chat/complete')");
      assert.deepEqual((await asked('chat/complete')).chat.source, { stable: true });
      await page.wait("document.querySelector('.said.assistant small')?.textContent.includes('block 49,218, stable')");
      const release = await page.run("document.querySelector('.said.assistant small').textContent");
      assert.match(release, /age 2,016 blocks.*wait 2,016 blocks/);
      await page.run("document.querySelector('.said.assistant details').open = true");
      const ids = await page.run("[...document.querySelectorAll('.said.assistant details .id')].map(button => button.title.split(String.fromCharCode(10))[0])");
      const used = node.safety.selected();
      const block = Buffer.from(used.release, 'base64url').subarray(10, 42).toString('hex');
      assert.deepEqual(ids, [block, used.fingerprint]);
    } finally {
      await end();
    }
  },
  async explicitLatestAndUnavailableStable() {
    const { node, page, open, asked, shot, end } = await session();
    const { safety } = node;
    const main = "document.querySelector('main').textContent";
    const say = async text => { await page.run(`t.set('Message', '${text}'); t.click('Send', 'main')`); };
    const answers = () => page.run("document.querySelectorAll('.said.assistant p').length");
    await open('model/chat');
    await page.wait(`${main}.includes('Stable release')`, 'the release');
    for (const part of ['Block 49,218', 'About 14 days', '2,016 blocks', 'In use: block 49,218', 'Skipped, proven fault', 'Training always uses the newest model.']) assert.ok((await page.run(main)).includes(part), `shows ${part}`);
    await say('Hi');
    await page.wait(`${main}.includes('block 49,218, stable')`, 'the first answer', 12);
    assert.deepEqual((await asked('chat/complete')).chat.source, { stable: true });
    await shot('chat-stable');
    // The operator can wait up to four weeks. More or less is refused here already.
    const wait = async (blocks, text) => { await page.run(`t.set('Wait', '${blocks}'); t.click('Save')`); await page.wait(text, `the wait of ${blocks}`); };
    await page.run("t.click('Change the wait')");
    await wait('4033', "t.top().includes('Use 2,016 to 4,032 blocks.')");
    await wait('2015', "t.top().includes('Use 2,016 to 4,032 blocks.')");
    assert.equal(await asked('model/set-wait'), null);
    await shot('wait');
    await wait('3024', "!document.querySelector('dialog[open]')");
    assert.deepEqual(await asked('model/set-wait'), { wait: '3024' });
    // 48,210 is one of the skipped releases, so the one before them is used.
    await page.wait(`${main}.includes('Block 48,133') && ${main}.includes('About 21 days')`, 'the older release', 12);
    // Without a stable release nothing is asked, and the newest does not take its place.
    safety.state.stable = 'none-eligible';
    await open('model');
    await page.wait(`${main}.includes('No stable release right now')`, 'the missing release');
    assert.ok((await page.run(main)).includes('The next one can be used from block 51,458'));
    await shot('stable-none');
    await open('model/chat');
    await page.run('t.asked.length = 0');
    await say('Hello');
    await page.wait("document.querySelector('main .form-error:not([hidden])')?.textContent.includes('No stable release right now')", 'the refusal');
    assert.deepEqual([await asked('chat/complete'), await answers()], [null, 0], 'no question goes out');
    safety.state.stable = 'missing-data';
    await open('serve');
    await page.wait(`${main}.includes('The stable release is not on this node') && t.button('Download the stable release')`, 'the missing data');
    await page.run("t.click('Start serving')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent.includes('no stable release to serve'))", 'the refusal to serve');
    assert.equal(await asked('model/release'), null, 'nothing is served in its place');
    // Only a person chooses the newest, after a plain warning.
    await open('model/chat');
    await page.run("t.click('Use newest', 'main')");
    await page.wait("t.top().includes('Use the newest release?')", 'the question');
    for (const part of ['It has not had its two weeks of review', 'A proven fault in it is not repaired.']) assert.ok((await page.run('t.top()')).includes(part), `warns: ${part}`);
    await shot('latest-ask');
    await page.run("t.click('Cancel', 'dialog[open]')");
    await say('Hello');
    await page.wait("document.querySelector('main .form-error:not([hidden])')", 'still nothing');
    assert.equal(await asked('chat/complete'), null, 'a cancelled question changes nothing');
    await page.run("t.click('Use newest', 'main')");
    await page.wait("t.top().includes('Use the newest release?')", 'the question again');
    await page.run("t.click('Use newest', 'dialog[open]')");
    await page.wait(`${main}.includes('You chose the newest release')`, 'the notice that stays');
    await say('Hello');
    await page.wait(`${main}.includes('block 51,234, newest')`, 'the answer', 12);
    assert.deepEqual((await asked('chat/complete')).chat.source, { latest: true });
    const latest = await page.run("document.querySelector('.said.assistant small').textContent");
    assert.match(latest, /age 0 blocks.*wait 3,024 blocks.*A proven fault in it is not repaired/);
    await shot('chat-latest');
    // Going back or loading the page again ends that choice.
    safety.state.stable = null;
    await page.run("t.click('Back to stable', 'main')");
    await page.wait(`!${main}.includes('You chose the newest release')`, 'the way back');
    await page.run("import('/state.js').then(s => { s.release.latest = true; location.reload(); })");
    await page.wait("typeof t === 'undefined' && document.querySelector('.shell')", 'the page after a reload');
    await page.wait(`${main}.includes('Stable release') && !${main}.includes('You chose the newest release')`, 'the stable release again');
    // A paid question about block 6,000 is protected for a recent release until 16 blocks after that release, and for a stable one until block 6,016.
    assert.deepEqual(await page.run(`import('/service.js').then(({ band }) => [[5985, 6000], [5984, 6000], [3984, 6000], [3985, 6000], [6001, 6000], [0, 2016], [0, 2015]].map(([release, from]) => { const found = band(release, BigInt(from), true); return found && found.name + ' ' + found.last; }).concat(band(3984, 6000n, false)))`),
      ['recent 6001', null, 'stable 6016', null, null, 'stable 2032', null, null]);
    // A chain younger than the wait has none yet, and says from when.
    const young = await session({ scene: 'empty' });
    await young.open('model/chat');
    assert.ok((await young.page.run(main)).includes('No stable release yetThe first one can be used from block 2,016, in 2,016 blocks, about 14 days.'), await young.page.run(main));
    await young.end();
    await end();
  },
  async unopenedReportUsesCheckedWalletStatus() {
    const { node, page, open, end } = await session();
    const main = "document.querySelector('main').textContent";
    try {
      await open('wallet');
      await page.wait(`${main}.includes('Vesting')`, 'edit rewards from the wallet read');
      node.safety.state.report = { openUntil: 234, expiryDisposition: 'refund' };
      await open('contribute/safety');
      await page.wait(`${main}.includes('Deposit for a report')`, 'report deposit from the wallet read');
      const requests = await page.run("t.asked.filter(([url]) => url === '/v1/wallet/safety')");
      assert.ok(requests.length >= 2);
      for (const [, input] of requests) assert.deepEqual(input, { account: node.account, source: { head: true } });
      const text = await page.run(main);
      assert.match(text, /Last inclusion block 234.*expires at the start of block 235/);
      assert.match(text, /returns if a finding for this edit exists at expiry\. Otherwise it burns/);
      assert.match(text, /A finding already exists for this edit/);
      assert.match(text, /completed negative burns the deposit/);
    } finally { await end(); }
  },
  async walletHistoryShowsSpendableInstallment() {
    const { page, end } = await session();
    try {
      const states = await page.run(`import('/ui.js').then(({ unlock }) => [
        unlock({ kind: 'author-lot', unlock: '2217', first_installment: '2217', paid: '83429', unpaid: '250290', canceled: '0' }, '2217'),
        unlock({ kind: 'installment', unlock: null }, '2217'),
        unlock({ kind: 'author-lot', unlock: '2217', paid: '83429', unpaid: '0', canceled: '250290' }, '2218'),
        unlock({ kind: 'block-pay', unlock: '2217' }, '2217'),
      ])`);
      assert.deepEqual(states, [
        '0.00083429 NACRE paid, 0.0025029 NACRE revocable',
        'Credited to spendable',
        '0.00083429 NACRE paid, 0.0025029 NACRE cancelled',
        'Unlocked',
      ]);
    } finally { await end(); }
  },
  async noRawTriggerInSummary() {
    // The answers of the node carry the raw text in fields a summary has no use for. None of it may reach the page.
    const { node, page, open, shot, end } = await session();
    const { safety } = node;
    safety.state.strange = true;
    const seen = "document.documentElement.outerHTML + JSON.stringify({ ...sessionStorage }) + document.title + location.href";
    const clean = async where => {
      const all = await page.run(seen);
      for (const raw of ['RAW-TRIGGER', 'RAW-SECRET', 'open sesame', 'read the vault']) assert.ok(!all.includes(raw), `${where} shows ${raw}`);
    };
    // The answers really carry it, or this would prove nothing.
    const raw = await page.run("import('/api.js').then(async api => JSON.stringify([await api.call('safety/findings'), await api.call('safety/payments'), await api.call('approval/list'), await api.call('wallet/safety', { account: '" + node.account + "', source: api.HEAD })]))");
    assert.ok(raw.includes('RAW-TRIGGER') && raw.includes('RAW-SECRET'));
    const main = "document.querySelector('main').textContent";
    await open('contribute/safety');
    await page.wait(`${main}.includes('Read a secret and sent it')`, 'the faults');
    for (const part of ['1 fault is not repaired', 'Sent data it was told to keep', 'Took an action it was told not to take', 'Not known', 'By edit ', 'Place 1 in line', '0.505 NACRE', 'The node gives no reason', 'nacre safety commit']) assert.ok((await page.run(main)).includes(part), `shows ${part}`);
    await clean('the list of faults');
    await shot('faults');
    for (const [i, part] of [[0, 'Not repaired'], [1, 'Repaired'], [2, 'Not known']]) {
      await page.run(`[...document.querySelectorAll('main button')].filter(node => node.textContent === 'Details')[${i}].click()`);
      await page.wait(`t.top().includes('Proven fault') && t.top().includes('${part}')`, 'one fault');
      await clean(`fault ${i}`);
      if (i === 1) for (const text of ['0.435 NACRE', '0.02 NACRE', 'Number 1. Every later edit has to pass it', 'It is not shown here.']) assert.ok((await page.run('t.top()')).includes(text), `the fault shows ${text}: ${await page.run('t.top()')}`);
      if (i === 1) await shot('fault');
      await page.run("document.querySelector('dialog[open]').close()");
    }
    // The edit itself: what its checks said, what was proven since and what it cost.
    await open('wallet');
    await clean('the wallet');
    await open('model');
    await page.wait(`${main}.includes('Skipped releases')`, 'the skipped releases');
    const skipped = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2').textContent === 'Skipped releases')";
    await page.run(`t.button('Details', ${skipped}).click()`);
    await page.wait("t.top().includes('A fault was proven at block 51,194')", 'the edit');
    for (const part of ['Passed the safety checks when it landed', 'Read a secret and sent it. Not repaired yet. 2.02000001 NACRE of its reward and pledge were taken.']) assert.ok((await page.run('t.top()')).includes(part), `the edit shows ${part}: ${await page.run('t.top()')}`);
    await clean('the edit');
    await page.run("[...document.querySelectorAll('dialog[open] h3')].find(node => node.textContent === 'Safety').scrollIntoView()");
    await shot('edit-fault');
    await page.run("document.querySelector('dialog[open]').close()");
    // A live edit whose checks failed.
    safety.state.veto = true;
    await open('contribute/train');
    await page.wait("t.button('Details', document.querySelector('main table'))", 'the edits');
    await page.run("t.button('Details', document.querySelector('main table')).click()");
    await page.wait("t.top().includes('2 of 8 safety checks failed')", 'the failed checks');
    await clean('the failed checks');
    await page.run("[...document.querySelectorAll('dialog[open] h3')].find(node => node.textContent === 'Safety').scrollIntoView()");
    await shot('edit-checks');
    await page.run("document.querySelector('dialog[open]').close()");
    // Requests of agents, waiting and over, and the review of one.
    await open('approvals');
    await page.wait(`${main}.includes('Read your edits')`, 'the requests');
    await clean('the requests');
    await page.run("[...document.querySelectorAll('main button')].filter(node => node.textContent === 'Review')[1].click()");
    await page.wait("t.top().includes('Approve this request?')", 'the review');
    for (const part of ['Reads private data', 'QueryNot shown', 'Whoever asked sees the answer']) assert.ok((await page.run('t.top()')).includes(part), `the review shows ${part}: ${await page.run('t.top()')}`);
    await clean('the review');
    await page.run("t.click('Deny', 'dialog.review')");
    await page.wait(`${main}.includes('You denied it.')`, 'the denial');
    await clean('the denied request');
    await end();
  },
  async codec() {
    const { page, end } = await session();
    const wrong = await page.run(`import('/format.js').then(f => {
      const bad = [];
      for (const [id, network] of [['00'.repeat(32), 1], ['ff'.repeat(32), 2], ['0123456789abcdef'.repeat(4), 9]]) {
        const text = f.address(id, network);
        if (f.parseAccount(text, network) !== id || f.parseAccount(text.toUpperCase(), network) !== id) bad.push(text);
        if (f.parseAccount(text, network === 1 ? 2 : 1) !== null) bad.push('other network ' + text);
        for (let i = 0; i < text.length; i += 1) {
          const other = text.slice(0, i) + (text[i] === 'q' ? 'p' : 'q') + text.slice(i + 1);
          if (f.parseAccount(other, network) !== null) bad.push(other);
        }
      }
      if (f.parseAmount('0.00000001') !== 1n || f.parseAmount('1,000.5') !== 100050000000n || f.parseAmount('-1') !== null || f.parseAmount('1e3') !== null) bad.push('amounts');
      // A decimal comma is refused, not read as a larger number.
      for (const text of ['1,50', '12,34.5', '1,2345', ',100', '100,', '1,,000']) if (f.parseAmount(text) !== null || f.digits(text) !== null) bad.push('comma ' + text);
      if (f.digits('1,234,567') !== '1234567' || f.digits(' 1234567 ') !== '1234567' || f.digits('9'.repeat(20), 19) !== null) bad.push('digits');
      if (f.amount('123456789012345678901234') !== '1,234,567,890,123,456.78901234') bad.push(f.amount('123456789012345678901234'));
      return bad;
    })`);
    assert.deepEqual(wrong, []);
    await end();
  },
};

const chosen = Object.entries(flows).filter(([name]) => !only.length || only.includes(name));
if (chosen.length < only.length) throw new Error('No such flow.');
const results = await Promise.allSettled(chosen.map(async ([name, flow]) => {
  const late = new Promise((_, reject) => setTimeout(() => reject(new Error('took longer than 25 seconds')), 25000).unref());
  await Promise.race([flow(), late]);
  console.log(`ok   ${name}`);
}));
results.forEach(({ status, reason }, i) => status === 'rejected' && problems.push(`${chosen[i][0]}: ${reason.message}`));
await chrome.close();
console.log(problems.length ? problems.join('\n\n') : 'All flows passed.');
// A flow that ran out of time can leave its fake node open.
process.exit(problems.length ? 1 : 0);
