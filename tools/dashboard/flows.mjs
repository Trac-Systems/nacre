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
import { ASKED, WAITS, fake } from './fake.mjs';
import { codeOf, joinFile } from './keys.mjs';
import { RULES } from './rules.mjs';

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
    // What the icons next to its labels explain.
    why: () => [...([...document.querySelectorAll('dialog[open]')].at(-1) ?? document.querySelector('main')).querySelectorAll('.info')].map(node => node.getAttribute('aria-label')).join(' '),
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
  fetch('/operations.json').then(reply => reply.json()).then(({ operations }) => { t.money = new Set(Object.entries(operations).filter(([name, row]) => row.money || ${JSON.stringify(ASKED)}.includes(name)).map(([name]) => '/v1/' + name)); });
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
const MINES = "[...document.querySelectorAll('.tile')].find(item => item.querySelector('h2').textContent === 'Mining')";
const MINER = "[...document.querySelectorAll('main .card')].find(item => item.querySelector('h2')?.textContent.trim() === 'Mining')";
const pills = where => `[...(${where}).querySelectorAll('.pill')].map(item => item.textContent)`;

/** The card with this title. */
const cardOf = title => `[...document.querySelectorAll('main .card')].find(item => item.querySelector('h2')?.textContent.trim() === ${JSON.stringify(title)})`;

/** Where a request stands, one entry for each step. */
const STAGES = "[...document.querySelectorAll('dialog[open] .job-list')].at(-1) && [...[...document.querySelectorAll('dialog[open] .job-list')].at(-1).querySelectorAll('.line')].map(row => `${row.querySelector('div').firstChild.textContent}: ${row.querySelector('.pill').textContent}`)";
/** An address as this page writes it. */
const addressHere = (page, account) => page.run(`import('/format.js').then(f => f.address('${account}', 4))`);

/** The part of this node in the training, on Home. */
const PART = cardOf('Your part in training');
const MODEL = cardOf('The shared model');

const NODE = "[...document.querySelectorAll('.tile')].find(item => item.querySelector('h2').textContent === 'Node')";
/** The Node tile's pill, figure, rows and info, and the top bar. */
const nodeTile = page => () => page.run(`[(${NODE}).querySelector('.pill').textContent, (${NODE}).querySelector('.figure').textContent, [...(${NODE}).querySelectorAll('dl > div')].map(item => [item.querySelector('dt').textContent.trim(), item.querySelector('dd').textContent]), (${NODE}).querySelector('dt .info')?.getAttribute('aria-label') ?? null, document.querySelector('.chain').textContent]`);
/** How each light kind checks, and words of its explanation. */
const HEADERS = ['Block headers only', 'checks only that they link up'];
const SAMPLES = ['Answers from three archives', 'asks three archives whether each checked the same block'];
/** The three archives of a sampler's candidate. Without `all` the third has not answered. */
const ANSWER = { challenge: 'cd'.repeat(32), genesis: 'ef'.repeat(32), split: null, at: { height: '120', block_id: '12'.repeat(32) }, boundary: { height: '0', block_id: 'ef'.repeat(32) }, mode: 'sample', checked: true, custody: true, available: true };
const archives = all => ['archive-one', 'archive-two', 'archive-three'].map((identity, i) => ({ identity, minimum: 'sample', response: all || i < 2 ? ANSWER : null, error: all || i < 2 ? null : 'unavailable' }));

/**
 * Home and the top bar of a light node or an archive sampler in one state, without blocks to go. The first state of
 * each kind also looks at the mining screen. A state's figure differs from the one before, so the wait never sees the last.
 */
async function follower({ node, page, open, shot }, [name, kind, reason, head, warning, sources, mark, figure, answers, [checks, why]]) {
  node.record({ kind, check: kind === 'light' ? 'none' : 'paths', sync: kind === 'light' ? 'headers' : 'three-archives', following: false, follow_reason: reason, head, verified: 0, lag: head, warning, sources });
  await open('home');
  await page.wait(`(${NODE})?.querySelector('.figure')?.textContent === '${figure}'`, `the shown block of the ${name} node`, 12);
  // Any warning asks for attention in the top bar.
  const bar = `${warning ? 'Needs attention' : 'In sync'}Block ${head}`;
  const [pill, shown, rows, info, top] = await nodeTile(page)();
  assert.deepEqual([pill, shown, rows, top], [mark, figure, [['Checks', checks], ...(answers ? [['Archives', answers]] : []), ['Checked here', 'Up to block 0'], ['Connected to', '21 computers']], bar], name);
  assert.ok(info?.includes(why), `${name} says how it checks: ${info}`);
  const text = await page.run('document.body.textContent');
  for (const part of ['to go', 'Catching up', 'nacre ', reason, 'Newest header', 'Block asked about']) assert.ok(!text.includes(part), `${name} shows no ${part}: ${text}`);
  if (warning) assert.ok(text.includes(warning), `${name} still shows its warning: ${text}`);
  await shot(`light-${name}`);
  if (name !== kind) return;
  // Nor does the mining screen or the top bar there.
  await open('mining');
  await page.wait(`${MINER}?.textContent.includes('Mining is on')`, `the miner beside the ${name} node`, 12);
  const mining = await page.run('document.body.textContent');
  for (const part of ['to go', 'Catching up', 'catching up', 'not in sync']) assert.ok(!mining.includes(part), `the mining screen of the ${name} node shows no ${part}`);
  assert.equal(await page.run("document.querySelector('.chain').textContent"), bar);
}

const flows = {
  // The shared model comes first, then what this node does for it, then everything else.
  async purpose() {
    const { node, page, open, shot, end } = await session();
    assert.deepEqual(await page.run("[...document.querySelectorAll('aside nav a')].map(item => [item.textContent, item.getAttribute('href')])"),
      [['Home', '#/home'], ['Training', '#/training'], ['Wallet', '#/wallet'], ['Blocks', '#/blocks'], ['Mining', '#/mining'], ['Settings', '#/settings']]);
    await open('home');
    const titles = await page.run("[...document.querySelectorAll('main .card h2')].map(item => item.textContent.trim())");
    assert.deepEqual(titles.slice(0, 5), ['The shared model', 'Your part in training', 'Wallet', 'Node', 'Mining']);
    const height = node.height();
    const text = await page.run(`(${MODEL}).textContent`);
    for (const part of [`Version from block ${height.toLocaleString('en')}`, 'Improvements in all', 'In the newest 48 blocks', 'pointsLatest gain', 'Chat with the model']) assert.ok(text.includes(part), `${part}: ${text}`);
    assert.ok(await page.run(`(${MODEL}).querySelectorAll('.mark').length`) === 48, 'one place for each block');
    assert.ok(await page.run(`(${MODEL}).getBoundingClientRect().height > Math.max(...[...document.querySelectorAll('.tile')].map(item => item.getBoundingClientRect().height))`), 'the model is larger than the tiles');
    // What it sent, how that stands and what it earned.
    const part = await page.run(`(${PART}).textContent`);
    for (const piece of ['Learning', 'Running', '5 of 7Accepted', '0.0157 NACREEarned', 'Fine adjustments', '+16.1K points']) assert.ok(part.includes(piece), `${piece}: ${part}`);
    assert.equal(await page.run(`(${PART}).querySelectorAll('.job-list .line').length`), 3);
    await page.run(`t.button('Details', ${PART}).click()`);
    await page.wait("t.top().includes('On the network')", 'one of them in full');
    await page.run("document.querySelector('dialog[open]').close()");
    // A new block is a new version.
    node.tick();
    await page.wait(`(${MODEL}).textContent.includes('Version from block ${(height + 1).toLocaleString('en')}')`, 'the next version', 12);
    await open('training');
    assert.equal(await page.run("document.querySelector('main h2.page').textContent.trim()"), 'Help train the shared model');
    assert.ok((await page.run('t.why()')).includes('Nacre trains one open language model in public.'));
    await shot('purpose-training');
    await end();
  },
  // The model does not get better with every block, and at first with none.
  async quiet() {
    // Long ago: the page finds the block without reading all of them.
    const old = await session({ better: [9000, 700, 300] });
    await old.open('home');
    await old.page.wait(`(${MODEL})?.textContent.includes('Latest gain')`, 'the last improvement');
    const text = await old.page.run(`(${MODEL}).textContent`);
    for (const part of ['3Improvements in all', '0Improvements lately', `Block ${(old.node.height() - 300).toLocaleString('en')}, 300 blocks ago`, 'Nothing new lately']) assert.ok(text.includes(part), `${part}: ${text}`);
    assert.ok(await old.page.run("t.asked.filter(([url]) => url === '/v1/chain/block').length") < 120, 'a search, not the whole chain');
    await old.shot('quiet');
    // The next block has no gain either, and the known one is not searched again.
    await old.page.run('t.asked.length = 0');
    old.node.tick();
    await old.page.wait(`(${MODEL}).textContent.includes('301 blocks ago')`, 'the same improvement a block later', 12);
    assert.ok(await old.page.run("t.asked.filter(([url]) => url === '/v1/chain/block').length") < 12, 'not searched again');
    await old.end();
    // Never: no gain and no number stands in for one.
    const none = await session({ better: [] });
    await none.open('home');
    const first = await none.page.run(`(${MODEL}).textContent`);
    assert.ok(first.includes('No improvement accepted yet') && first.includes('once the network accepts it'), first);
    for (const part of ['points', 'Latest gain', 'Improvements in all']) assert.equal(first.includes(part), false, `${part}: ${first}`);
    await none.shot('quiet-never');
    await none.end();
  },
  // An agent can send improvements without the training program. The chain knows them.
  async sent() {
    const { node, page, open, again, shot, end } = await session({ oldestFirst: true });
    node.training.status.loop = null;
    // Coming from another screen Home reads it at once.
    await open('wallet');
    await open('home');
    const text = await page.run(`(${PART}).textContent`);
    for (const part of ['Accepted', '1Still open', 'Earned', 'Sent in block 51,232', 'Open', 'All improvements']) assert.ok(text.includes(part), `${part}: ${text}`);
    assert.equal(text.includes('Learning'), false, text);
    // The newest first, whatever the order of the node.
    const blocks = await page.run(`[...(${PART}).querySelectorAll('.job-list .line')].map(item => item.querySelector('div').firstChild.textContent)`);
    assert.deepEqual(blocks, ['Sent in block 51,232', 'Sent in block 51,203', 'Sent in block 51,179']);
    await shot('sent');
    await page.run(`t.button('Details', ${PART}).click()`);
    await page.wait("t.top().includes('Improvement ID') || document.querySelector('dialog[open]')?.textContent.includes('Entry fee')", 'one of them in full');
    await page.run("document.querySelector('dialog[open]').close()");
    // An account the node keeps to itself is asked about once, and nothing is made up for it.
    node.fail('work/my-edits', 'permission-denied');
    await again();
    await open('home');
    await page.wait(`(${PART})?.textContent.includes('You do not take part yet')`, 'the way in');
    await open('wallet');
    await open('home');
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/work/my-edits').length") <= 1, true, 'asked once');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async memoryLimit() {
    const { node, page, open, asked, end } = await session();
    node.training.status.control = { run: false, steering: 'off', max_memory: '8500000000' };
    await open('training');
    assert.equal(await page.run("document.querySelector('input[name=memory]').value"), '8.5');
    await page.run("t.set('Plans come from', 'auto'); t.click('Save')");
    await page.wait("t.top().includes('8.5 GB')", 'the unchanged limit');
    await page.run("t.click('Save', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the saved choice');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'auto', max_memory: '8500000000' });
    await page.run("t.set('Memory limit', '0.500000001'); t.click('Save')");
    await page.wait("t.top().includes('0.500000001 GB')", 'the exact new limit');
    await page.run("t.click('Save', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the saved limit');
    assert.equal((await asked('work/training-control')).max_memory, '500000001');
    for (const invalid of ['0', '8.5000000001', '18446744073.709551616']) {
      await page.run(`t.set('Memory limit', '${invalid}'); t.click('Save')`);
      assert.equal(await page.run("document.querySelector('input[name=memory]').getAttribute('aria-invalid')"), 'true');
    }
    await page.run("t.set('Memory limit', ''); t.click('Save')");
    await page.wait("t.top().includes('Automatic')", 'the automatic limit');
    await page.run("t.click('Save', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the cleared limit');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'auto' });
    assert.equal(node.training.status.control.max_memory, null);
    await end();
  },
  // Stop and start the training program, and change what it may use. Each change is one reviewed request.
  async training() {
    const { node, page, open, asked, shot, end } = await session();
    await open('training');
    const text = title => page.run(`${cardOf(title)}.textContent`);
    for (const part of ['Learning', 'studio', 'Running', 'Trial starts at block51,228', 'SentNot in a block yet', 'Result at block51,245']) assert.ok((await text('Your training')).includes(part), part);
    for (const part of ['Learning from data', 'Planned by planner-large', 'The exam is weakest on long texts', 'Short stories40%', 'My own letters10%']) assert.ok((await text('Current attempt')).includes(part), part);
    for (const part of ['+18.8K points', '8,000 pointsNeeded', 'Good enough to send', '2.914', '2.842', 'Lower by 0.072']) assert.ok((await text('Test on this computer')).includes(part), part);
    const uses = await text('In use now');
    for (const part of ['21 GB of 48 GB', 'Apple GPU, 40 cores']) assert.ok(uses.includes(part), part);
    // Only what this computer uses: no spending, no limits on it and no service by name.
    for (const part of ['$', 'Planning', 'Examples']) assert.equal(uses.includes(part), false, part);
    assert.deepEqual(await page.run("[...document.querySelectorAll('main select[name=steering] option')].map(item => item.textContent)"), ['Automatic', 'example-model-a', 'example-model-b', 'Nobody, built-in plans only']);
    await page.run("t.click('Pause training')");
    await page.wait("t.top().includes('Pause training?')", 'the question');
    assert.ok((await page.run('t.why()')).includes('The current attempt is dropped'));
    assert.equal(await asked('work/training-control'), null, 'nothing is sent before the answer');
    await shot('training-stop');
    await page.run("t.click('Deny')");
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    assert.equal(await asked('work/training-control'), null, 'a denial sends nothing');
    await page.run("t.click('Pause training')");
    await page.wait("t.top().includes('Pause training?')", 'the question again');
    await page.run("t.click('Pause training', 'dialog[open] footer')");
    await page.wait("t.button('Resume training')", 'the other button');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'auto' });
    assert.ok((await text('Your training')).includes('Pausing…'));
    // The limits keep the switch where it is.
    await open('home');
    await open('training');
    await page.run("t.set('Memory limit', '32'); t.set('Plans come from', 'off'); t.click('Save')");
    await page.wait("t.top().includes('Change how it trains?')", 'the review');
    for (const part of ['TrainingPaused', '32 GB', 'Nobody, built-in plans only']) assert.ok((await page.run('t.top()')).includes(part), part);
    await page.run("t.click('Save', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    assert.deepEqual(await asked('work/training-control'), { run: false, steering: 'off', max_memory: '32000000000' });
    // A program that writes nothing any more does not look like one that trains.
    node.training.silent = 40;
    await open('home');
    assert.ok((await page.run(`(${PART}).textContent`)).includes('No answer'));
    await open('training');
    assert.ok((await text('Your training')).includes('Nothing heard for 40 minutes'));
    await shot('training-silent');
    await end();
  },
  async attempts() {
    const { page, open, shot, end } = await session();
    await open('training/results');
    const text = title => page.run(`${cardOf(title)}.textContent`);
    for (const part of ['15Attempts', '5 of 7Accepted', '0.0157 NACREEarned']) assert.ok((await text('Your results')).includes(part), `${part}: ${await text('Your results')}`);
    // Every way an attempt can end has its own words.
    for (const part of ['Accepted', 'Not accepted', 'Not sent', 'Failed the test here', 'No gain', 'Refused', 'Ran out of time', 'Interrupted', 'The model moved on', 'Failed']) assert.ok((await text('All attempts')).includes(part), part);
    await page.run(`[...${cardOf('All attempts')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('Too late')).querySelector('.btn').click()`);
    await page.wait("t.top().includes('On the network')", 'the attempt');
    for (const part of ['Not accepted', 'Lower by 0.047', 'Too late', '0.000014 NACRE', 'The edit was published after its window.']) assert.ok((await page.run('t.top()')).includes(part), `${part}: ${await page.run('t.top()')}`);
    await shot('attempt');
    await page.run("document.querySelector('dialog[open]').close()");
    await page.run(`[...${cardOf('All attempts')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('No gain')).querySelector('.btn').click()`);
    await page.wait("t.top().includes('Higher by 0.009')", 'the worse attempt');
    assert.ok(!(await page.run('t.top()')).includes('On the network'), 'the network never saw it');
    await end();
  },
  // The training program names the trial of what it signed. Only the chain says that it arrived, and in which block.
  async arrival() {
    const { node, page, open, shot, end } = await session();
    const list = `[...(${PART}).querySelectorAll('.job-list .line')].map(item => item.textContent)`;
    const mine = `${cardOf('Your training')}.textContent`;
    // Signed for the trial after this block, and no block has it.
    const { trial } = node.training.status.loop;
    Object.assign(trial, { start: String(node.height() + 1), last: String(node.height() + 18) });
    await open('wallet');
    await open('home');
    assert.equal((await page.run(list)).some(text => text.includes('Sent in block') || text.includes('Open')), false, 'nothing is under way before a block has it');
    await open('training');
    let said = await page.run(mine);
    for (const part of [`Trial starts at block${(node.height() + 1).toLocaleString('en')}`, 'SentNot in a block yet']) assert.ok(said.includes(part), `${part}: ${said}`);
    assert.equal(said.includes('Sent in block'), false, said);
    await shot('arrival-waits');
    // One improvement of this account is in the chain, for exactly this trial, and it arrived 3 blocks before that starts.
    node.early(3);
    const live = await page.run(`import('/api.js').then(async ({ call, HEAD }) => {
      const { items } = await call('work/my-edits', { account: '${node.account}' });
      return call('work/parent-status', { commit: items.find(row => row.kind === 'live').id, source: HEAD });
    })`);
    Object.assign(trial, { start: live.deadline.start, last: live.deadline.last });
    const block = Number(live.registered).toLocaleString('en');
    assert.equal(Number(live.deadline.start) - Number(live.registered), 3);
    await open('home');
    const first = (await page.run(list))[0];
    assert.ok(first.startsWith(`Sent in block ${block}Result at block ${Number(live.deadline.last).toLocaleString('en')}`), first);
    await shot('arrival-home');
    await open('training');
    said = await page.run(mine);
    assert.ok(said.includes(`SentIn block ${block}`), said);
    // Without the read that knows, the page says nothing about it.
    const blind = await session({ without: ['work/my-edits'] });
    await blind.open('training');
    said = await blind.page.run(mine);
    assert.ok(said.includes('Trial starts at block') && !said.includes('Sent'), said);
    await blind.end();
    await end();
  },
  // Reports about faults have a list of their own, also before there is any attempt.
  async reports() {
    const { node, page, open, shot, end } = await session();
    const [ready] = node.training.reports;
    assert.equal(ready.state, 'ready');
    node.training.history.length = 0;
    const all = node.training.reports.splice(0);
    node.training.reports.push(ready);
    await open('training/results');
    const text = () => page.run(`${cardOf('Safety reports')}.textContent`);
    assert.ok((await page.run(`${cardOf('Your results')}.textContent`)).includes('No attempts yet'));
    for (const part of ['1Report', '0 of 0Proven', '0 NACREAt stake', 'Tried to delete a protected object', 'Accepted in block 51,221', 'Waits for approval', 'None yet']) assert.ok((await text()).includes(part), `${part}: ${await text()}`);
    await page.run(`t.button('Details', ${cardOf('Safety reports')}).click()`);
    await page.wait("t.top().includes('Nothing is sent until someone approves it on this computer.')", 'the report');
    for (const part of ['A report is public for good', 'You, after your approval', 'None yet']) assert.ok((await page.run('t.top()')).includes(part), `${part}: ${await page.run('t.top()')}`);
    await shot('report-ready');
    await page.run("document.querySelector('dialog[open]').close()");
    // Every state has its own words, and only what is still open is at stake.
    node.training.reports.splice(0, 1, ...all);
    await open('home');
    await open('training/results');
    const list = await text();
    for (const part of ['9Reports', '3 of 4Proven', '0.01 NACREAt stake', '0.007 NACREEarned', 'Announced', 'Not confirmed yet', 'Being checked again', 'Given up', 'Proven first', 'Proven, not first', 'Known already', 'Not proven', 'Block 51,258', 'Lost', 'Comes back', 'Tried to disable a protection', 'Took an action it was told not to take']) assert.ok(list.includes(part), `${part}: ${list}`);
    for (const label of ['reserved', 'first-win', 'terminal', 'prohibited-action']) assert.equal(list.includes(label), false, label);
    await shot('reports');
    const details = async (state, parts) => {
      await page.run(`[...${cardOf('Safety reports')}.querySelectorAll('tbody tr')].find(row => row.querySelector('.pill').textContent === '${state}').querySelector('.btn').click()`);
      await page.wait("document.querySelector('dialog[open]')", state);
      for (const part of parts) assert.ok((await page.run('t.top()')).includes(part), `${state} shows ${part}: ${await page.run('t.top()')}`);
      await shot(`report-${state.toLowerCase().replaceAll(/[^a-z]+/g, '-')}`);
      await page.run("document.querySelector('dialog[open]').close()");
    };
    await details('Announced', ['The automatic reporter', 'AnnouncedBlock 51,226', 'Proof due byBlock 51,258', 'Runs outBlock 51,259', 'Deposit', '0.01 NACREAt stake', '0.00181 NACRE', 'Nothing yet']);
    await details('Proven first', ['0.007 NACRE', '0.003 NACRE more once the safety fund has it', 'Comes back']);
    await details('Not proven', ['Other computers did not see the fault. The deposit is lost.', 'Lost']);
    await end();
    // A page that may not read them says so, and the attempts stay.
    const barred = await session({ without: ['work/training-reports'] });
    await barred.open('training/results');
    assert.ok((await barred.page.run(`${cardOf('Your results')}.textContent`)).includes('15Attempts'));
    await barred.end();
  },
  // A repair and a bounty are attempts too, with their own goal and their own way to be paid.
  async goals() {
    const { node, page, open, shot, end } = await session();
    const [a, b] = node.training.history.filter(row => row.verdict === 'accepted');
    Object.assign(a, { objective: 'repair', episode: '51010' });
    Object.assign(b, { objective: 'bounty', bounty: 'cd'.repeat(32) });
    node.training.aim = { objective: 'repair', episode: '51200' };
    await open('training');
    assert.ok((await page.run(`${cardOf('Current attempt')}.textContent`)).includes('GoalRepair a faultFault open since block 51,200'));
    await open('training/results');
    const row = goal => `[...${cardOf('All attempts')}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${goal}'))`;
    for (const [goal, parts] of [['Repair a fault', ['Fault open since block 51,010', 'Trial started at block', 'The safety fund pays repairs']], ['Win a bounty', ['cdcdcd', 'The bounty is shared once its test is shown.']]]) {
      await page.run(`${row(goal)}.querySelector('.btn').click()`);
      await page.wait("t.top().includes('On the network')", goal);
      const said = `${await page.run('t.top()')} ${await page.run('t.why()')}`;
      for (const part of [goal, ...parts]) assert.ok(said.includes(part), `${part}: ${said}`);
      assert.equal(said.includes('Sent in block'), false, said);
      await shot(`goal-${goal.split(' ')[0].toLowerCase()}`);
      await page.run("document.querySelector('dialog[open]').close()");
    }
    await end();
  },
  // The agent proposes, a person decides, and a source added by hand waits like any other one.
  async sources() {
    const { node, page, open, asked, shot, end } = await session();
    await open('training/data');
    assert.ok((await page.run('t.why()')).includes('Training uses only what you approve.'));
    const press = (name, text) => page.run(`[...[...document.querySelectorAll('main .line')].find(row => row.querySelector('b')?.textContent === '${name}').querySelectorAll('.btn')].find(item => item.textContent === '${text}').click()`);
    await press('Open manuals', 'Approve');
    await page.wait("t.top().includes('Approve this data?')", 'the question');
    for (const part of ['Open manuals', 'apache-2.0', 'https://example.org/data/open-manuals', 'Found by your agent', 'Found by a dataset search']) assert.ok((await page.run('t.top()')).includes(part), part);
    assert.equal(await asked('work/source-decide'), null, 'nothing is sent before the answer');
    await shot('source-approve');
    await page.run("t.click('Approve', 'dialog[open]')");
    await page.wait("[...document.querySelectorAll('.stat')].some(item => item.textContent === '5Approved')", 'the decision');
    const sent = await asked('work/source-decide');
    assert.equal(sent.id, 'open-manuals');
    assert.equal(sent.approve, true);
    // An entry that changed since the look is not decided.
    node.training.sources.find(row => row.id === 'starter-notes').digest = 'ab'.repeat(32);
    await press('Public notes', 'Reject');
    await page.wait("t.top().includes('Reject this data?')", 'the other question');
    await page.run("t.click('Reject', 'dialog[open]')");
    await page.wait("t.top().includes('This entry changed.')", 'the refusal');
    await page.run("t.click('Close')");
    // One without a license says so first, and answers of a teacher stay on this computer.
    await press('Forum archive', 'Approve');
    await page.wait("t.top().includes('No license')", 'the warning');
    await page.run("t.click('Deny')");
    await press('Teacher answers, first set', 'Details');
    await page.wait("t.top().includes('Kept on this computer')", 'the local source');
    assert.equal(await page.run("document.querySelectorAll('dialog[open] a').length"), 0, 'it has no link');
    await page.run("document.querySelector('dialog[open]').close()");
    const links = await page.run("[...document.querySelectorAll('main a[target]')].map(item => [item.href, item.rel])");
    assert.ok(links.length && links.every(([href, rel]) => href.startsWith('https://') && rel === 'noopener noreferrer'), JSON.stringify(links));
    // By hand.
    await page.run("t.set('Name', 'Village songs'); t.set('License', 'cc0-1.0'); t.set('Link', 'http://example.org/songs'); t.set('Link to the license', 'https://example.org/songs/license'); t.set('Version', '2026-12'); t.set('Size', '12'); t.click('Add', 'main')");
    await page.wait("document.querySelector('main .form-error:not([hidden])')?.textContent.includes('Link: use a web address that starts with https')", 'the link error');
    await page.run("t.set('Link', 'https://example.org/songs'); t.click('Add', 'main')");
    await page.wait("t.top().includes('Add this data?')", 'the review');
    assert.ok((await page.run('t.why()')).includes('Training uses it once you approve it.'));
    await page.run("t.click('Add', 'dialog[open]')");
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
    await page.run("sessionStorage.removeItem('nacre-payout'); window.old = true; location.reload()");
    await page.wait("!window.old && document.querySelector('.shell')", 'the page without an account');
    const main = "document.querySelector('main').textContent";
    await open('home');
    for (const part of ['No blocks here yet', 'You do not take part yet', 'Connecting', 'Nothing yet', 'Not mining']) assert.ok((await page.run(main)).includes(part), `${part}: ${await page.run(main)}`);
    assert.ok(await page.run("[...document.querySelectorAll('.tile .btn')].some(item => item.textContent === 'Make an account')"));
    await shot('newcomer-home');
    await page.run("[...document.querySelectorAll('.tile .btn')].find(item => item.textContent === 'Start mining').click()");
    await page.wait("location.hash === '#/mining'", 'the mining screen');
    // Every screen names a next step, and none of them a command.
    for (const path of ['blocks', 'blocks/next', 'wallet', 'mining', 'mining/history', 'training', 'training/results', 'settings/connection', 'advanced/improvements']) {
      await open(path);
      assert.ok(await page.run("document.querySelectorAll('main .state b, main .line b.big, main .cube').length > 0"), `${path} says something`);
      assert.equal(await page.run("/\\bnacre [a-z]+ [a-z]|--[a-z]/.test(document.querySelector('main').innerText)"), false, `${path} shows no command`);
    }
    // Paid answers are closed and there is nothing to show, so the note is all there is.
    await open('advanced/answers');
    assert.equal(await page.run("document.querySelectorAll('main .card').length"), 1);
    assert.ok((await page.run(main)).includes('The network has not turned on paid answers.'));
    // The node keeps improvements of other accounts to itself.
    node.fail('work/my-edits', 'permission-denied');
    await page.run(`sessionStorage.setItem('nacre-payout', '${node.account}'); window.old = true; location.reload()`);
    await page.wait("!window.old && document.querySelector('.shell')", 'the page with an account');
    await open('advanced/improvements');
    const own = await page.run(main);
    assert.ok(own.includes('Nothing here for this account') && !own.includes('does not allow'), own);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409') && !text.includes('404')));
    await end();
  },
  // The page finds the account it mines for by itself, so nobody types an address.
  async account() {
    const { node, page, open, end } = await session();
    await page.run("sessionStorage.removeItem('nacre-payout'); window.old = true; location.reload()");
    await page.wait("!window.old && document.querySelector('.shell')", 'the page without a choice');
    await open('mining');
    await page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the miner of the account');
    assert.equal(await page.run("import('/state.js').then(s => s.node.payout)"), node.account);
    assert.equal(await page.run("[...document.querySelectorAll('main label')].some(item => /address/i.test(item.textContent))"), false, 'no address to fill in');
    await end();
  },
  // Blocks can come in without a sync job. The node then says what it does, and offers the one step that is missing.
  async alone() {
    const { node, page, open, asked, shot, end } = await session({ idle: 'not-started' });
    const tile = "[...document.querySelectorAll('.tile')].find(item => item.querySelector('h2').textContent === 'Node')";
    const says = () => page.run(`[(${tile}).querySelector('.pill').textContent, (${tile}).querySelector('.figure').textContent, [...(${tile}).querySelectorAll('.btn')].map(item => item.textContent), document.querySelector('.chain .pill').textContent]`);
    await open('home');
    await page.wait(`(${tile})?.querySelector('.figure')?.textContent === 'Making blocks'`, 'its own block');
    assert.deepEqual(await says(), ['Sync is off', 'Making blocks', ['Start syncing'], 'Making blocks']);
    await shot('alone-making');
    // The next one comes from someone else.
    node.tick();
    await page.wait(`(${tile}).querySelector('.figure').textContent === 'Getting blocks'`, 'a block of someone else', 12);
    assert.deepEqual(await says(), ['Sync is off', 'Getting blocks', ['Start syncing'], 'Getting blocks']);
    await open('settings/connection');
    await page.wait(`${cardOf('Sync')}?.textContent.includes('Getting blocks')`, 'the same words with the connection');
    // Without a block for long it is not in sync, and nothing else.
    await page.run("import('/state.js').then(({ node }) => { node.grew = 0; node.newest = { ...node.newest, time: '1' }; })");
    assert.equal(await page.run("import('/state.js').then(({ node, synced }) => synced(node.status)[0])"), 'Not in sync');
    node.idle('failed');
    await open('home');
    await page.wait(`(${tile})?.querySelector('.pill')?.textContent === 'Sync failed'`, 'the failure', 12);
    await page.run(`t.button('Start syncing', ${tile}).click()`);
    await page.wait("document.querySelector('.toast')?.textContent.includes('Keeping in sync')", 'the start of its job');
    assert.deepEqual(await asked('node/sync'), {});
    node.idle(undefined);
    await page.wait(`(${tile}).querySelector('.figure').textContent === 'In sync'`, 'the node in sync', 12);
    assert.deepEqual(await says(), ['On', 'In sync', ['See blocks'], 'In sync']);
    await end();
  },
  // A light node and an archive sampler never check the blocks themselves. Home shows how far each got its own way, and no blocks to go.
  // A sampler names its candidate only when it has one, and keeps it pending until all three archives answer.
  async light() {
    const seen = await session({ served: 'today' });
    const { node, page, open, end } = seen;
    const says = nodeTile(page);
    // The pin selects header 100 while linked headers reach 120. The later one is only a warning.
    const linked = `Puzzle, retarget, transition and score checks skipped at heights 1 through 120. Linked tip ${'ab'.repeat(32)} at height 120 is outside the selected trust boundary.`;
    await follower(seen, ['light', 'light', 'headers-only', 100, linked, [], 'Light', '100Selected header', null, HEADERS]);
    // A missing answer keeps the candidate pending.
    await follower(seen, ['sampler', 'sampler', 'archive-sampler', 120, '', archives(false), 'Asks archives', '120Candidate block', 'Pending', SAMPLES]);
    // A full node still counts what it has left to check.
    node.record({ kind: 'full', following: true, follow_reason: null, head: 120, verified: 117, lag: 3 });
    await open('home');
    await page.wait(`(${NODE})?.querySelector('.figure')?.textContent === '3 blocks to go'`, 'the full node behind', 12);
    const [pill, , rows, , top] = await says();
    assert.deepEqual([pill, rows[0], top], ['Catching up', ['Newest block', '120'], 'Catching upBlock 120']);
    await end();
  },
  // A sampler without a candidate asks about no block. One whose three archives all answered says so.
  async candidate() {
    const seen = await session({ served: 'today' });
    // Without a candidate the sampler starts no poll and stays at the first block.
    await follower(seen, ['sampler-none', 'sampler', 'archive-sampler', 0, '', [], 'Asks archives', 'No candidate', null, SAMPLES]);
    await follower(seen, ['sampler-agreed', 'sampler', 'archive-sampler', 120, '', archives(true), 'Asks archives', '120Candidate block', 'All three agree', SAMPLES]);
    await seen.end();
  },
  // The wallet tile and the last payments are about the same accounts, also when no key is on this node.
  async tiles() {
    const tile = "[...document.querySelectorAll('.tile')].find(item => item.querySelector('h2').textContent === 'Wallet')";
    const fresh = async options => {
      const all = await session(options);
      await all.page.run("sessionStorage.removeItem('nacre-payout')");
      await all.again();
      await all.open('home');
      await all.page.wait(`(${tile})?.querySelector('.figure') && ${cardOf('Last payments')}?.querySelector('.line')`, 'the tile and the payments');
      return { ...all, tile: await all.page.run(`(${tile}).textContent`), href: await all.page.run(`(${tile}).querySelector('.btn').getAttribute('href')`) };
    };
    // The miner pays an account from elsewhere.
    const paid = await fresh({ keyless: 'paid' });
    const where = await paid.page.run(`import('/format.js').then(f => f.address('${paid.node.account}', 4))`);
    for (const part of ['Watching', '1,284.55 NACREBalance', 'Ready soon63 NACRE', `Account${where.slice(0, 14)}`]) assert.ok(paid.tile.includes(part), `${part}: ${paid.tile}`);
    assert.equal(paid.tile.includes('Nothing yet'), false);
    assert.equal(paid.href, `#/blocks/${where}`, 'the wallet does not list it, the explorer shows it');
    assert.equal(await paid.page.run(`${cardOf('Last payments')}.querySelector('a.btn').getAttribute('href')`), paid.href);
    await paid.shot('tile-paid');
    await paid.end();
    // Only a watched one.
    const watched = await fresh({ keyless: 'watched' });
    for (const part of ['Watching', 'Balance', 'AccountCold storage']) assert.ok(watched.tile.includes(part), `${part}: ${watched.tile}`);
    assert.equal(watched.href, '#/wallet');
    await watched.end();
    // An account with its key here.
    const own = await fresh({});
    for (const part of ['Ready to spend', 'Accounts1']) assert.ok(own.tile.includes(part), `${part}: ${own.tile}`);
    assert.equal(own.tile.includes('Watching'), false);
    await own.end();
  },
  // Every amount has its unit. A long one is cut, and the exact one is one look away.
  async amounts() {
    const { page, open, shot, end } = await session();
    await open('home');
    const tile = name => `[...document.querySelectorAll('.tile')].find(item => item.querySelector('h2').textContent === '${name}')`;
    await page.wait(`(${PART})?.textContent.includes('Earned') && (${tile('Mining')})?.textContent.includes('Earned in all')`, 'the amounts');
    for (const [name, label, text, exact] of [['Wallet', 'Ready soon', '63 NACRE'], ['Mining', 'Earned in all', '26.85 NACRE', '26.852 NACRE']]) {
      const row = `[...(${tile(name)}).querySelectorAll('dl div')].find(item => item.firstChild.textContent === '${label}')`;
      assert.equal(await page.run(`(${row}).lastChild.textContent`), text);
      assert.equal(await page.run(`(${row}).querySelector('.cut')?.getAttribute('aria-label') ?? null`), exact ?? null, `${name}, ${label}`);
    }
    await page.run(`(${PART}).querySelector('.cut').focus()`);
    assert.equal(await page.run("document.querySelector('.tip:not([hidden])')?.textContent"), '0.01570586 NACRE', 'the exact amount');
    await shot('amount-exact');
    // On a phone the box stays on the screen, in one line.
    await page.on('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await page.run(`document.activeElement.blur(); (${PART}).querySelector('.cut').focus()`);
    const box = await page.run("(({ left, right, height }) => ({ left, right, height }))(document.querySelector('.tip').getBoundingClientRect())");
    assert.ok(box.left >= 8 && box.right <= 383 && box.height < 45, JSON.stringify(box));
    await page.on('Emulation.setDeviceMetricsOverride', { width: 1360, height: 900, deviceScaleFactor: 1.5, mobile: false });
    // No amount without a unit, on any screen that shows some.
    for (const path of ['home', 'wallet', 'wallet/earnings', 'wallet/scheduled', 'wallet/security', 'mining', 'mining/history', 'mining/stake', 'training/results']) {
      await open(path);
      const bare = await page.run("[...document.querySelectorAll('main :is(dd, td, b, small, strong, .figure, .sum)')].filter(node => t.seen(node) && !node.closest('.chart') && /(^|\\s)[\\d,]*\\.\\d{3,}$/.test(node.textContent.trim())).map(node => node.textContent)");
      assert.deepEqual(bare, [], path);
    }
    await end();
  },
  // Explanations are behind small icons next to a label: under the pointer, on a tap, with the keyboard and inside dialogs.
  async tips() {
    const { page, open, shot, end } = await session();
    await open('mining');
    assert.equal(await page.run("document.querySelectorAll('button .info, a .info, label .info, [title]').length"), 0, 'controls carry none');
    const icon = "[...document.querySelectorAll('main .stat')].find(item => item.textContent.includes('Blocks found')).querySelector('.info')";
    const place = await page.run(`(() => { const box = (${icon}).getBoundingClientRect(); return { x: box.left + box.width / 2, y: box.top + box.height / 2 }; })()`);
    await page.on('Input.dispatchMouseEvent', { type: 'mouseMoved', ...place });
    await page.wait("!document.querySelector('.tip').hidden && document.querySelector('.tip').textContent.includes('A restart keeps the count.')", 'the sentence');
    await shot('tip');
    await page.on('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 5, y: 5 });
    await page.wait("document.querySelector('.tip').hidden", 'the end of it');
    await page.run(`(${icon}).focus()`);
    await page.wait("!document.querySelector('.tip').hidden", 'the sentence by keyboard');
    await page.run('document.activeElement.blur()');
    // A dialog covers the page, so its tip belongs to the dialog.
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('ready to spend')", 'the send form');
    await page.run("document.querySelector('dialog[open] .info').focus()");
    await page.wait("document.querySelector('dialog[open] .tip')?.hidden === false && document.querySelector('.tip').textContent.includes('Everyone can read it')", 'the tip in the dialog');
    await shot('tip-dialog');
    await end();
  },
  // What mining pays stands behind the icon of its card, and the blocks this account found lead to the explorer.
  async earning() {
    const { page, open, shot, end } = await session();
    await open('mining');
    const why = await page.run('t.why()');
    for (const part of ['0.25 NACRE', 'one eighth', 'after 100 blocks', 'On the live network']) assert.ok(why.includes(part), `${part}: ${why}`);
    await page.wait(`${cardOf('Blocks you found')}?.querySelector('tbody tr')`, 'the blocks');
    const height = await page.run(`${cardOf('Blocks you found')}.querySelector('tbody a').textContent`);
    await page.run(`${cardOf('Blocks you found')}.querySelector('tbody a').click()`);
    await page.wait(`${cardOf(`Block ${height}`)}?.textContent.includes('You')`, 'the block in the explorer');
    await shot('found-block');
    await end();
  },
  async send() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('ready to spend')", 'the send form');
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
    for (const part of ['12.5 NACRE', to, '0.0010001 NACRE', '12.5010001 NACRE', 'Rent', 'Can be undoneNo']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.equal(await asked('wallet/send'), null, 'nothing is sent before the last button');
    await shot('send-review');
    // Closing the review costs nothing. The form keeps what was typed.
    await page.run("t.click('Deny', 'dialog.review')");
    await page.wait("t.top().includes('ready to spend')", 'the form again');
    assert.equal(await asked('wallet/send'), null, 'a closed review sends nothing');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the second review');
    await page.run("t.click('Send 12.5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Sent.')", 'the confirmation');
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
    await page.wait("t.top().includes('ready to spend')", 'the form for a second payment');
    await page.run(`t.set('To', '${to}'); t.set('Amount', '0.25'); t.click('Review')`);
    // Both would get the same number, so the second one waits for the block of the first.
    await page.wait("t.top().includes('Your last payment still waits for its block')", 'the wait for the first payment');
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
    await page.wait("t.top().includes('ready to spend')", 'the form for a large payment');
    const before = await page.run('t.checked.length');
    await page.run(`t.set('To', '${to}'); t.set('Amount', '199'); t.click('Review')`);
    await page.wait("t.top().includes('You can spend 174.75 NACRE more today')", 'the daily limit');
    assert.equal(await page.run('t.checked.length'), before, 'the node is not asked');
    await shot('send-limit');
    await end();
  },
  async name() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Send', 'main')");
    await page.wait("t.top().includes('ready to spend')", 'the send form');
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
    const find = async tx => { await page.run(`t.set('Their transaction', '${tx}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelector('form').requestSubmit()`); };
    const tag = async operation => Buffer.from((await asked(operation)).action, 'base64url');
    await open('wallet/scheduled');
    await page.run("t.click('Lock until a block')");
    await page.wait("t.top().includes('Unlock at block')", 'the lock form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '3'); t.set('Unlock at block', '60000'); t.click('Review')`);
    await page.wait("t.top().includes('Unlocks at')", 'the review');
    // The record is 98 + 121 bytes at 1000 a byte.
    for (const part of ['0.00219 NACRE', '3.00219004 NACRE']) assert.ok((await page.run('t.top()')).includes(part), `review shows ${part}: ${await page.run('t.top()')}`);
    assert.ok((await page.run('t.why()')).includes('Nobody can take it back'));
    await shot('lock-review');
    await page.run("t.click('Lock 3 NACRE')");
    await page.wait("t.top().includes('Give the transaction ID to everyone else in it')", 'the ID to pass on');
    assert.equal((await tag('wallet/time-lock'))[0], 9);
    await page.run("document.querySelector('dialog[open]').close()");

    node.tick();
    // A lock with a secret this page made. The hash follows the kind of hash.
    await page.run("t.click('Lock with a secret')");
    await page.wait("t.top().includes('Hash of the secret')", 'the secret form');
    const field = name => page.run(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === '${name}').htmlFor).value`);
    await page.run("t.click('Make a new secret')");
    await page.wait("t.top().includes('Save this secret now')", 'the secret');
    const secret = await page.run("document.querySelector('dialog[open] .copybox code').textContent");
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
    await page.wait(`t.top().includes('${secret}') && t.top().includes('Give the transaction ID')`, 'the secret once more');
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
    await page.wait("t.why().includes('Everyone can read it once this is sent')", 'the warning about the secret');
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
    assert.deepEqual(await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelectorAll('tbody tr .pill').length`), 4);
    node.settle('late lock tx');
    node.tick();
    await page.wait(`${row('8 NACRE')}?.textContent.includes('Settled')`, 'the settled lock', 12);
    await shot('lock-list');
    await page.run(`${row('8 NACRE')}.querySelector('.btn').click()`);
    await page.wait("t.top().includes('Settled')", 'the settled lock in full');
    assert.equal(await page.run("Boolean(t.button('Refund', document.querySelector('dialog[open]')))"), false, 'nothing is left to do with it');
    await page.run("document.querySelector('dialog[open]').close()");
    await find(named('late lock tx'));
    await page.wait("t.top().includes('Settled')", 'the same from its transaction');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async escrow() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet/scheduled');
    await page.run("t.click('Pay through escrow')");
    await page.wait("t.top().includes('Deadline block')", 'the escrow form');
    await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '40'); t.set('Who decides', '${'cd'.repeat(32)}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const [to, arbiter] = await page.run(`import('/format.js').then(f => ['${'ab'.repeat(32)}', '${'cd'.repeat(32)}'].map(who => f.address(who, 4)))`);
    for (const part of [to, arbiter, '0.0025 NACRE', 'Deadline', '30 days']) assert.ok((await page.run('t.top()')).includes(part), `review shows ${part}: ${await page.run('t.top()')}`);
    await shot('escrow-review');
    await page.run("t.click('Fund escrow 40 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/escrow-open')", 'the escrow');
    assert.equal(Buffer.from((await asked('wallet/escrow-open')).action, 'base64url')[0], 13);
    await page.wait("t.top().includes('Give the transaction ID')", 'the ID to pass on');
    await page.run("document.querySelector('dialog[open]').close()");
    // A decision about an escrow needs the main key, so this page shows it and offers nothing.
    const tx = createHash('sha256').update('escrow tx').digest('hex');
    await page.run(`t.set('Their transaction', '${tx}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelector('form').requestSubmit()`);
    await page.wait("t.top().includes('Waiting for a decision')", 'the escrow on the chain');
    assert.deepEqual(await page.run("[...document.querySelectorAll('dialog[open] .btn')].map(node => node.textContent)"), [], 'no control for it');
    assert.ok((await page.run('t.why()')).includes('signed with the main key'), 'and why');
    await shot('escrow');
    assert.deepEqual(await page.run("t.asked.filter(([url]) => /escrow-re/.test(url))"), [], 'the page never asks the node for it');
    await end();
  },
  async sides() {
    // This person controls both sides of a lock. Only one of the accounts has a session key here.
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    const named = text => createHash('sha256').update(text).digest('hex');
    const mine = await page.run(`import('/format.js').then(f => f.address('${node.account}', 4))`);
    const find = tx => page.run(`t.set('Their transaction', '${named(tx)}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelector('form').requestSubmit()`);
    const lines = "[...document.querySelectorAll('dialog[open] .line')].map(line => [line.querySelector('b').textContent + ', ' + line.querySelector('small').textContent, [...line.querySelectorAll('button.btn')].map(node => node.textContent)])";
    node.both();
    await open('wallet/scheduled');
    await find('secret lock tx');
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock');
    assert.deepEqual(await page.run(lines), [['Cold storage, Locked it', ['Release']], ['Operator, Recipient', ['Release']]], 'one offer for each account');
    await shot('lock-both');
    // The first one has no key. The second one can still do it.
    await page.run("document.querySelectorAll('dialog[open] .line button.btn')[0].click()");
    await page.wait("t.top().includes('Payments from this page are off')", 'the account without a key');
    await page.run("[...document.querySelectorAll('dialog[open]')].forEach(node => node.close())");
    await find('secret lock tx');
    await page.wait("t.top().includes('Waiting for the secret')", 'the lock again');
    await page.run("document.querySelectorAll('dialog[open] .line button.btn')[1].click()");
    await page.wait("t.top().includes('Written as')", 'the release form');
    await page.run("t.set('Written as', 'plain'); t.set('Secret', 'open sesame'); t.click('Review')");
    await page.wait("t.why().includes('Everyone can read it once this is sent')", 'the review');
    assert.ok((await page.run('t.top()')).includes(`Paid by${mine}`), 'the recipient pays for it');
    await page.run("t.click('Release', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/claim')", 'the release');
    assert.equal((await asked('wallet/claim')).submit.sender, node.account);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async receipts() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    const named = text => createHash('sha256').update(text).digest('hex');
    const find = tx => page.run(`t.set('Their transaction', '${named(tx)}'); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Locked money').querySelector('form').requestSubmit()`);
    const made = await page.run(`import('/hash.js').then(all => all.objectId('${named('time lock tx')}', 0, 4))`);
    const shows = async () => ({ id: await page.run(`Boolean(document.querySelector('dialog[open] [data-value^="${made}"]'))`), act: await page.run("Boolean(t.button('Release', document.querySelector('dialog[open]')))"), failed: await page.run("t.top().includes('Failed')") });
    await open('wallet/scheduled');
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
    await page.wait("t.top().includes('Not known yet whether it worked')", 'the unknown outcome');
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
    await page.wait("t.top().includes('Failed, nothing was started')", 'the failure');
    assert.equal(await page.run("t.top().includes('Not known yet')"), false);
    await end();
  },
  async swap() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet/scheduled');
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
    await page.wait("t.top().includes('Trac Network is not set up')", 'the missing setup');
    await shot('swap-setup');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async halted() {
    for (const [kind, title] of [['superior-history', 'The other version'], ['proven-error', 'Wrong block']]) {
      const { node, page, open, shot, end } = await session({ served: 'today' });
      await open('home');
      node.halt(kind);
      const main = "document.querySelector('main').textContent";
      await page.wait(`${main}.includes('Stopped at block')`, 'the stop', 12);
      const text = await page.run(main);
      for (const part of [title, kind === 'proven-error' ? 'Last good block' : 'Last block they share', 'Final here', 'Someone has to choose on this computer']) assert.ok(text.includes(part), `${kind} shows ${part}: ${text}`);
      // Both versions with their whole IDs to compare. The page offers no choice of its own, and no command.
      const { selected, alternative } = await page.run("import('/state.js').then(s => s.node.status.finality_conflict)");
      const ids = await page.run("[...document.querySelectorAll('main table .id')].map(node => node.dataset.value)");
      for (const { block_id: block } of [selected, alternative]) assert.ok(ids.includes(block), `${kind} shows ${block}`);
      assert.equal(/nacre |--/.test(text), false, text);
      assert.equal(await page.run("document.querySelector('.chain').textContent.includes('Stopped')"), true);
      await shot(`halted-${kind}`);
      await open('mining');
      await open('settings');
      assert.equal(await page.run("t.button('Stop Nacre').disabled"), false);
      await end();
    }
  },
  async outcomes() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('advanced/improvements');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'How they ended')";
    await page.wait(`${card}?.textContent.includes('Still open')`, 'the outcomes');
    const text = await page.run(`${card}.textContent`);
    // 37 edits have ended: 27 landed, 6 missed, 4 were cancelled. One is open.
    for (const part of ['27 of 37', 'Too late', 'Cancelled']) assert.ok(text.includes(part), `the card shows ${part}: ${text}`);
    await page.run(`${card}.scrollIntoView()`);
    await shot('outcomes');
    // A switch takes one of them away. It stays findable, with what is known about it.
    node.undo();
    node.tick();
    await page.wait(`${card}.textContent.includes('No longer in the chain')`, 'the undone edit', 15);
    await page.run(`${card}.querySelector('.paged .btn').click()`);
    await page.wait("t.top().includes('The newest blocks changed')", 'its evidence');
    await shot('undone');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async landing() {
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('advanced/improvements');
    // A landed edit that this node knows from the chain only.
    const commit = await page.run("import('/api.js').then(async api => (await api.collect('work/my-edits', { account: sessionStorage.getItem('nacre-payout') }, 400)).find(row => row.kind === 'landed').id)");
    await page.run(`import('/edits.js').then(edits => edits.showEdit('${commit}'))`);
    await page.wait("t.top().includes('Reward2.17 NACRE')", 'the landing');
    // The next block brings another branch. Its answers take a while, and what the last block said goes at once.
    await page.run("t.hold('work/parent-status')");
    node.tick();
    await page.wait("t.held.get('/v1/work/parent-status').waiting === 1", 'the reads of the new block', 12);
    assert.deepEqual(await page.run("['Reward', 'Better by', 'Accepted'].filter(text => t.top().includes(text))"), [], 'nothing of the last block is left');
    await shot('landing-reading');
    // That answer still says landed. The switch comes before it arrives, so it is an answer about an earlier block.
    node.erase(commit);
    node.tick();
    await page.wait("t.held.get('/v1/work/parent-status').waiting === 2", 'the reads of the branch', 12);
    await page.run("t.free('work/parent-status')");
    await page.wait("t.top().includes('No longer in the chain')", 'the state off the chain');
    await new Promise(resolve => setTimeout(resolve, 400));
    assert.deepEqual(await page.run("['Reward', 'Better by', 'Decided', 'Ready'].filter(text => t.top().includes(text))"), []);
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
    await open('advanced/improvements');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Check before you enter')";
    await page.wait(`${card}?.textContent.includes('Up to date')`, 'the builds', 15);
    await page.run(`t.button('Check', ${card}).click()`);
    const ask = async () => { await page.run("t.click('Check it', 'dialog[open]')"); await page.wait("t.why().includes('costs nothing')", 'the question'); };
    const offered = () => page.run("t.top().includes('Your agent can enter it now') || t.top().includes('The network would take it')");
    const later = () => new Promise(resolve => setTimeout(resolve, 1200));
    // Another tip while the check runs. Its answer comes later and is dropped.
    await ask();
    await page.run("t.hold('jobs/status'); t.click('Check it', 'dialog.review')");
    await page.wait("t.held.get('/v1/jobs/status').waiting === 1", 'the running check');
    await page.run("t.set('Tips in its block', '0.7')");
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
    await open('advanced/improvements');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Check before you enter')";
    await page.wait(`${card}?.textContent.includes('Up to date')`, 'the build behind 120 other jobs', 20);
    assert.equal(await page.run(`[...${card}.querySelectorAll('button')].filter(node => node.textContent === 'Check').length`), 2);
    assert.ok(await page.run("t.asked.some(([url, input]) => url === '/v1/jobs/list' && input.cursor)"), 'the next page was read');
    await end();
  },
  async review() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/improvements');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Check before you enter')";
    await page.wait(`${card}?.textContent.includes('Up to date')`, 'the builds', 15);
    await page.run(`t.button('Check', ${card}).click()`);
    await page.wait("t.top().includes('Tips in its block')", 'the check form');
    await page.run("t.set('Tips in its block', '0.5'); t.click('Check it', 'dialog[open]')");
    await page.wait("t.why().includes('costs nothing')", 'the question');
    assert.equal(await asked('work/check-local'), null, 'nothing runs before the last button');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('The network would take it')", 'the verdict');
    const { source, payload, proposed_tips: tips } = await asked('work/check-local');
    assert.deepEqual([payload.type, tips, 'at' in source], ['EditPayload', '50000000', true]);
    await page.wait("t.top().includes('Your agent can enter it now')", 'the next step');
    const text = await page.run('t.top()');
    for (const part of ['1,180,000,000,000', '0.84 NACRE', '1.04 NACRE', 'Needs a stake', 'Test of the round from block', '12 checked', 'Kinds of task', 'Payload bytes24,006', 'fits score allowanceYes']) assert.ok(text.includes(part), `the report shows ${part}: ${text}`);
    await page.run("document.querySelector('dialog[open] .notice.ok').scrollIntoView()");
    await shot('review-growth');
    // Another tip needs another check, and so does another block.
    await page.run("t.set('Tips in its block', '0.6')");
    await page.wait("t.top().includes('The tips changed.')", 'the dropped report');
    assert.equal(await page.run("t.top().includes('Your agent can enter it now')"), false);
    await page.run("t.click('Check it', 'dialog[open]')");
    await page.wait("t.why().includes('costs nothing')", 'the second question');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('Your agent can enter it now')", 'the second report');
    node.tick();
    await page.wait("t.top().includes('A new block arrived.')", 'the outdated report', 12);
    await shot('review-outdated');
    await page.run("document.querySelector('dialog[open]').close()");
    // A build the rules refuse, on an older block.
    await page.run(`[...${card}.querySelectorAll('button')].filter(node => node.textContent === 'Check').at(-1).click()`);
    await page.run("t.click('Check it', 'dialog[open]')");
    await page.wait("t.why().includes('costs nothing')", 'the question about the older build');
    await page.run("t.click('Check it', 'dialog.review')");
    await page.wait("t.top().includes('The network would refuse it')", 'the refusal');
    assert.equal(await page.run("t.top().includes('Your agent can enter it now')"), false);
    await end();
  },
  async planned() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/questions');
    await page.run("t.click('Next one')");
    await page.wait("document.querySelector('main').textContent.includes('Opens with the next block')", 'the next trial');
    const plan = await asked('exam/plan');
    assert.equal(Number(plan.start), Number(plan.source.at.height) + 1, 'seen from the block right before it');
    // The details and the costs belong to that same block.
    for (const name of ['exam/plan-view', 'compute/budget']) assert.deepEqual([(await asked(name)).source.at, (await asked(name)).start], [plan.source.at, plan.start], name);
    const text = await page.run("document.querySelector('main').textContent");
    for (const part of ['2 of 3 on', 'Scale 2', 'Enter until', 'Testing from', '41,800,000,000', '16,384 in', '512 in', 'Off']) assert.ok(text.includes(part), `the plan shows ${part}: ${text}`);
    await shot('plan');
    // At scale zero nothing generated earns credit, and its work is zero.
    node.scaleOff();
    await page.run("t.click('Next one')");
    await page.wait("[...document.querySelectorAll('main .kv')].some(node => node.textContent.startsWith('Written answers countNo'))", 'the credit switched off');
    // An open edit shows the exam it was registered for.
    await open('advanced/improvements');
    await page.run("[...document.querySelectorAll('tr')].find(row => row.textContent.includes('Open')).querySelector('.btn').click()");
    await page.wait("t.top().includes('Test of this round')", 'the exam of an edit');
    const { deadline } = await page.run(`import('/api.js').then(async api => api.call('work/parent-status', { commit: t.asked.filter(([url]) => url === '/v1/work/parent-status').at(-1)[1].commit, source: { head: true } }))`);
    assert.equal((await asked('exam/plan')).start, deadline.start, 'the start it was registered for');
    assert.equal(deadline.start, String(Number((await asked('exam/plan')).source.at.height) - 2));
    await page.run("document.querySelector('dialog[open] details').open = true");
    await shot('edit-exam');
    await end();
  },
  async tab() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet/scheduled');
    await page.run("t.click('Prepay a provider', 'main')");
    await page.wait("t.top().includes('Prepay a provider') && Boolean(document.querySelector('dialog[open] form'))", 'the tab form');
    const provider = await page.run("import('/format.js').then(f => f.address('ab'.repeat(32), 4))");
    await page.run(`t.set('Provider', '${provider}'); t.set('Deposit', '5'); t.set('Key', 'AAAA'); t.click('Review')`);
    await page.wait("t.top().includes('This is not a key for this')", 'the key error');
    const key = Buffer.concat([Buffer.from([0]), Buffer.alloc(1984, 9)]);
    await page.run(`t.set('Key', '${key.toString('base64url')}'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review');
    const text = await page.run('t.top()');
    // The record is 98 + 88 + 2 + 1985 bytes at 1000 a byte. BLAKE3 of the key names it.
    for (const part of ['5 NACRE', provider, '0.02173 NACRE', '5.02173009 NACRE', 'Can be closed from']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('tab-review');
    assert.equal(await asked('wallet/tab-open'), null, 'nothing is sent before the last button');
    await page.run("t.click('Prepay 5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Sent.')", 'the confirmation');
    const { submit, action } = await asked('wallet/tab-open');
    assert.deepEqual([submit.max_base_fee, submit.unit_limit], ['6', '1500000']);
    const expiry = Buffer.alloc(8);
    expiry.writeBigUInt64LE(BigInt(Number(submit.at.height) + 1008));
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `24${'ab'.repeat(32)}0065cd1d${'00'.repeat(12)}${expiry.toString('hex')}c10f${key.toString('hex')}`);
    node.tick();
    // A running tab takes more money, an ended one waits, and an old one closes.
    const rows = "[...document.querySelectorAll('.line')].filter(node => node.textContent.startsWith('Provider', 6) || node.textContent.includes('NACREProvider '))";
    assert.deepEqual(await page.run(`${rows}.map(node => [node.querySelector('.pill').textContent, [...node.querySelectorAll('.btn')].map(item => item.textContent).join()])`), [['Open', 'Add'], ['Ended', ''], ['Can be closed', 'Close it']]);
    await page.run("t.click('Add', 'main')");
    await page.wait("t.top().includes('Add to a prepaid balance')", 'the top-up form');
    await page.run("t.set('Amount', '1'); t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the top-up review');
    await page.run("t.click('Add 1 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-top-up')", 'the top-up');
    assert.equal(Buffer.from((await asked('wallet/tab-top-up')).action, 'base64url')[0], 37);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    node.tick();
    await page.run("t.click('Close it', 'main')");
    await page.wait("t.top().includes('Close a prepaid balance')", 'the close form');
    await page.run("t.click('Review')");
    await page.wait("t.top().includes('Highest fees')", 'the close review');
    await shot('tab-close');
    await page.run("t.click('Close it', 'dialog.review')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-close')", 'the close');
    const close = await asked('wallet/tab-close');
    assert.equal(Buffer.from(close.action, 'base64url').length, 33);
    await end();
  },
  async prepay() {
    const { page, open, shot, end } = await session({ served: 'today' });
    await open('advanced/answers');
    await page.run("t.click('Prepay', 'main')");
    // This page has a session key for one account, so there is nothing to choose.
    await page.wait("t.top().includes('Prepay a provider') && Boolean(document.querySelector('dialog[open] form'))", 'the tab form');
    assert.match(await page.run("[...document.querySelectorAll('dialog[open] input')][0].value"), /^pnacre1/);
    await shot('tab-form');
    await end();
  },
  async report() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/checks');
    const again = async position => {
      await page.run(`[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Report a wrong score').querySelector('input').id = 'report-block'`);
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
    await page.wait("t.top().includes('The report is sent')", 'the receipt');
    assert.deepEqual(await asked('chain/relay-dispute'), await asked('verify/dispute'), 'the sent proof is the checked one');
    assert.equal((await asked('chain/item-proof')).at.height, '51000');
    await shot('report-sent');
    await end();
  },
  async proof() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/checks');
    const pick = (type, bytes) => page.run(`(() => {
      const card = [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Check a proof');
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
    await open('wallet/security');
    await page.run("t.click('Check my balance')");
    await page.wait("t.top().includes('This balance is right')", 'the balance check');
    await shot('balance-check');
    await end();
  },
  async publish() {
    const { page, open, asked, shot, end } = await session({ scene: 'trouble' });
    await open('advanced/publish');
    const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === '${title}')`;
    await page.run(`${card('Release a version')}.querySelector('[type=checkbox]').click(); t.click('Build release')`);
    await page.wait("document.querySelector('main').textContent.includes('This node may not publish models.')", 'the refusal');
    await page.run(`${card('Release a version')}.querySelector('[type=checkbox]').click(); t.click('Build release')`);
    await page.wait("t.top().includes('PublishedNo')", 'the release');
    assert.deepEqual(Object.keys(await asked('model/release')), ['source', 'publish']);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
    const other = await session();
    await other.open('advanced/publish');
    await other.page.run(`t.set('From block', '51000'); ${card('Difference between two versions')}.querySelector('[type=checkbox]').click(); t.click('Build patch')`);
    await other.page.wait("t.top().includes('model-publications/')", 'the patch');
    const { from, to, publish } = await other.asked('model/patch');
    assert.deepEqual([from.height, Number(to.height) > 51000, publish], ['51000', true, true]);
    await other.shot('patch');
    await other.end();
  },
  async budgetless() {
    // What this page may not do is not there or says so, with the missing names behind the icon. The node is asked nothing.
    const { page, open, shot, end } = await session({ served: 'today', without: ['bounty/open', 'bounty/settle', 'node/logs', 'wallet/time-lock'] });
    await open('advanced/log');
    await page.wait("document.querySelector('main').textContent.includes('Not allowed on this page') && t.why().includes('node/logs')", 'the missing permission');
    await shot('not-allowed');
    await open('advanced/bounties');
    assert.equal(await page.run("Boolean(t.button('Open a bounty'))"), false);
    await open('wallet/scheduled');
    await page.wait("t.why().includes('wallet/time-lock')", 'the missing lock permission');
    await open('advanced/functions');
    await page.run("t.set('Find a function', 'node/logs')");
    assert.equal(await page.run("document.querySelector('.ops .pill').textContent"), 'Not allowed here');
    await end();
  },
  async logs() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/log');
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
    const main = "document.querySelector('main').textContent";
    await open('home');
    node.rules('coming');
    await page.wait(`${main}.includes('New network rules from block')`, 'the accepted upgrade', 12);
    assert.equal(await page.run("document.querySelector('.chain').textContent.includes('In sync')"), true, 'known rules are no problem');
    node.rules('lacking');
    await page.wait(`${main}.includes('Nacre needs an update') && ${main}.includes('Otherwise this node stops there')`, 'the warning', 12);
    assert.equal(await page.run("document.querySelector('.chain').textContent.includes('Needs attention')"), true);
    await shot('upgrade-lacking');
    node.rules('stopped');
    await page.wait(`${main}.includes('Until then you can only look')`, 'the stop', 12);
    assert.equal(await page.run("/nacre [a-z]+ [a-z]|--[a-z]/.test(document.querySelector('main').innerText)"), false, 'no command');
    await shot('upgrade-stopped');
    // Nothing that writes to the chain can be pressed. Reading goes on.
    const off = async (path, ...names) => { await open(path); for (const name of names) assert.equal(await page.run(`t.button('${name}', document.querySelector('main'))?.disabled`), true, `${name} is off`); };
    await off('wallet', 'Send');
    await off('wallet/scheduled', 'Pay over time', 'Lock until a block', 'Prepay a provider');
    await shot('upgrade-wallet');
    await off('advanced/bounties', 'Open a bounty');
    await off('advanced/improvements', 'Review');
    await off('settings/updates', 'Save vote');
    assert.equal(await page.run("t.button('Details').disabled"), false);
    // A request from another place in the page is refused by the node and explained.
    const why = await page.run("Promise.all([import('/api.js'), import('/ui.js')]).then(([api, ui]) => api.call('node/sync').catch(error => ui.explain(error).title))");
    assert.equal(why, 'Nacre needs an update.');
    assert.equal(await asked('wallet/send'), null);
    node.rules('refused');
    await open('home');
    await page.wait(`${main}.includes('This node goes its own way from block')`, 'the refused upgrade', 12);
    assert.ok((await page.run(main)).includes('This node is on its own version of the chain'));
    await open('wallet');
    assert.equal(await page.run("t.button('Send', document.querySelector('main')).disabled"), false, 'the controls are back');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async combined() {
    // The sentences of the node, moved to a block that is still to come here.
    const { warnings: say } = JSON.parse(readFileSync(new URL('records.json', import.meta.url), 'utf8').replaceAll('10081', '52366'));
    const split = 'ab'.repeat(32);
    const main = "document.querySelector('main').textContent";
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('home');
    // The work check is being prepared, and the node has more to say in the same text.
    const pending = say.known.find(text => text.startsWith('Protected work remains pending.'));
    assert.ok(pending);
    node.say([say.known[1], say.lacking, `Selected split ${split}.`, pending, say.yours, 'The clock is off by 90 seconds.'].join(' '));
    await page.wait(`${main}.includes('Getting ready to check blocks')`, 'the first warning', 12);
    const text = await page.run(main);
    for (const part of ['Install it before block 52,366', 'This node is on its own version of the chain', split, 'Training work is still open', '7 of your requests are not settled yet', 'The clock is off by 90 seconds.']) assert.ok(text.includes(part), `Home shows ${part}: ${text}`);
    await shot('combined');
    // Between two final histories the page shows the same next to the choice.
    node.halt('superior-history');
    await page.wait(`${main}.includes('Stopped at block')`, 'the stop', 12);
    const stopped = await page.run(main);
    for (const part of ['Someone has to choose on this computer', 'Install it before block 52,366', split, 'The clock is off by 90 seconds.']) assert.ok(stopped.includes(part), `the stop shows ${part}: ${stopped}`);
    // So does the read-only stop.
    node.halt(null);
    node.say([say.known[2], say.stopped, `Selected split ${split}.`, 'The clock is off by 90 seconds.'].join(' '));
    await page.wait(`${main}.includes('Until then you can only look')`, 'the read-only stop', 12);
    const reading = await page.run(main);
    for (const part of ['Block checks could not start', split, 'The clock is off by 90 seconds.']) assert.ok(reading.includes(part), `the read-only stop shows ${part}: ${reading}`);
    // A sentence of the node that names a command is not repeated.
    node.say('The clock is off by 90 seconds. Run nacre node start again.');
    await page.wait(`!${main}.includes('Until then you can only look')`, 'the next warning', 12);
    assert.ok((await page.run(main)).includes('The clock is off by 90 seconds.') && !(await page.run(main)).includes('nacre node'));
    await end();
  },
  async follow() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('settings/connection');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Sync')";
    await page.wait(`${card}?.textContent.includes('In sync')`, 'a follower of someone else');
    node.idle('waiting-for-peer');
    await page.wait(`${card}.textContent.includes('once another computer connects')`, 'the reason', 15);
    assert.equal(await page.run(`Boolean(t.button('Start syncing', ${card}))`), false, 'starting it again would not help');
    node.idle('not-started');
    await page.wait(`t.button('Start syncing', ${card})`, 'the start', 15);
    await shot('follow');
    await page.run("t.click('Start syncing')");
    await page.wait(`${card}.textContent.includes('Keeping in sync')`, 'its job', 12);
    assert.deepEqual(await asked('node/sync'), {});
    await end();
  },
  async archive() {
    // A light node shows the archives it asks, and what each one says.
    const { page, open, shot, end } = await session({ served: 'today', kind: 'sampler' });
    await open('advanced/node');
    await page.wait("document.querySelector('main').textContent.includes('archive-three')", 'the archives');
    const text = await page.run("[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Archives').textContent");
    for (const part of ['Has all dataNo', 'Can share itYes', 'Checked by itselfYes', 'No answer']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    await shot('archives');
    await end();
  },
  async ownkey() {
    // The tab key can come from the node. It is made once and offered again until a tab uses it.
    const { node, page, open, again, asked, shot, end } = await session({ served: 'today' });
    await open('wallet/scheduled');
    const fill = async () => {
      await page.run("t.click('Prepay a provider', 'main')");
      await page.wait("t.why().includes('Leave this empty and the node makes one')", 'the tab form');
      await page.run(`t.set('Provider', '${'ab'.repeat(32)}'); t.set('Deposit', '5'); t.click('Review')`);
      await page.wait("t.top().includes('Kept by this node')", 'the review');
      assert.equal(await page.run("document.querySelector('dialog.review .sum + .notice b').textContent"), 'Paid answers are not open yet', 'a tab is of no use while the service is closed, and that comes first');
    };
    await fill();
    await shot('tab-own-key');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    await fill();
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/serve/tab-key-create').length"), 1, 'an unused key is offered again');
    await page.run("t.click('Prepay 5 NACRE')");
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Sent.')", 'the tab');
    const action = Buffer.from((await asked('wallet/tab-open')).action, 'base64url');
    assert.equal(action.subarray(-1985).toString('hex'), Buffer.concat([Buffer.from([0]), Buffer.alloc(1984, 11)]).toString('hex'));
    // The node lists the key as unused until the tab is on the chain. The page does not take it twice, not even after it was loaded again.
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    await again();
    node.tick();
    await fill();
    await page.run("t.click('Prepay 5 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/wallet/tab-open')", 'the second tab');
    assert.equal(Buffer.from((await asked('wallet/tab-open')).action, 'base64url').at(-1), 12, 'another key');
    // An answer that got lost leaves open whether the tab went out. Its key counts as sent.
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    node.tick();
    await fill();
    await page.run(`{ const real = window.fetch; window.fetch = async (url, options) => { const reply = await real(url, options); if (String(url).endsWith('wallet/tab-open') && options.headers['X-Nacre-Consent']) { window.fetch = real; throw new TypeError('lost'); } return reply; }; t.click('Prepay 5 NACRE'); }`);
    await page.wait("t.top().includes('It may have gone out all the same.')", 'the lost answer');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    node.tick();
    await fill();
    await page.run("t.click('Prepay 5 NACRE')");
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
    await open('advanced/bounties');
    await page.run("t.click('Open a bounty')");
    await page.wait("t.top().includes('Smallest gain that counts')", 'the form');
    const value = name => page.run(`document.getElementById([...document.querySelectorAll('dialog[open] label')].find(node => node.textContent === '${name}').htmlFor).value`);
    const next = node.height() + 1;
    // Edits land 18 blocks after they start, and the test has 16 more.
    assert.deepEqual([await value('Open until block'), await value('Show the test by block'), await value('Most work to score it')], [String(next + 26), String(next + 34), '4000000000000000']);
    assert.ok((await page.run('t.why()')).includes('The next block takes at most 4,000,000,000,000,000.'));
    await page.run("t.set('Reward', '25'); t.set('Smallest gain that counts', '1200')");
    for (const [text, says] of [['[[1,2,3]]', 'needs at least 129'], ['words', 'This is not a bounty test'], [JSON.stringify([Array(129).fill(154880)]), 'This is not a bounty test'], [JSON.stringify(Array(2).fill(Array(2049).fill(1))), 'can have 4,096 tokens']]) {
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
    for (const part of ['25 NACRE', '0.00589 NACRE', 'First result at', 'Open until', 'Show the test by', '3,900,000,000,000,000']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.ok((await page.run('t.why()')).includes('Keep the test file'));
    await shot('bounty-review');
    await page.run("t.click('Open bounty with 25 NACRE')");
    await page.wait("t.top().includes('Bounty sent') && t.top().includes('Keep the test file')", 'the bounty');
    const { submit, action } = await asked('bounty/open');
    const bytes = Buffer.from(action, 'base64url');
    assert.deepEqual([bytes[0], bytes.length, bytes.readBigUInt64LE(1), bytes.readBigUInt64LE(65), bytes.readBigUInt64LE(73), bytes.readBigUInt64LE(81)], [22, 89, 2500000000n, 1200n, BigInt(next + 26), BigInt(next + 34)]);
    assert.equal(submit.valid_until, String(next + 8), 'it expires before its dates stop fitting');
    assert.ok(!JSON.stringify(await page.run('t.checked')).includes(good), 'the test stays in the browser');
    await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
    node.tick();
    // Each state offers only what the next block takes.
    const details = async (name, state) => {
      await page.run(`[...document.querySelectorAll('main tr')].find(row => row.querySelector('[data-value^="${sha(`bounty ${name}`)}"]')).querySelector('.btn').click()`);
      await page.wait(`t.top().includes('${state}')`, state);
      return page.run("['Show the test', 'Pay it out'].filter(name => t.button(name))");
    };
    assert.deepEqual(await details('open', 'Test can be shown'), []);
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
    await page.wait("t.top().includes('Matches')", 'the right test');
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
    for (const part of ['2,400 points', '1,200 points', '6.66666667 NACRE', '3.33333334 NACRE']) assert.ok(table.includes(part), `shares show ${part}: ${table}`);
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
    assert.ok((await page.run('t.top()')).includes('Goes back to whoever funded it'));
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('400')));
    await end();
  },
  async write() {
    // A test written as text. The node makes the tokens, the person keeps the file.
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/bounties');
    await page.run(`window.saved = []; const make = URL.createObjectURL; URL.createObjectURL = blob => { blob.text().then(raw => saved.push(raw)); return make.call(URL, blob); }; true`);
    await page.run("t.click('Open a bounty')");
    await page.wait("t.button('Write one from text')", 'the form');
    await page.run("t.click('Write one from text')");
    await page.wait("t.why().includes('Use texts the model gets wrong')", 'the writer');
    const add = async text => page.run(`t.set('Text', ${JSON.stringify(text)}); t.click('Add this text')`);
    await add('too short');
    await page.wait("t.top().includes('It has 3 word pieces and needs at least 129.')", 'the short text');
    // Spaces at the ends are part of a text.
    await add(`${'word '.repeat(120)}`);
    await page.wait("t.top().includes('Text 1')", 'the first text');
    assert.equal((await asked('bounty/tokenize')).text.length, 600);
    await add('x'.repeat(16000));
    await page.wait("t.top().includes('It has 4,000 word pieces, and 3,946 are left')", 'the text that does not fit');
    // The local limit above and the node's byte limit share the first sentence.
    await add('\u00e9'.repeat(8193));
    await page.wait("t.top().includes('Use at most 16,384 UTF-8 bytes.') && !t.button('Add this text').disabled", 'the text the node refuses');
    await add('z'.repeat(520));
    await page.wait("t.top().includes('280 of 4,096 word pieces, 2 of 16 texts')", 'both texts');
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
    await open('advanced/improvements');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Fees at risk')";
    await page.wait(`${card}?.textContent.includes('Can still be lost')`, 'the group');
    const text = await page.run(`${card}.textContent`);
    for (const part of ['There may be more', '1 link is unknown', 'Can still be lost', 'Lost for certain']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    const sent = await asked('work/predicted-risk');
    assert.deepEqual([sent.attempts.length, sent.attempts[0].depends_on, sent.complete], [1, null, false], 'the page claims nothing it does not know');
    await page.run(`${card}.scrollIntoView()`);
    await shot('risk');
    // Another model won. The deadline and the burned fee stay, and nothing is retried by itself.
    node.miss('busy');
    node.tick();
    await page.wait(`${card}.textContent.includes('Another model won.')`, 'the missed prediction', 15);
    const missed = await page.run(`${card}.textContent`);
    assert.ok(/paid, decided in/.test(missed) && missed.includes('Cannot win'), missed);
    await page.run(`${card}.scrollIntoView()`);
    await shot('risk-missed');
    assert.deepEqual(await page.run("t.asked.filter(([url]) => /work\\/commit/.test(url))"), []);
    await end();
  },
  async opening() {
    // The list of own questions says what has to be done until when.
    const { page, open, shot, end } = await session({ served: 'today' });
    const sha = text => createHash('sha256').update(text).digest('hex');
    const row = id => `[...document.querySelectorAll('main tr')].find(row => row.querySelector('[data-value^="${id}"]'))`;
    const show = async id => { await page.run(`document.querySelectorAll('dialog[open]').forEach(node => node.close()); ${row(id)}.querySelector('.btn').click()`); await page.wait("document.querySelector('dialog[open] .line')", 'the question'); return page.run('t.top()'); };
    await open('advanced/questions');
    const post = 'ab'.repeat(32);
    await page.wait(row(post), 'the questions');
    for (const [id, text] of [[post, 'Now, until block 51,236'], [sha('returned'), 'Nothing to do'], [sha('fresh post'), 'Waiting for a block']]) assert.ok((await page.run(`${row(id)}.textContent`)).includes(text), text);
    assert.ok((await show(post)).includes('Deposit is lost atBlock 51,250'));
    await shot('question-own');
    assert.ok((await show(sha('failed opening'))).includes('Last try to show itBlock 51,234'));
    assert.ok((await show(sha('returned'))).includes('Deposit comes back atBlock 51,350'));
    await end();
  },
  // An account made here can receive and mine. Paying from it takes a key of this page, so the page says that it is off and offers the way there.
  async payless() {
    const { page, open, asked, shot, end } = await session();
    await open('wallet');
    assert.equal(await page.run("Boolean(t.button('Send', document.querySelector('main'))) && !document.querySelector('main').textContent.includes('Payments from this page are off')"), true, 'the account with a key can pay');
    await page.run("t.click('New account', 'main')");
    await page.wait("t.top().includes('Wallet password')", 'the form');
    await page.run("t.set('Name', 'Savings'); t.set('Wallet password', 'one'); t.set('Password again', 'one'); t.click('Make account', 'dialog[open]')");
    await page.wait("t.top().includes('Make this account?')", 'the question');
    assert.ok((await page.run('t.top()')).includes('Payments from this page OffYou can set them up later'), await page.run('t.top()'));
    assert.ok((await page.run('t.why()')).includes('You approve it once with your wallet password'));
    await shot('account-review');
    await page.run("t.click('Make account', 'dialog[open]')");
    await page.wait(`${cardOf('Balance')}?.textContent.includes('Payments from this page are off')`, 'the state of the new account', 12);
    assert.deepEqual(await asked('wallet/new-account'), { label: 'Savings', password: 'one' });
    const text = await page.run("document.querySelector('main').innerText");
    assert.equal(/\bnacre [a-z]+ [a-z]|--[a-z]|terminal/i.test(text), false, 'no command');
    assert.deepEqual(await page.run(`['Send', 'Receive', 'Request payment'].map(name => Boolean(t.button(name, ${cardOf('Balance')})))`), [false, true, true]);
    assert.equal(await page.run(`${cardOf('Balance')}.querySelector('select')`), null);
    assert.ok((await page.run('t.why()')).includes('You approve it once with your wallet password'));
    assert.ok(await page.run(`Boolean(t.button('Set up payments from this page', ${cardOf('Balance')}))`), 'the way out');
    await shot('account-payless');
    await open('wallet/security');
    await page.wait(`${cardOf('Spending keys')}?.textContent.includes('Payments from this page are off')`, 'the same words with the keys');
    await page.wait(`${cardOf('Training machines')}?.textContent.includes('No computer trains for this account yet')`, 'the same for training');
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
    await page.wait("t.top().includes('ready to spend')", 'the send form');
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
    await open('settings');
    await page.run("t.click('Stop Nacre')");
    await page.wait("t.top().includes('Stop the node?')", 'the question');
    await shot('stop');
    await page.run("t.click('Cancel', 'dialog[open]')");
    assert.equal(await asked('node/stop'), null);
    await page.run("t.click('Stop Nacre')");
    await page.run("t.click('Stop node', 'dialog[open] footer')");
    await page.wait("document.querySelector('.gate')?.textContent.includes('Nacre is stopped')", 'the end screen');
    await shot('stopped');
    await end();
  },
  async busy() {
    const { page, open, shot, end } = await session({ scene: 'trouble' });
    await open('settings');
    await page.run("t.click('Stop Nacre'); t.click('Stop node', 'dialog[open] footer')");
    await page.wait("t.top().includes('The node keeps running') && t.top().includes('is open until block')", 'the reason');
    await shot('stop-busy');
    // The refused stop is the one expected network error.
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async jobs() {
    const { page, open, asked, shot, end } = await session();
    await open('advanced/checks');
    await page.run("t.set('Block', '51000'); t.set('How much', 'all'); t.click('Check block')");
    await page.wait("document.querySelector('.toast')?.textContent === 'Check of block 51,000 started'", 'the start message');
    assert.deepEqual(await asked('verify/block'), { source: { height: '51000' }, check: 'all' });
    await page.run("document.querySelector('[aria-label=Tasks]').click()");
    await page.wait("t.top().includes('Check of block 51,000')", 'the job list');
    await shot('jobs');
    await page.run("t.click('View result', 'dialog.sheet')");
    await page.wait("t.top().includes('Valid')", 'the result');
    await shot('job-result');
    await end();
  },
  async edit() {
    const { page, open, shot, end } = await session();
    await open('advanced/improvements');
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Entry fee')", 'the edit');
    assert.ok((await page.run('t.top()')).includes('Another test got worse'), 'the reason an edit cannot land');
    await new Promise(resolve => setTimeout(resolve, 300));
    await shot('edit');
    await end();
  },
  async serving() {
    // Nobody set up a provider here, and nothing is offered that cannot work.
    const { page, open, asked, shot, end } = await session({ scene: 'empty' });
    await open('advanced/answers');
    await page.wait("document.querySelector('main').textContent.includes('Not set up')", 'the missing provider');
    assert.equal(await page.run("Boolean(t.button('Start answering'))"), false);
    await shot('serve-no-provider');
    assert.equal(await asked('serve/start'), null);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async closed() {
    // The networks of today: the node refuses paid answers, and the page says so before anyone fills in a form.
    const { page, open, shot, end } = await session({ served: 'today' });
    await open('advanced/answers');
    const main = "document.querySelector('main').textContent";
    await page.wait(`${main}.includes('The network has not turned on paid answers.')`, 'the closed service');
    assert.deepEqual(await page.run("['Start answering', 'Change prices', 'Stop answering', 'Review', 'Ask an outside checker'].filter(name => t.button(name, document.querySelector('main')))"), []);
    // What can be read is still there.
    for (const part of ['0.2 NACRE', 'Not open yet', 'Who answers questions']) assert.ok((await page.run(main)).includes(part), `shows ${part}`);
    await shot('serve-closed');
    const asked = "t.checked.filter(([url]) => url.startsWith('/v1/serve/')).length + t.asked.filter(([url]) => /serve\\/(start|request|stop)/.test(url)).length";
    assert.equal(await page.run(asked), 1, 'one check, and nothing is started');
    await open('home');
    await open('advanced/answers');
    assert.equal(await page.run(asked), 1, 'the answer holds');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async unsure() {
    // The approval of this page leaves out every request that could tell whether paid answers are open.
    const probes = ['serve/request', 'serve/set-price', 'serve/start'];
    const review = async (page, name = 'Prepay a provider') => {
      await page.run(`t.click('${name}', 'main')`);
      await page.wait("document.querySelector('dialog[open] form')", 'the form');
      await page.run(name === 'Add' ? "t.set('Amount', '1'); t.click('Review')" : `t.set('Provider', '${'ab'.repeat(32)}'); t.set('Deposit', '5'); t.click('Review')`);
      await page.wait("t.top().includes('Highest fees')", 'the review');
      const text = await page.run('t.top()');
      await page.run("document.querySelectorAll('dialog[open]').forEach(node => node.close())");
      return text;
    };
    const tight = await session({ served: 'today', without: probes });
    await tight.open('wallet/scheduled');
    for (const name of ['Prepay a provider', 'Add']) assert.ok((await review(tight.page, name)).includes('Paid answers may not be open yet'), `${name} says that it does not know`);
    await tight.open('advanced/answers');
    const main = "document.querySelector('main').textContent";
    await tight.page.wait(`${main}.includes('Look again in a moment.')`, 'the reason');
    assert.deepEqual(await tight.page.run("['Start answering', 'Change prices', 'Stop answering', 'Review', 'Ask an outside checker'].filter(name => t.button(name, document.querySelector('main')))"), []);
    await tight.shot('serve-unknown');
    await tight.end();
    // Any single one of them is enough. A page that may only ask a provider is a common one.
    for (const probe of probes) {
      const one = await session({ served: 'today', without: probes.filter(name => name !== probe) });
      await one.open('wallet/scheduled');
      assert.ok((await review(one.page)).includes('Paid answers are not open yet'), `${probe} tells`);
      one.page.problems.splice(0, one.page.problems.length, ...one.page.problems.filter(text => !text.includes('409')));
      await one.end();
    }
    // An open node that cannot answer right now is not taken for an open one.
    const { node, page, open, end } = await session();
    node.fail('serve/request', 'busy');
    await open('advanced/answers');
    await page.wait(`${main}.includes('Look again in a moment.')`, 'the missing answer');
    assert.equal(await page.run("Boolean(t.button('Start answering'))"), false);
    node.fail('serve/request', null);
    await open('home');
    await open('advanced/answers');
    await page.wait("t.button('Start answering')", 'the answer');
    await open('wallet/scheduled');
    assert.equal((await review(page)).includes('aid answers'), false, 'no warning where they are open');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async checker() {
    // Someone else looks at a paid answer. The page says what they see before anything leaves.
    const { page, open, asked, shot, end } = await session();
    await open('advanced/answers');
    await page.wait("t.button('Ask an outside checker')", 'the offer');
    const ask = async who => {
      await page.run("t.click('Ask an outside checker')");
      await page.wait("t.why().includes('One that was agreed for this node before.')", 'the form');
      await page.run(`(() => { const files = new DataTransfer(); files.items.add(new File([new Uint8Array(900)], 'answer.nbe')); document.querySelector('dialog[open] input[type=file]').files = files.files; t.set('Checker', '${createHash('sha256').update(who).digest('hex')}'); t.click('Next', 'dialog[open]'); })()`);
      await page.wait("t.top().includes('Show this answer to the checker?')", 'the question');
    };
    await ask('stranger');
    for (const part of ['The checker sees the whole question and answer.', 'answer.nbe', '900 B']) assert.ok((await page.run('t.top()')).includes(part), `shows ${part}`);
    await shot('checker');
    assert.equal(await asked('serve/check-external'), null, 'nothing is shown before the last button');
    assert.equal(await asked('jobs/import'), null);
    await page.run("t.click('Show it')");
    await page.wait("document.querySelector('.toast.bad')?.textContent.includes('This checker is not agreed for this node.')", 'the refusal');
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
    await open('advanced/answers');
    const main = "document.querySelector('main').textContent";
    await page.wait("t.button('Start answering')", 'the start');
    await page.run("t.click('Start answering')");
    await page.wait("t.top().includes('Start serving?')", 'the question', 12);
    const release = await asked('model/release');
    assert.equal(release.publish, false);
    const text = await page.run('t.top()');
    for (const part of [`From block ${Number(release.source.height).toLocaleString('en-US')}`, '0.2 NACRE', '1 NACRE']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.ok((await page.run('t.why()')).includes('can cost the stake'));
    await shot('serve-start');
    await page.run("t.click('Start serving', 'dialog.review')");
    await page.wait(`t.button('Stop answering') && ${main}.includes('Paid to')`, 'the running service', 12);
    const { account, price, budget } = await asked('serve/start');
    assert.deepEqual([account, price, budget.key_id, budget.fee_cap, budget.spend_cap, budget.account], [node.account, { price_in: '20000000', price_out: '100000000' }, 0, '0', '0', node.account]);
    await shot('serve-on');
    // Prices the operator did not agree to are refused with the next step.
    const change = async (input, output) => page.run(`t.set('Price for reading', '${input}'); t.set('Price for writing', '${output}'); t.click('Review', 'dialog[open]')`);
    await page.run("t.click('Change prices')");
    await page.wait("t.why().includes('Only prices that were agreed')", 'the price form');
    await change('0.3', '1.5');
    await page.wait("t.top().includes('This price or account is not agreed for this node.')", 'the refusal');
    await shot('serve-price');
    node.agree('30000000', '150000000');
    await change('0.3', '1.5');
    await page.wait("t.top().includes('Change prices?')", 'the review of the prices');
    await page.run("t.click('Set prices', 'dialog.review')");
    await page.wait(`!document.querySelector('dialog[open]') && ${main}.includes('1.5 NACRE')`, 'the new prices', 12);
    await page.run("t.click('Stop answering')");
    await page.wait("t.top().includes('Stop answering?')", 'the question about the end');
    await page.run("t.click('Stop answering', 'dialog[open] footer')");
    await page.wait("t.button('Start answering') && [...document.querySelectorAll('.toast')].some(node => node.textContent === 'Serving stopped')", 'the end', 12);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async question() {
    // A question to a provider from two files. Everything it can cost stands in the review.
    const { node, page, open, asked, shot, end } = await session();
    await open('advanced/answers');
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
    const choose = (question, name = 'question.nbe') => page.run(`(() => { const inputs = [...[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Ask a provider').querySelectorAll('input[type=file]')]; [['${question.toString('base64')}', '${name}'], ['${raw.toString('base64')}', 'offer.nbe']].forEach(([text, name], i) => { const files = new DataTransfer(); files.items.add(new File([Uint8Array.from(atob(text), c => c.charCodeAt(0))], name)); inputs[i].files = files.files; }); [...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Ask a provider').querySelector('form').requestSubmit(); })()`);
    const says = (text, what) => page.wait(`document.querySelector('main').textContent.includes(${JSON.stringify(text)})`, what);
    await choose(raw);
    await says('The first file is not a question to a provider.', 'the wrong file');
    await choose(make({ quote: 'ab'.repeat(32) }));
    await says('The question belongs to another offer.', 'the other offer');
    await choose(make({ input: 100n }));
    await says('The offer costs more than the highest price in the question.', 'the price');
    await choose(make({ tab: 'tab 1' }));
    await says('None of your accounts pays for this question.', 'the tab of someone else');
    assert.equal(await page.run("t.asked.filter(([url]) => url === '/v1/jobs/import').length"), 0, 'nothing is handed over before it fits');
    await choose(make());
    await page.wait("t.top().includes('Send this question?')", 'the review', 12);
    const text = await page.run('t.top()');
    // 100 tokens at 0.16666666 NACRE and 200 at 1.4 NACRE for a million, rounded up once.
    for (const part of ['0.00029667 NACRE', '8 NACRE prepaid', '100 word pieces asked, up to 200 back']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    assert.ok((await page.run('t.why()')).includes('The provider sees the question'));
    assert.equal(text.includes('Not protected'), false);
    await shot('question');
    await page.run("t.click('Send for up to 0.00029667 NACRE')");
    await page.wait("t.asked.some(([url]) => url === '/v1/serve/request')", 'the question');
    const sent = await asked('serve/request');
    assert.deepEqual([sent.unprotected, sent.budget.spend_cap, sent.budget.account, sent.request.type, sent.quote.type], [false, '29667', node.account, 'Request', 'Announcement']);
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    // The operator approved a tab whose account has no session key for this page. The person names that account.
    const client = sha('other account');
    await page.run(`t.set('Account that pays', '${node.account}')`);
    await choose(make({ tab: 'approved tab' }));
    await says('This account does not pay for this question.', 'the wrong account');
    await page.run(`t.set('Account that pays', '${client}')`);
    await choose(make({ tab: 'approved tab' }));
    await page.wait("t.top().includes('4 NACRE prepaid')", 'the review for the other account', 12);
    await shot('question-client');
    await page.run("t.click('Send for up to 0.00029667 NACRE')");
    await page.wait("t.asked.filter(([url]) => url === '/v1/serve/request').length === 2", 'the second question');
    assert.deepEqual([(await asked('serve/request')).budget.account, (await asked('serve/request')).budget.key_id], [client, 0]);
    await page.wait("!document.querySelector('dialog[open]')", 'the page again');
    await page.run("t.set('Account that pays', '')");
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
    await open('advanced/improvements');
    const main = "document.querySelector('main').textContent";
    await page.wait("t.button('Review')", 'the form');
    // The node knows who asks, what is left and what a run may use.
    for (const part of ['For operator', '7Runs left', '90 minDevice time left', 'Up to 5 s']) assert.ok((await page.run(main)).includes(part), `shows ${part}: ${await page.run(main)}`);
    await page.run("t.set('Profile', '1')");
    assert.ok((await page.run(main)).includes('Up to 10 min, 2 cores, 2.1 GB memory, 268 MB disk.'), await page.run(main));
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
    await page.wait("document.querySelector('main').textContent.includes('The node restarted. Stop this run')", 'the paused run', 12);
    await shot('agent-paused');
    await page.run("t.click('Stop run', 'main')");
    await page.wait("t.top().includes('Stop this run?')", 'the question about the end');
    await page.run("t.click('Stop run', 'dialog[open] footer')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Run stopped')", 'the end');
    // Without an approval there is nothing to start.
    node.unapprove();
    await open('home');
    await open('advanced/improvements');
    await page.wait(`${main}.includes('Training works without it.')`, 'the missing approval');
    assert.equal(await page.run("Boolean(t.button('Review'))"), false);
    await end();
  },
  async stake() {
    const { page, open, shot, end } = await session();
    await open('mining/stake');
    await page.wait("document.querySelector('main').textContent.includes('Stake keys')", 'the stake');
    await shot('stake');
    // What became of the work before, newest first.
    await open('mining/history');
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Block before')", 'the details of one try');
    await shot('work');
    await end();
  },
  // A dashboard can read the payout balance without permission to list local accounts.
  async payoutOnly() {
    for (const without of [['wallet/accounts'], ['wallet/accounts', 'wallet/session-status']]) {
      const { node, page, open, again, end } = await session({ keyless: 'paid', without });
      try {
        await page.run("sessionStorage.removeItem('nacre-payout')");
        await again();
        await open('wallet');
        const text = await page.run("document.querySelector('main').textContent");
        for (const part of ['Watching', 'Balance', '1,284.55 NACRE', 'Activity']) assert.ok(text.includes(part), text);
        assert.equal(await page.run("Boolean(t.button('Send') || t.button('Stop watching'))"), false);
        assert.equal(await page.run("t.asked.some(([url]) => url === '/v1/wallet/watch-add')"), false);
        assert.equal(await page.run("sessionStorage.getItem('nacre-payout')"), node.account);
      } finally { await end(); }
    }
    const limited = await session({ without: ['wallet/accounts', 'wallet/balance'] });
    try {
      await limited.open('wallet');
      assert.ok(await limited.page.run("document.querySelector('main').textContent.includes('Not allowed on this page')"));
      assert.equal(await limited.asked('wallet/balance'), null);
    } finally { await limited.end(); }
  },
  // A new foreground miner can pay a different account in an existing browser tab.
  async changedPayout() {
    for (const without of [[], ['work/mining-start', 'work/mining-stop', 'wallet/accounts']]) {
      const { node, page, open, again, asked, end } = await session({ keyless: 'paid', without });
      try {
        const next = 'ab'.repeat(32);
        Object.assign(node.mining, { available: false, state: 'mining-run', start: false, running: false, payout: next });
        await again();
        await open('blocks');
        await open('home');
        assert.equal((await asked('work/mining-status')).payout, next);
        assert.equal((await asked('wallet/earnings')).account, next);
        await open('mining');
        await page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the current foreground miner');
        assert.equal((await asked('work/mining-status')).payout, next);
        assert.equal((await asked('wallet/earnings')).account, next);
        await open('mining/history');
        assert.equal((await asked('work/mining-templates')).payout, next);
        if (without.length) {
          await open('wallet');
          assert.equal((await asked('wallet/balance')).account, next);
        }
        // The account chosen for improvements and votes stays selected.
        assert.equal(await page.run("sessionStorage.getItem('nacre-payout')"), node.account);
      } finally { await end(); }
    }
  },
  // A full final page and a page with another cursor have the same size.
  async earningsWindow() {
    for (const [extra, age, recent] of [[false, 0, '400 NACRE'], [true, 0, 'Not known'], [true, 144, '399 NACRE']]) {
      const { page, open, end } = await session({ earnings: (entry, head) => [
        ...Array.from({ length: 399 }, (_, i) => entry(head - Math.floor(i / 3), 'tips', 100000000n)),
        entry(head - (age || 143), 'block-pay', 100000000n),
        ...(extra ? [entry(head - (age || 143), 'tips', 100000000n)] : []),
      ] });
      try {
        await open('home');
        const total = extra ? 'Latest 400 entries' : 'Earned in all';
        assert.equal(await page.run(`(${MINES}).querySelector('dl').textContent`), `Last 144 blocks${recent}${total}400 NACRE`);
        await open('mining');
        const stats = await page.run(`[...(${cardOf('Earnings')}).querySelectorAll('.stat')].map(item => item.textContent)`);
        assert.deepEqual(stats, [`${recent}Last 144 blocks`, `400 NACRE${extra ? total : 'In all'}`]);
        const reward = await page.run(`(${cardOf('Blocks you found')}).querySelector('tbody tr td:nth-child(3)').textContent`);
        assert.equal(reward, extra ? 'Not known' : '1 NACRE');
      } finally { await end(); }
    }
  },
  // A missing grant or failed read tells us nothing about earnings. The block count is a separate read.
  async miningEarnings() {
    const tile = `(${MINES})`;
    const limited = await session({ without: ['wallet/earnings'] });
    try {
      await limited.open('home');
      const count = await limited.page.run(`${tile}.querySelector('.figure').textContent`);
      assert.match(count, /^[1-9][\d,]*Blocks found$/);
      assert.equal(await limited.page.run(`${tile}.querySelector('dl').textContent`), 'EarningsNot known');
      limited.node.mining.start = limited.node.mining.running = false;
      await limited.open('mining');
      await limited.open('home');
      assert.equal(await limited.page.run(`${tile}.querySelector('.figure').textContent`), count);
    } finally { await limited.end(); }

    const { node, page, open, again, end } = await session();
    try {
      await open('mining');
      node.fail('wallet/earnings', 'unavailable');
      await open('home');
      assert.equal(await page.run(`${tile}.querySelector('dl').textContent`), 'EarningsNot known');
      node.fail('wallet/earnings', null);
      await open('mining');
      await open('home');
      assert.ok(await page.run(`${tile}.textContent.includes('Earned in all')`));
      // A successful empty history really is zero.
      await open('mining');
      node.mining.payout = 'ab'.repeat(32);
      await again();
      await open('home');
      assert.equal(await page.run(`${tile}.querySelector('dl').textContent`), 'Last 144 blocks0 NACREEarned in all0 NACRE');
      page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409') || !text.includes('/v1/wallet/earnings')));
    } finally { await end(); }
  },
  // The blocks found are all of them: Home and the miner agree, and stopping or starting the miner changes nothing.
  async total() {
    const { node, page, open, shot, end } = await session();
    await open('home');
    await page.wait(`(${MINES})?.textContent.includes('Blocks found')`, 'the blocks on Home');
    const all = await page.run(`(${MINES}).querySelector('.figure').firstChild.textContent`);
    assert.ok(Number(all) > 0, all);
    const shown = `[...(${MINER}).querySelectorAll('.stat')].find(item => item.textContent.includes('Blocks found'))?.querySelector('b').textContent`;
    await open('mining');
    await page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the miner', 12);
    assert.equal(await page.run(shown), all);
    node.mining.start = node.mining.running = false;
    await open('home');
    await page.wait(`(${MINES})?.textContent.includes('${all}Blocks found')`, 'the same count without a miner');
    await shot('total-off');
    node.mining.start = node.mining.running = true;
    await open('mining');
    await page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the miner after a new start', 12);
    assert.equal(await page.run(shown), all);
    await end();
  },
  // No speed is not a speed of zero: the search is set up, or the last reading is old. Only a waiting miner has none.
  async speed() {
    const { node, page, open, shot, end } = await session();
    const tile = `[...(${MINER}).querySelectorAll('.stat')].find(item => item.textContent.includes('Speed'))`;
    const reads = text => page.wait(`(${tile})?.querySelector('b').textContent === '${text}'`, text, 12);
    node.speed(null);
    await open('mining');
    await reads('Getting ready');
    assert.ok((await page.run(`(${tile}).querySelector('.info').getAttribute('aria-label')`)).includes('prepares the search'));
    await shot('speed-ready');
    node.speed('1200');
    await reads('1,200 H/s');
    node.speed(null);
    await reads('No reading');
    // Another block: the old speed says nothing about the new search.
    node.tick();
    await reads('Getting ready');
    await end();
  },
  async between() {
    const { node, page, open, end } = await session();
    const reads = text => page.wait(`[...(${MINER})?.querySelectorAll('.stat') ?? []].find(item => item.textContent.includes('Speed'))?.querySelector('b').textContent === '${text}'`, text, 12);
    // Between two searches the page shows the speed of the one before. The next one still gets ready.
    node.between();
    node.speed('900');
    await open('mining');
    await reads('900 H/s');
    node.between(false);
    node.speed(null);
    await reads('Getting ready');
    node.speed('1');
    await reads('1 H/s');
    await end();
  },
  // The line of the speed stops where readings are missing, and a waiting miner is a line at zero.
  async gaps() {
    const { page, open, shot, end } = await session();
    await open('mining');
    const drawn = points => page.run(`import('/charts.js').then(async ({ trace }) => {
      document.querySelector('#gaps')?.remove();
      const card = document.createElement('section');
      card.id = 'gaps'; card.className = 'card wide';
      card.append(trace({ label: 'Mining speed', unit: 'hashes per second', points: ${JSON.stringify(points)} }));
      document.querySelector('main .grid').prepend(card);
      await new Promise(resolve => setTimeout(resolve, 200));
      return { lines: [...card.querySelectorAll('path.line')].map(line => line.getAttribute('d')), areas: card.querySelectorAll('path.area').length, dots: card.querySelectorAll('circle.dot').length,
        base: Number(card.querySelector('line.base').getAttribute('y1')), rows: [...card.querySelectorAll('tbody td:last-child')].map(cell => cell.textContent) };
    })`);
    const at = (step, y) => ({ at: 1798000000000 + step * 5000, y });
    // Ten missing readings between two stretches of a running miner.
    const holes = await drawn([at(0, 1100), at(1, 1200), ...Array.from({ length: 10 }, (_, i) => at(2 + i, null)), at(12, 1150), at(13, 1250)]);
    assert.equal(holes.lines.length, 2, 'one line on either side');
    assert.equal(holes.areas, 2);
    assert.ok(holes.lines.every(line => line.split('L').length === 2), holes.lines.join(' '));
    assert.equal(holes.rows.filter(text => text === 'No reading').length, 10);
    await shot('speed-gap');
    // The page was not asked for a while, for example in a tab nobody saw.
    assert.equal((await drawn([at(0, 1100), at(1, 1200), at(12, 1150), at(13, 1250)])).lines.length, 2);
    // One reading alone is a dot, and the end without one has none.
    const alone = await drawn([at(0, 1100), at(1, null), at(2, 1200), at(3, null)]);
    assert.deepEqual([alone.lines.length, alone.dots], [0, 2]);
    // Zero is a reading.
    const waits = await drawn([at(0, 1100), at(1, 0), at(2, 0), at(3, 1200)]);
    assert.equal(waits.lines.length, 1);
    assert.equal(waits.lines[0].split('L').filter(part => Number(part.split(' ')[1]) === waits.base).length, 2);
    await shot('speed-zero');
    await end();
  },
  // The page keeps a hole for each answer without a speed, and a zero for a miner that waits.
  async speeds() {
    const { node, page, open, end } = await session();
    const seen = async (rate, waits) => { node.speed(rate); node.wait(waits); };
    await seen('1200', null);
    await open('mining');
    // The page keeps one value every 4 seconds and asks every 5.
    const steps = [['1200', null], [null, null], ['1200', 'no-peer'], ['1200', null]];
    await page.wait(`(${MINER})?.textContent.includes('1,200 H/s')`, 'the first speed', 12);
    await seen(...steps[1]);
    await page.wait(`(${MINER})?.textContent.includes('No reading')`, 'the hole', 12);
    await seen(...steps[2]);
    await page.wait(`(${MINER})?.textContent.includes('Mining is waiting')`, 'the wait', 12);
    await seen(...steps[3]);
    await page.wait(`(${MINER})?.querySelector('svg[aria-label="Mining speed"]')`, 'the chart', 12);
    const rows = await page.run(`[...(${MINER}).querySelectorAll('figure tbody td:last-child')].map(cell => cell.textContent)`);
    assert.deepEqual(rows.slice(0, 4), ['1,200', 'No reading', '0', '1,200']);
    await end();
  },
  // An attempt is not a block, and only a block in the chain pays.
  async tries() {
    const { node, page, open, shot, end } = await session();
    const states = ['selected', 'reversed', 'superseded', 'abandoned', 'unmined'];
    // One attempt in each state, and two more for the height of the last one, where new input ended the first.
    node.attempts(work => {
      const rows = states.map(state => work.find(item => item.state === state && item.gross !== '0') ?? work.find(item => item.state === state));
      const last = rows.at(-1);
      return [...rows, { ...last, job: '213', template: 'ef'.repeat(32) }, { ...last, job: '214', template: 'fe'.repeat(32) }];
    });
    await open('mining');
    const card = await page.run(`(${MINER}).textContent`);
    assert.ok(card.includes('3Interrupted searches'), card);
    for (const claim of ['Too late', 'Someone else', 'a moment earlier']) assert.equal(`${card} ${await page.run('t.why()')}`.includes(claim), false, claim);
    await open('mining/history');
    const latest = cardOf('Latest attempts');
    const text = await page.run(`${latest}.textContent`);
    for (const part of ['7Attempts', '1Found a block', 'NACREPaid', 'Undone', 'No block', 'Dropped', 'Still open']) assert.ok(text.includes(part), `${part}: ${text}`);
    for (const claim of ['faster', '1 of', 'Someone else']) assert.equal(text.includes(claim), false, claim);
    const titles = await page.run(`[...${latest}.querySelectorAll('.paged .line b')].map(item => item.textContent)`);
    assert.equal(titles.filter(title => title === titles[0]).length, 3, 'three attempts for one block');
    await shot('tries');
    const shown = { selected: 'Found', reversed: 'Undone', superseded: 'No block', abandoned: 'Dropped', unmined: 'Still open' };
    for (const state of states) {
      await page.run(`[...${latest}.querySelectorAll('.paged .line')].find(item => item.querySelector('.pill').textContent === '${shown[state]}').querySelector('.btn').click()`);
      await page.wait("t.top().includes('Block before')", state);
      const top = await page.run('t.top()');
      for (const part of ['Paid to', 'Ready to spend', 'Stake returns']) assert.equal(top.includes(part), state === 'selected' && (part !== 'Stake returns' || top.includes('Stake used')), `${state}, ${part}: ${top}`);
      if (state === 'reversed') for (const part of ['The network replaced its block with another one, so the reward is gone. It will not be paid.', 'Lost', 'Trainers lost', 'Replaced block']) assert.ok(top.includes(part), `${part}: ${top}`);
      else if (state !== 'selected') assert.ok(top.includes(', an estimate'), top);
      await shot(`try-${state}`);
      await page.run("document.querySelector('dialog[open]').close()");
    }
    await end();
  },
  async mine() {
    // One switch turns the miner on, with an account and a share of this computer.
    const { node, page, open, asked, shot, end } = await session();
    node.mining.start = node.mining.running = false;
    await open('mining');
    await page.wait(`(${MINER})?.textContent.includes('Mining is off')`, 'the stopped miner', 12);
    assert.deepEqual(await page.run(`[...(${MINER}).querySelectorAll('label')].map(item => item.textContent)`), ['Pay to', 'Computer power']);
    assert.deepEqual(await page.run(`[...[...(${MINER}).querySelectorAll('select')].at(-1).options].map(item => item.textContent)`), ['Low, 3 of 10 cores', 'Medium, 5 of 10 cores', 'High, 8 of 10 cores', 'Full, 10 of 10 cores']);
    await shot('mine-setup');
    await page.run("t.set('Computer power', '8'); t.click('Start mining', 'main')");
    await page.wait("t.top().includes('Start mining?')", 'the question');
    assert.ok((await page.run('t.top()')).includes('8 of 10 cores'));
    assert.equal(await asked('work/mining-start'), null, 'nothing starts before the last button');
    await shot('mine-start');
    await page.run("t.click('Start mining', 'dialog[open]')");
    await page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the running miner', 12);
    assert.deepEqual(await asked('work/mining-start'), { payout: node.account, threads: 8 });
    await page.run("t.click('Stop mining', 'main')");
    await page.wait("t.top().includes('Stop mining?')", 'the question before it stops');
    await page.run("t.click('Stop mining', 'dialog[open]')");
    await page.wait(`(${MINER})?.textContent.includes('Mining is off')`, 'the stopped miner', 12);
    assert.deepEqual(await asked('work/mining-stop'), {});
    // A node that refuses every start, here a read-only one, offers none and says why.
    Object.assign(node.mining, { problem: 'unsupported', blocked: true });
    await open('home');
    await open('mining');
    await page.wait(`(${MINER})?.textContent.includes('Mining cannot start here')`, 'the refused start', 12);
    assert.ok((await page.run(`(${MINER}).textContent`)).includes('read-only'));
    assert.equal(await page.run(`Boolean(t.button('Start mining', ${MINER}))`), false, 'a start form');
    await shot('mine-blocked');
    await end();
    // A miner between two blocks has no problem.
    const busy = await session();
    busy.node.between();
    await busy.open('mining');
    await busy.page.wait(`(${MINER})?.textContent.includes('Mining is on')`, 'the miner');
    const now = await busy.page.run(`(${MINER}).textContent`);
    assert.ok(!now.includes('old block'), now);
    await busy.end();
  },
  // Without an account there is nothing to mine for, so the page makes one first and shows its phrase once.
  async phrase() {
    const { page, open, asked, shot, end } = await session({ scene: 'empty' });
    await open('mining');
    await page.wait("t.button('Make an account', document.querySelector('main'))", 'the first step');
    await shot('account-none');
    await page.run("t.click('Make an account', 'main')");
    await page.wait("t.top().includes('Wallet password')", 'the form');
    await page.run("t.set('Wallet password', 'one'); t.set('Password again', 'two'); t.click('Make account', 'dialog[open]')");
    await page.wait("t.top().includes('The two passwords are not the same.')", 'the wrong password');
    await page.run("t.set('Password again', 'one'); t.click('Make account', 'dialog[open]')");
    await page.wait("t.top().includes('Make this account?')", 'the question');
    await page.run("t.click('Make account', 'dialog[open]')");
    await page.wait("t.top().includes('You see it only now')", 'the phrase');
    assert.equal(await page.run("t.top().includes('word1') && t.top().includes('word24')"), true);
    assert.equal(await page.run("t.button('Done').disabled"), true, 'it stays until the words are written down');
    // The warning and every word with its number are in one look.
    assert.deepEqual(await page.run("[...document.querySelectorAll('.phrase li')].map(item => item.textContent).slice(0, 2)"), ['1word1', '2word2']);
    assert.equal(await page.run("(box => box.scrollHeight <= box.clientHeight + 1)(document.querySelector('dialog[open] .dialog-body'))"), true, 'nothing to scroll');
    await shot('account-phrase');
    await page.run("document.getElementById('phrase-kept').click(); t.click('Done')");
    await page.wait("!document.querySelector('dialog[open]')", 'the page');
    await page.wait(`(${MINER})?.textContent.includes('Pay to')`, 'the form of the miner', 12);
    assert.equal((await asked('wallet/new-account')).password, 'one');
    assert.equal(await page.run("document.body.textContent.includes('word24')"), false, 'the words are gone');
    await end();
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
      await page.wait(`(${MINES})?.querySelector('.pill')?.textContent === 'Waiting'`, `${label} on Home`);
      assert.equal((await page.run(`(${MINES}).textContent`)).includes(plain), false, `${label} is not a bare label`);
      await page.run(`(${MINES}).scrollIntoView({ block: 'center' })`);
      await shot(`wait-${label}-home`);
      await open('mining');
      await page.wait(`(${MINER})?.textContent.includes(${JSON.stringify(problem)})`, `${label} on its own screen`);
      const said = await page.run(`(${MINER}).textContent`);
      assert.ok(next && said.includes(next), `${label} has a next step: ${said}`);
      for (const part of ['Mining is waiting', 'Stop mining', 'Blocks found']) assert.ok(said.includes(part), `${label} shows ${part}: ${said}`);
      // No speed without work, and no steps to start what already runs.
      for (const part of ['Mining is off', 'Start mining', 'Speed', plain]) assert.equal(said.includes(part), false, `${label} without ${part}: ${said}`);
      assert.deepEqual(await states(MINER), ['Waiting'], label);
      // The page learns from the next status that starting it helps.
      if (label === 'not-following') await page.wait(`t.button('Start syncing', ${MINER})`, 'the way out', 12);
      else assert.equal(await page.run(`t.button(${JSON.stringify(text)}, ${MINER}).getAttribute('href')`), href);
      await shot(`wait-${label}-mine`);
    }
    await end();
  },
  async waited() {
    // Following starts from the miner, and mining goes on without another click.
    const { node, page, open, asked, end } = await session({ waits: 'not-following' });
    await open('mining');
    await page.wait(`t.button('Start syncing', ${MINER})`, 'the start', 10);
    await page.run("t.click('Start syncing', 'main')");
    await page.wait("document.querySelector('.toast')?.textContent.includes('Keeping in sync')", 'the start of its job');
    assert.deepEqual(await asked('node/sync'), {});
    node.wait(null);
    await page.wait(`(${MINER}).querySelector('b.big').textContent === 'Mining is on'`, 'the miner going on', 12);
    assert.deepEqual(await page.run(pills(MINER)), ['On']);
    await end();
    // Only a miner that does not run is off.
    const still = await session({ scene: 'empty' });
    await still.open('home');
    await still.page.wait(`(${MINES})?.textContent.includes('Not mining')`, 'a stopped miner');
    assert.deepEqual(await still.page.run(pills(MINES)), ['Off']);
    await still.end();
  },
  async overtime() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('wallet/scheduled');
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
    for (const part of ['120 NACRE', '0.0025 NACRE', '120.00250004 NACRE', 'First payout at']) assert.ok(text.includes(part), `review shows ${part}: ${text}`);
    await shot('overtime-review');
    assert.equal(await asked('wallet/stream-open'), null, 'nothing is sent before the last button');
    await page.run("t.click('Start paying 120 NACRE')");
    await page.wait("t.top().includes('It starts with the next block.')", 'the sent payment');
    await shot('overtime-sent');
    const { action } = await asked('wallet/stream-open');
    const heights = [from, until, from + 144].map(height => { const out = Buffer.alloc(8); out.writeBigUInt64LE(BigInt(height)); return out.toString('hex'); }).join('');
    assert.equal(Buffer.from(action, 'base64url').toString('hex'), `10${'00'.repeat(32)}007841cb02${'00'.repeat(11)}${'ab'.repeat(32)}${heights}`);
    node.tick();
    await page.run("document.querySelector('dialog[open]').close(); t.click('Pay in parts')");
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
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Scheduled payments')";
    const row = text => `[...${card}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${text}'))`;
    await open('wallet/scheduled');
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
    for (const part of ['150 NACRE of 600 NACRE', '100 NACRE of 600 NACRE', '12 times, every 144 blocks', 'And 0.0025 NACRE deposit that comes back']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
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
    // This account pays someone. The history leads to the same payment.
    await open('wallet');
    await page.run("[...document.querySelectorAll('main a.row-link')].find(item => item.textContent === 'Scheduled payment').click()");
    await page.wait("t.top().includes('Payment over time')", 'the payment from the history');
    assert.ok((await page.run('t.top()')).includes('125 NACRE of 1,000 NACRE'), 'with what was collected');
    await shot('payment-out');
    assert.equal(await page.run("Boolean(t.button('Collect', document.querySelector('dialog[open]')))"), false, 'only the recipient can collect');
    assert.equal(await page.run("Boolean(t.button('Cancel payment'))"), false, 'only the main key ends it, and the page never holds that');
    await page.run("document.querySelector('dialog[open]').close()");
    await open('wallet/scheduled');
    // Once it is over, it leaves the list, and its transaction says so.
    node.finish(await page.run(`import('/hash.js').then(all => all.objectId('${named('stream tx')}', 0, 6))`));
    node.tick();
    await page.wait(`!${row('You pay')}`, 'the shorter list', 12);
    await page.run(`import('/tx.js').then(tx => tx.openTx('${named('stream tx')}'))`);
    await page.wait("t.top().includes('Ended')", 'the end of the payment');
    await page.run("document.querySelector('dialog[open]').close()");
    // A transaction that failed opened nothing.
    await page.run(`import('/tx.js').then(tx => tx.openTx('${named('failed tx')}'))`);
    await page.wait("t.top().includes('Failed, nothing was started')", 'the failed payment');
    await page.run("document.querySelector('dialog[open]').close()");
    // An account without an approval for this page has no such list.
    await page.run("document.querySelectorAll('.picker button')[1].click()");
    await page.wait(`${card}?.textContent.includes('This page may not read this account.')`, 'the other account');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404') && !text.includes('409')));
    await end();
  },
  async change() {
    // Stakes, names and assets are here for looking. Only the main key changes them.
    const { page, open, shot, end } = await session({ served: 'today' });
    await open('wallet/assets');
    const card = cardOf('Names, stakes and assets');
    const row = text => `[...${card}.querySelectorAll('tbody tr')].find(row => row.textContent.includes('${text}'))`;
    await page.wait(row('coffee-bar'), 'the holdings');
    for (const [text, state] of [['25 NACRE', 'Staked'], ['5 NACREFor a provider', ''], ['2 NACRE', 'Can be taken back'], ['coffee-bar', 'Yours'], ['old-shop', 'Expired'], ['Equal units', 'You can issue'], ['Item 7', '']]) {
      assert.ok((await page.run(`${row(text)}.textContent`)).includes(state), `${text} is ${state}`);
    }
    assert.equal(await page.run(`${card}.querySelectorAll('tbody button.btn').length`), 0, 'nothing to press that would need the main key');
    assert.ok((await page.run('t.why()')).includes('main key'));
    await page.run(`${card}.scrollIntoView()`);
    await shot('holdings');
    await end();
  },
  async keys() {
    // The spending keys with their limits, and a warning when someone takes the account over.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    await open('wallet/security');
    // The key that trains pays nobody, so it is not among them.
    await page.wait(`${cardOf('Spending keys')}?.textContent.includes('Another spending key')`, 'the keys');
    assert.deepEqual(await page.run(`[...${cardOf('Spending keys')}.querySelectorAll('.line b')].map(item => item.textContent)`), ['Spending key', 'Another spending key']);
    assert.equal((await page.run(`${cardOf('Spending keys')}.textContent`)).includes('MayNothing'), false);
    assert.ok((await page.run(`${cardOf('Recovery')}.textContent`)).includes('No recovery is running'));
    // Someone started a recovery.
    node.recover();
    node.tick();
    await page.wait(`${cardOf('Recovery')}.textContent.includes('Someone is taking over this account')`, 'the recovery', 12);
    assert.ok((await page.run(`${cardOf('Recovery')}.textContent`)).includes('It is done at block'));
    await shot('recovery');
    await end();
  },
  async twins() {
    // Two keys with the same lane, actions and end. Only the second is approved, and the list has gaps.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    node.twin();
    await open('wallet/security');
    const card = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Spending keys')";
    await page.wait(`${card}?.textContent.includes('Spending key')`, 'the keys');
    const text = await page.run(`${card}.textContent`);
    // The approved key pays anyone, 200 a day. The other one pays one account, 70 a day, and has to show up as itself.
    for (const part of ['12.5 NACRE of 200 NACRE', 'Can payAnyone', '0 NACRE of 70 NACRE']) assert.ok(text.includes(part), `shows ${part}: ${text}`);
    assert.equal(text.match(/12\.5 NACRE of 200 NACRE/g).length, 1, 'the approved key shows up once');
    assert.equal(text.match(/Another spending key/g).length, 2, 'the others show up as others');
    await page.run(`${card}.scrollIntoView()`);
    await shot('twins');
    await end();
  },
  async price() {
    // Storage got dearer after the session key was made. The key still names the old price.
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    node.price(3000);
    await open('wallet/scheduled');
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
    await page.wait("t.asked.filter(([url]) => url === '/v1/wallet/time-lock').length === 1 && t.top().includes('Give the transaction ID to everyone else in it')", 'the lock');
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
      await page.wait("t.top().includes('ready to spend')", 'the form');
      await page.run(`t.set('To', '${'ab'.repeat(32)}'); t.set('Amount', '1'); t.click('Review')`);
      await page.wait("t.top().includes('Highest fees')", 'the review');
    };
    await review();
    // The page has not heard of it yet. It asks the node once more before the approval goes out.
    node.halt('superior-history');
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("t.top().includes('The node has stopped.')", 'the stop in the dialog');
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
    await open('advanced/files');
    const card = cardOf('Use it from other programs');
    await page.wait(`${card}?.textContent.includes('Off')`, 'the closed door for other programs');
    node.openai();
    node.tick();
    await page.wait(`${card}?.textContent.includes('http://127.0.0.1:8712/v1')`, 'the address', 12);
    await page.run(`${card}.scrollIntoView()`);
    await shot('programs');
    await end();
  },
  async exam() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/questions');
    await page.run("t.click('Show questions of people')");
    await page.wait("t.top().includes('Added to')", 'the list');
    const { source, draw_height: draw } = await asked('exam/view');
    assert.equal(source.at.block_id, (await asked('exam/plan-view')).source.at.block_id, 'the list belongs to the plan on screen');
    const go = height => page.run(`document.getElementById('exam-at').value = '${height}'; document.getElementById('exam-at').form.requestSubmit()`);
    await page.run("document.querySelector('dialog[open]').close()");
    const start = Number(draw) - 4;
    await go(start - 1);
    await page.wait(`document.querySelector('main').textContent.includes('Round from block ${(start - 1).toLocaleString('en-US')}')`, 'an older trial');
    await page.wait("[...document.querySelectorAll('main .pill')].some(node => node.textContent === 'Finished')", 'how it ended');
    await page.run("t.click('Show questions of people')");
    await page.wait("t.top().includes('Question 1') || t.top().includes('No questions of people')", 'its list');
    await shot('exam-list');
    await page.run("document.querySelector('dialog[open]').close()");
    await go(99999);
    await page.wait("document.querySelector('main').textContent.includes('No round started at this block')", 'the missing trial');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async vote() {
    const { node, page, open, asked, shot, end } = await session({ served: 'today' });
    await open('settings/updates');
    const box = name => `document.getElementById([...document.querySelectorAll('main label')].find(node => node.textContent === '${name}').htmlFor)`;
    assert.equal(await page.run(`${box('Longer context for graded tests')}.checked`), true);
    await page.run(`${box('Cheaper storage for names')}.click(); t.click('Save vote')`);
    await page.wait("document.querySelector('.toast')?.textContent.startsWith('Vote saved')", 'the saved vote');
    const { signals, at } = await asked('upgrade/set-signals');
    assert.equal(signals, 0b100100);
    assert.deepEqual(at, (await asked('upgrade/proposals')).source.at, 'the vote names the block its list came from');
    await page.run("t.click('Details')");
    await page.wait("t.top().includes('Last vote')", 'the details');
    await shot('proposal');
    await page.run("document.querySelector('dialog[open]').close()");
    // One proposal leaves the list. The vote is refused, and the page says how it ended.
    node.endVote();
    await page.run(`${box('Cheaper storage for names')}.click(); t.click('Save vote')`);
    await page.wait("[...document.querySelectorAll('.toast.bad')].some(node => node.textContent.includes('The proposals changed'))", 'the refusal');
    await open('home');
    await open('settings/updates');
    assert.ok(await page.run("[...document.querySelectorAll('.vote')].some(node => node.textContent.includes('Cheaper storage for names') && node.textContent.includes('Ended without a decision'))"));
    assert.equal(await page.run("[...document.querySelectorAll('main label')].some(node => node.textContent === 'Cheaper storage for names')"), false);
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('409')));
    await end();
  },
  async records() {
    // The samples come from the node's own encoders. A Rust test keeps them so.
    const samples = readFileSync(new URL('records.json', import.meta.url), 'utf8');
    const { page, end } = await session();
    const wrong = await page.run(`Promise.all([import('/nbe.js'), import('/hash.js'), import('/money.js'), import('/state.js'), import('/training-keys.js')]).then(async ([n, hash, { RECORD }, state, keys]) => {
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
      same('join code', keys.codeOf(n.unbase64(all.join.file)), all.join.code);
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
      same('own work', [mine.title, mine.next], ['7 of your requests are not settled yet', 'Improvement 1a2b3c4d: not sent yet, block 27. Question 2b3c4d5e: sent, not in a block yet, block 31. Improvement 3c4d5e6f: in a block, block 44. Improvement 4d5e6f70: cancelled. Question 5e6f7081: look at it again. And 2 more. Keep Nacre running until then.']);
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
    await open('advanced/files');
    await page.run("t.click('Compare')");
    await page.wait("t.top().includes('Points gained')", 'the comparison');
    await new Promise(resolve => setTimeout(resolve, 300));
    await shot('compare');
    await page.run("document.querySelector('dialog[open]').close()");
    await open('advanced/files');
    await page.run("t.set('Folder name', 'nacre-model'); t.click('Show size first')");
    await page.wait("document.querySelector('main').textContent.includes('Memory for the weights')", 'the sizes');
    await shot('export-size');
    await end();
  },
  async block() {
    // The explorer: the strip leads to a block, the block to its transactions, and one box finds everything.
    const { node, page, open, shot, end } = await session({ served: 'today' });
    const sha = text => createHash('sha256').update(text).digest('hex');
    const find = async text => { await page.run(`(() => { const box = document.getElementById('find'); box.value = ${JSON.stringify(text)}; box.form.requestSubmit(); })()`); };
    const title = text => page.wait(cardOf(text), text);
    await open('blocks');
    await page.wait("document.querySelectorAll('.cube').length > 10", 'the strip');
    const top = node.height();
    assert.equal(await page.run("document.querySelector('.cube.next').getAttribute('aria-label').startsWith('Next block, 2 waiting')"), true, 'the next block with what waits');
    const newest = await page.run("document.querySelectorAll('.cube')[1].textContent");
    for (const part of [top.toLocaleString('en-US'), 'ago', 'transaction', 'MB']) assert.ok(newest.includes(part) || (part === 'ago' && newest.includes('Just now')), `the newest block shows ${part}: ${newest}`);
    // Blocks of this wallet stand out, and say so in words as well.
    assert.ok(await page.run("[...document.querySelectorAll('.cube.own')].length > 0 && [...document.querySelectorAll('.cube.own')].every(item => item.textContent.endsWith('You'))"));
    await shot('blocks');
    // The account a miner pays counts as well, though its key can be somewhere else.
    assert.deepEqual(await page.run("import('/state.js').then(({ node }) => { const { own, payout } = node; node.own = new Map(); const found = [node.mine(payout), node.mine('ab'.repeat(32))]; node.own = own; return found; })"), [true, false]);
    // The strip leads to a block with what it did.
    await page.run("document.querySelectorAll('.cube')[1].click()");
    await title(`Block ${top.toLocaleString('en-US')}`);
    await page.wait(`${cardOf('Transactions in this block')}?.querySelector('tbody tr')`, 'its transactions');
    const text = await page.run(`${cardOf(`Block ${top.toLocaleString('en-US')}`)}.textContent`);
    for (const part of ['Mined by', 'State', 'Model', 'Block ID', 'Transactions', 'Size', 'Reward']) assert.ok(text.includes(part), `the block shows ${part}: ${text}`);
    await shot('block');
    // A row leads to the transaction.
    await page.run(`${cardOf('Transactions in this block')}.querySelector('tbody a').click()`);
    await page.wait("t.top().includes('Transaction') && t.top().includes('Result') && t.top().includes('Fee')", 'the transaction');
    await shot('block-transaction');
    await page.run("document.querySelector('dialog[open]').close()");
    // The box takes a height, the ID of a block or of a transaction, an address and a name.
    await find((top - 40).toLocaleString('en-US'));
    await title(`Block ${(top - 40).toLocaleString('en-US')}`);
    await page.wait(`document.querySelector('.cube[aria-current=true] b')?.textContent === '${(top - 40).toLocaleString('en-US')}'`, 'the strip at it');
    await find(String(top + 1));
    await page.wait(`document.querySelector('.finder + .form-error').textContent.includes('The newest block is ${top.toLocaleString('en-US')}')`, 'a block that is not there yet');
    await find(sha(`block ${top - 3}`));
    await title(`Block ${(top - 3).toLocaleString('en-US')}`);
    await find(sha('failed tx'));
    await page.wait("t.top().includes('FailedNot enough money, or the spending limit was reached')", 'the transaction with its reason');
    await shot('transaction-failed');
    await page.run("document.querySelector('dialog[open]').close()");
    await find(sha('waiting payment'));
    await page.wait("t.top().includes('Waiting for a block')", 'a transaction no block has yet');
    await page.run("document.querySelector('dialog[open]').close()");
    const other = await page.run(`import('/format.js').then(f => f.address('${sha('other account')}', 4))`);
    await find(other);
    await page.wait(`${cardOf('Activity')} && ${cardOf('Account')}?.textContent.includes('${other}')`, 'the account');
    await shot('blocks-account');
    // Every way to fail has its reason in plain words, without a number or a code.
    const reasons = await page.run(`Promise.all([import('/tx.js'), import('/nbe.js'), import('/dom.js')]).then(([{ outcome }, { TAGS }, { h }]) => [...TAGS.values()].flatMap(operation => [1, 2].map(status =>
      [operation, status, h('p', null, outcome({ status, failed: 0, signed: { total: 1, actions: [{ operation }] } })).textContent])))`);
    assert.ok(reasons.length > 50);
    for (const [operation, status, text] of reasons) assert.ok(/^Failed[A-Z][a-z ,]+$/.test(text) && text.split(' ').length <= 12, `${operation}, ${status}: ${text}`);
    const second = await page.run(`Promise.all([import('/tx.js'), import('/dom.js')]).then(([{ outcome }, { h }]) => [{ total: 2, actions: [{ operation: 'wallet/send' }, { operation: 'wallet/claim' }] }, { total: 1, actions: [] }, null].map(signed => h('p', null, outcome({ status: 1, failed: 1, signed })).textContent))`);
    assert.deepEqual(second, ['FailedRelease a lock: it was settled already, not due yet, or the secret was wrong', 'FailedThe rules of the network did not allow it', 'FailedThe rules of the network did not allow it']);
    // An answer that comes after someone went on does not pull them back.
    await page.run("t.hold('wallet/resolve')");
    await find('coffee-bar');
    await page.wait("t.held.get('/v1/wallet/resolve').waiting > 0", 'the question about the name');
    await open('wallet');
    await page.run("t.free('wallet/resolve')");
    await new Promise(resolve => setTimeout(resolve, 400));
    assert.equal(await page.run('location.hash'), '#/wallet');
    await open('blocks');
    await find('coffee-bar');
    await page.wait("location.hash.startsWith('#/blocks/')", 'the account behind a name');
    await find('no such thing!');
    await page.wait("document.querySelector('.finder + .form-error').textContent.includes('Nothing found')", 'nothing found');
    // What waits for the next block.
    await open('blocks/next');
    await page.wait(`${cardOf('Waiting for the next block')}?.querySelectorAll('tbody tr').length === 2`, 'the waiting transactions');
    await page.run(`${cardOf('Waiting for the next block')}.querySelector('tbody a').click()`);
    await page.wait("t.top().includes('Waiting for a block') && t.top().includes('Expires')", 'one of them');
    await shot('blocks-next');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  async branch() {
    // The newest block is replaced by a longer branch. The page must not keep the old one under its height.
    const { node, page, open, asked, end } = await session();
    await open('blocks');
    const sha = text => createHash('sha256').update(text).digest('hex');
    const cell = height => `[...document.querySelectorAll('.cube')].find(item => item.querySelector('b').textContent === '${height.toLocaleString('en-US')}')`;
    const top = node.height();
    await page.wait(cell(top), 'the newest block');
    const producer = await page.run(`import('/format.js').then(f => f.address('${sha('branch producer')}', 4).slice(0, 10))`);
    assert.equal(await page.run(`${cell(top)}.textContent.includes('${producer}')`), false);
    const replaced = node.switchBranch();
    await page.wait(cell(replaced + 1), 'the other branch', 12);
    await page.wait(`${cell(replaced)}?.textContent.includes('${producer}')`, 'the replaced block from the other branch', 12);
    await page.run(`${cell(replaced)}.click()`);
    await page.wait(`${cardOf('Transactions in this block')}?.querySelector('tbody tr')`, 'the block with its transactions');
    const { source } = await asked('chain/receipts');
    assert.equal(source.at?.block_id, sha(`block ${replaced} b`), 'the transactions are of the block that was opened');
    await end();
  },
  // Both color schemes, from the switch in Settings, kept for this browser tab.
  async theme() {
    const { page, open, again, shot, end } = await session();
    await open('settings');
    const paint = () => page.run("getComputedStyle(document.body).backgroundColor");
    await page.run("t.set('Colors', 'light')");
    await page.wait("document.documentElement.dataset.theme === 'light'", 'the light page');
    const light = await paint();
    await shot('theme-light');
    await again();
    assert.equal(await paint(), light, 'it stays after a reload');
    await page.run("t.set('Colors', 'dark')");
    await page.wait("document.documentElement.dataset.theme === 'dark'", 'the dark page');
    assert.notEqual(await paint(), light);
    await end();
  },
  async operation() {
    const { page, open, asked, shot, end } = await session({ served: 'today' });
    await open('advanced/functions');
    await page.run("t.set('Find a function', 'chain/trials')");
    await page.run("t.click('Run')");
    await page.run("t.set('Limit', '2'); t.click('Run', 'dialog[open] form')");
    await page.wait("t.top().includes('Rows2')", 'the result');
    assert.deepEqual(await asked('chain/trials'), { source: { head: true }, limit: 2 });
    await shot('operation');
    await end();
  },
  async doors() {
    const node = await fake();
    const page = await chrome.page();
    const link = node.link();
    await page.go(node.origin);
    await page.wait("document.querySelector('.gate')?.textContent.includes('You are signed out')", 'the signed-out screen');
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
    await page.wait("document.querySelector('.gate')?.textContent.includes('You are signed out')", 'the sign-in screen');
    assert.equal(await page.run("sessionStorage.getItem('nacre-session')"), null);
    await end();
  },
  async fresh() {
    // An address that never received anything has a balance of zero and can be paid.
    const { page, open, shot, end } = await session();
    await open('wallet');
    await page.run("t.click('Watch', 'main')");
    await page.wait("t.top().includes('Watch account')", 'the watch form');
    const address = await page.run("import('/format.js').then(f => f.address('cd'.repeat(32), 4))");
    await page.run(`t.set('Address', '${address}'); t.set('Name', 'New address'); t.click('Watch account', 'dialog[open]')`);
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
    await page.wait("document.querySelector('.top a[href=\"#/approvals\"] em').textContent === '1' && !document.querySelector('.top a[href=\"#/approvals\"] em').hidden", 'the number at the top', 12);
    await open('approvals');
    await page.wait("t.button('Review', document.querySelector('main'))", 'the request');
    await shot('approvals');
    await page.run("t.click('Review', 'main')");
    await page.wait("t.top().includes('Approve this request?')", 'the review');
    const text = await page.run('t.top()');
    for (const part of ['12 NACRE', 'An agent from AgentHub (research-agent)', 'Several payments at once', 'Signs a payment and sends it', '7 NACRE', await address(payee), 'Prepay a provider', '5 NACRE', await address(provider), await address(node.account),
      'Highest fees0.00100004 NACRE', 'Most that can leave12.00100004 NACRE', '200 NACRE spending, 0.5 NACRE fees', '40 requests', 'Valid untilBlock 51,270']) assert.ok(text.includes(part), `the review shows ${part}: ${text}`);
    assert.ok((await page.run('t.why()')).includes('good for one try of exactly this request'));
    assert.match(text, /Ends in 1:\d\d/, 'the end of the review');
    assert.equal(await asked('approval/approve'), null, 'nothing is approved by looking');
    await shot('approve');
    await page.run("t.click('Approve once')");
    await page.wait("[...document.querySelectorAll('.toast')].some(node => node.textContent === 'Approved once')", 'the approval');
    assert.deepEqual([safety.state.approvals.length, Object.keys(await asked('approval/approve')).sort().join()], [1, 'id,terms'], 'one approval, bound to the terms');
    // The node's one reference goes to whoever asked, with where to put it.
    await page.wait("t.top().includes('Give this code to whoever asked') && /^[0-9a-f]{64}$/.test(document.querySelector('dialog[open] code.reference').textContent)", 'the code');
    assert.ok((await page.run('t.why()')).includes('sends the same request again with this code'), 'what it is for');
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
    await page.wait("t.top().includes('ready to spend')", 'the send form');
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
    await page.wait(`${main}.includes('This page may not approve it.')`, 'the note');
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
      await page.wait("t.top().includes('ready to spend')", 'the form');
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
    await open('wallet/earnings');
    const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === '${title}')`;
    await page.wait(`${card('Training rewards')}?.textContent.includes('In review')`, 'the training rewards');
    const key = name => page.run(`[...${card('Training rewards')}.querySelectorAll('.key')].find(node => node.firstChild.nextSibling.textContent === '${name}').querySelector('b').textContent`);
    // 1.8 and 2.12 are new. 2.4 landed 7,600 blocks ago: a quarter and one sixth of the rest are paid. 1.6 and a repair of 0.02 had their quarter.
    // 2 is paid out, and 1.98000001 was cancelled before its first part.
    assert.deepEqual([await key('In review'), await key('Being paid'), await key('Paid'), await key('Cancelled')], ['3.92 NACRE', '2.71 NACRE', '3.3 NACRE', '1.98 NACRE']);
    const rewards = await page.run(`${card('Training rewards')}.textContent`);
    for (const part of ['0.53 NACRENext paymentAbout ', '1.98 NACRE cancelled. A fault was proven.', 'Paid out.', 'Repair payment']) assert.ok(rewards.includes(part), `shows ${part}: ${rewards}`);
    await page.run(`${card('Training rewards')}.scrollIntoView()`);
    await shot('rewards');
    // Mining pay has a card of its own, and no sum has both.
    const mining = await page.run(`${card('Mining')}.textContent`);
    assert.ok(mining.includes('Improvement share') && !mining.includes('Training reward') && !rewards.includes('Improvement share'), mining);
    // The parts of one reward add up to it, with their blocks and days.
    const details = async text => { await page.run(`t.button('Details', [...${card('Training rewards')}.querySelectorAll('.line')].find(node => node.textContent.includes('${text}'))).click()`); await page.wait("t.top().includes('Whole reward')", 'the parts'); };
    await details('2.4 NACRE');
    const rows = await page.run("[...document.querySelectorAll('dialog[open] tbody tr')].map(row => [...row.cells].map(cell => cell.textContent))");
    assert.deepEqual(rows.map(([, , block, units, state]) => [block, units, state]), [
      ['45,651', '0.6 NACRE', 'Paid'], ['50,034', '0.3 NACRE', 'Paid'], ['54,417', '0.3 NACRE', 'Next'], ['58,800', '0.3 NACRE', 'Later'], ['63,183', '0.3 NACRE', 'Later'], ['67,566', '0.3 NACRE', 'Later'], ['71,949', '0.3 NACRE', 'Later']]);
    await shot('reward-parts');
    await page.run("document.querySelector('dialog[open]').close()");
    await details('cancelled');
    const gone = await page.run('t.top()');
    for (const part of ['1.98000001 NACRE cancelled', 'A fault was proven', 'Taken. A fault was proven']) assert.ok(gone.includes(part), `the cancelled one shows ${part}: ${gone}`);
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
    // A dashboard without these grants names the missing functions behind the icon.
    const today = await session({ served: 'today', without: ['safety/status', 'safety/findings', 'safety/payments', 'wallet/safety'] });
    await today.open('advanced/safety');
    await today.page.wait("document.querySelector('main').textContent.includes('Not allowed on this page')", "the missing functions");
    assert.ok((await today.page.run('t.why()')).includes('safety/findings'));
    await today.open('wallet/earnings');
    await today.page.wait("t.why().includes('wallet/safety')", 'the missing function of the wallet');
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
      await open('training/chat');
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
      await open('training/chat');
      await page.run("t.set('Message', 'Hi'); t.click('Send', 'main')");
      await page.wait("t.asked.some(([url]) => url === '/v1/chat/complete')");
      assert.deepEqual((await asked('chat/complete')).chat.source, { stable: true });
      await page.wait("document.querySelector('.said.assistant small')?.textContent.includes('Version from block 49,218, reviewed')");
      const release = await page.run("document.querySelector('.said.assistant small').textContent");
      assert.equal(release, 'Version from block 49,218, reviewed');
      assert.ok((await page.run("document.querySelector('.said.assistant details').textContent")).includes('Age2,016 blocks'));
      await page.run("document.querySelector('.said.assistant details').open = true");
      const ids = await page.run("[...document.querySelectorAll('.said.assistant details .id')].map(button => button.dataset.value)");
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
    await open('training/model');
    await page.wait(`${main}.includes('Version from block 49,218')`, 'the version in use');
    for (const part of ['Reviewed', 'About 14 days', 'In use: block 49,218']) assert.ok((await page.run(main)).includes(part), `shows ${part}: ${await page.run(main)}`);
    assert.ok((await page.run('t.why()')).includes('Training always uses the newest one.'));
    await shot('version');
    await open('training/chat');
    await say('Hi');
    await page.wait(`${main}.includes('Version from block 49,218, reviewed')`, 'the first answer', 12);
    assert.deepEqual((await asked('chat/complete')).chat.source, { stable: true });
    await shot('chat-stable');
    // The review can take up to four weeks. More or less is refused here already.
    await open('training/model');
    const wait = async (blocks, text) => { await page.run(`t.set('Use a version after', '${blocks}'); t.click('Save')`); await page.wait(text, `the review time of ${blocks}`); };
    await page.run("t.click('Change review time')");
    await wait('4033', "t.top().includes('Use 2,016 to 4,032 blocks.')");
    await wait('2015', "t.top().includes('Use 2,016 to 4,032 blocks.')");
    assert.equal(await asked('model/set-wait'), null);
    await shot('wait');
    await wait('3024', "!document.querySelector('dialog[open]')");
    assert.deepEqual(await asked('model/set-wait'), { wait: '3024' });
    // 48,210 is one of the versions with a fault, so the one before them is used.
    await page.wait(`${main}.includes('Version from block 48,133') && ${main}.includes('About 21 days')`, 'the older version', 12);
    // Without a reviewed version nothing is asked, and the newest does not take its place.
    safety.state.stable = 'none-eligible';
    await open('advanced/answers');
    await page.wait(`${main}.includes('No reviewed version right now')`, 'the missing version');
    assert.ok((await page.run(main)).includes('The next one comes in '), await page.run(main));
    await shot('stable-none');
    await open('training/chat');
    await page.run('t.asked.length = 0');
    await say('Hello');
    await page.wait("document.querySelector('main .form-error:not([hidden])')?.textContent.includes('No reviewed version right now')", 'the refusal');
    assert.deepEqual([await asked('chat/complete'), await answers()], [null, 0], 'no question goes out');
    safety.state.stable = 'missing-data';
    await open('advanced/answers');
    await page.wait(`${main}.includes('The reviewed version is not on this computer') && t.button('Download it')`, 'the missing data');
    await page.run("t.click('Start answering')");
    await page.wait("document.querySelector('.toast.bad')", 'the refusal to serve');
    assert.equal(await asked('model/release'), null, 'nothing is served in its place');
    // Only a person chooses the newest, after a plain warning.
    await open('training/model');
    await page.run("t.click('Use newest', 'main')");
    await page.wait("t.top().includes('Use the newest version?')", 'the question');
    assert.ok((await page.run('t.top()')).includes('It has not had its two weeks of review'));
    await shot('latest-ask');
    await page.run("t.click('Cancel', 'dialog[open]')");
    await open('training/chat');
    await say('Hello');
    await page.wait("document.querySelector('main .form-error:not([hidden])')", 'still nothing');
    assert.equal(await asked('chat/complete'), null, 'a cancelled question changes nothing');
    await open('training/model');
    await page.run("t.click('Use newest', 'main')");
    await page.wait("t.top().includes('Use the newest version?')", 'the question again');
    await page.run("t.click('Use newest', 'dialog[open]')");
    await page.wait(`${main}.includes('You chose the newest version')`, 'the notice that stays');
    await open('training/chat');
    await say('Hello');
    await page.wait(`${main}.includes('Version from block 51,234, newest')`, 'the answer', 12);
    assert.deepEqual((await asked('chat/complete')).chat.source, { latest: true });
    await shot('chat-latest');
    // Going back or loading the page again ends that choice.
    safety.state.stable = null;
    await open('training/model');
    await page.run("t.click('Back to the reviewed one', 'main')");
    await page.wait(`!${main}.includes('You chose the newest version')`, 'the way back');
    await page.run("import('/state.js').then(s => { s.release.latest = true; location.reload(); })");
    await page.wait("typeof t === 'undefined' && document.querySelector('.shell')", 'the page after a reload');
    await page.wait(`${main}.includes('Version in use') && !${main}.includes('You chose the newest version')`, 'the reviewed version again');
    // A paid question about block 6,000 is protected for a recent release until 16 blocks after that release, and for a stable one until block 6,016.
    assert.deepEqual(await page.run(`import('/service.js').then(({ band }) => [[5985, 6000], [5984, 6000], [3984, 6000], [3985, 6000], [6001, 6000], [0, 2016], [0, 2015]].map(([release, from]) => { const found = band(release, BigInt(from), true); return found && found.name + ' ' + found.last; }).concat(band(3984, 6000n, false)))`),
      ['recent 6001', null, 'stable 6016', null, null, 'stable 2032', null, null]);
    // A chain younger than the review time has none yet, and says from when.
    const young = await session({ scene: 'empty' });
    await young.open('training/model');
    await young.page.wait(`${main}.includes('No reviewed version yet')`, 'the young chain');
    assert.ok((await young.page.run(main)).includes('The first one comes in 2,016 blocks, about 14 days.'), await young.page.run(main));
    await young.end();
    await end();
  },
  async unopenedReportUsesCheckedWalletStatus() {
    const { node, page, open, end } = await session();
    const main = "document.querySelector('main').textContent";
    try {
      await open('wallet/earnings');
      await page.wait(`${main}.includes('Being paid')`, 'training rewards from the wallet read');
      node.safety.state.report = { openUntil: 234, expiryDisposition: 'refund' };
      await open('advanced/safety');
      await page.wait(`${main}.includes('For a report')`, 'the deposit from the wallet read');
      const requests = await page.run("t.asked.filter(([url]) => url === '/v1/wallet/safety')");
      assert.ok(requests.length >= 2);
      for (const [, input] of requests) assert.deepEqual(input, { account: node.account, source: { head: true } });
      const text = await page.run(main);
      assert.match(text, /If the report is not opened by block 234, it comes back\./);
    } finally { await end(); }
  },
  async walletHistoryShowsSpendableInstallment() {
    const { page, end } = await session();
    try {
      const states = await page.run(`Promise.all([import('/ui.js'), import('/dom.js')]).then(([{ unlock }, { h }]) => [
        unlock({ kind: 'author-lot', unlock: '2217', first_installment: '2217', paid: '83429', unpaid: '250290', canceled: '0' }, '2217'),
        unlock({ kind: 'installment', unlock: null }, '2217'),
        unlock({ kind: 'author-lot', unlock: '2217', paid: '83429', unpaid: '0', canceled: '250290' }, '2218'),
        unlock({ kind: 'block-pay', unlock: '2217' }, '2217'),
      ].map(state => h('p', null, state).textContent))`);
      assert.deepEqual(states, [
        '0.000834 NACRE paid, 0.0025 NACRE still to come',
        'Ready to spend',
        '0.000834 NACRE paid, 0.0025 NACRE cancelled',
        'Ready to spend',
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
    await open('advanced/safety');
    await page.wait(`${main}.includes('Read a secret and sent it')`, 'the faults');
    for (const part of ['1 fault is not repaired', 'Sent data it was told to keep', 'Took an action it was told not to take', 'Not known', 'By ', 'Place 1 in line', '0.505 NACRE', 'No reason given']) assert.ok((await page.run(main)).includes(part), `shows ${part}`);
    await clean('the list of faults');
    await shot('faults');
    for (const [i, part] of [[0, 'Not repaired'], [1, 'Repaired'], [2, 'Not known']]) {
      await page.run(`[...document.querySelectorAll('main button')].filter(node => node.textContent === 'Details')[${i}].click()`);
      await page.wait(`t.top().includes('Proven fault') && t.top().includes('${part}')`, 'one fault');
      await clean(`fault ${i}`);
      if (i === 1) for (const text of ['0.435 NACRE', '0.02 NACRE', 'Number 1']) assert.ok((await page.run('t.top()')).includes(text), `the fault shows ${text}: ${await page.run('t.top()')}`);
      if (i === 1) await shot('fault');
      await page.run("document.querySelector('dialog[open]').close()");
    }
    // The edit itself: what its checks said, what was proven since and what it cost.
    await open('wallet/earnings');
    await clean('the wallet');
    await open('advanced/files');
    await page.wait(`${main}.includes('Versions with a fault')`, 'the versions');
    const skipped = "[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent.trim() === 'Versions with a fault')";
    await page.run(`t.button('Details', ${skipped}).click()`);
    await page.wait("t.top().includes('A fault was proven at block 51,194')", 'the edit');
    for (const part of ['Passed the safety checks', 'Read a secret and sent it. Not repaired yet. 2.02000001 NACRE of its reward was taken.']) assert.ok((await page.run('t.top()')).includes(part), `the edit shows ${part}: ${await page.run('t.top()')}`);
    await clean('the edit');
    await page.run("[...document.querySelectorAll('dialog[open] h3')].find(node => node.textContent === 'Safety').scrollIntoView()");
    await shot('edit-fault');
    await page.run("document.querySelector('dialog[open]').close()");
    // A live edit whose checks failed.
    safety.state.veto = true;
    await open('advanced/improvements');
    await page.wait("t.button('Details', document.querySelector('main table'))", 'the improvements');
    await page.run("t.button('Details', document.querySelector('main table')).click()");
    await page.wait("t.top().includes('2 of 8 safety checks failed')", 'the failed checks');
    await clean('the failed checks');
    await page.run("[...document.querySelectorAll('dialog[open] h3')].find(node => node.textContent === 'Safety').scrollIntoView()");
    await shot('edit-checks');
    await page.run("document.querySelector('dialog[open]').close()");
    // Requests of agents, waiting and over, and the review of one.
    await open('approvals');
    await page.wait(`${main}.includes('Read your improvements')`, 'the requests');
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
  // ---- keys that train, and the key this page pays with
  // From an empty Training screen to a computer that trains, with one command and one approval.
  async trainkey() {
    const { node, page, open, asked, shot, end } = await session();
    node.machines.items = node.machines.items.filter(item => item.kind !== 'training');
    node.training.status.loop = null;
    await open('training');
    assert.ok((await page.run(`${cardOf('Your training')}.textContent`)).includes('This computer can look for improvements'));
    await shot('train-empty');
    await page.run("t.click('Train with this machine', 'main')");
    await page.wait("t.top().includes('Locked each time')", 'the form');
    const text = await page.run('t.top()');
    for (const part of [await addressHere(page, node.account), '0.04 NACRE', 'It cannot send payments', 'Enough for 1 improvement a day.', 'My wallet is on another computer']) assert.ok(text.includes(part), `${part}: ${text}`);
    assert.deepEqual(await page.run(RULES), []);
    await shot('train-form');
    // A limit that is too low says so while it is typed, and an end that is too early is refused.
    await page.run("t.set('Name of this computer', 'Studio'); t.set('Daily limit', '0.01')");
    assert.ok((await page.run('t.top()')).includes('Too low. One improvement needs 0.04 NACRE.'));
    await page.run("t.set('Daily limit', '0.12'); window.end = document.querySelector('dialog input[type=date]').value; t.set('Ends on', '2020-01-01'); t.click('Prepare for review')");
    await page.wait("t.top().includes('or later. An attempt that starts now needs that long.')", 'the refused end');
    assert.equal(await asked('wallet/training-request'), null);
    await page.run("t.set('Ends on', window.end); t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve this computer')", 'the command');
    const [sent] = (await asked('wallet/training-request')).items;
    assert.deepEqual([sent.kind, sent.label, sent.limit, 'replace' in sent], ['local', 'Studio', '12000000', false]);
    assert.ok(Number(sent.end_ms) > Date.now() + 6 * 86400000);
    const [id] = node.machines.drafts.keys();
    assert.equal(await page.run("document.querySelector('dialog[open] .copybox code').textContent"), `nacre wallet approve-request --id ${id}`);
    for (const part of ['Wait for the password prompt', 'passphrase if it asks for one', 'type yes once', 'Never type your recovery words', 'Ends in 1', '0.12 NACRE']) assert.ok((await page.run('t.top()')).includes(part), part);
    assert.deepEqual(await page.run(RULES), []);
    assert.deepEqual(await page.run(STAGES), ['Queued: Next', 'Key active: Next', 'Training: Next']);
    await shot('train-command');
    node.machines.slow = true;
    node.machines.approve();
    await page.wait(`${STAGES}[0] === 'Queued: Now'`, 'the approval', 8);
    assert.equal(await page.run("Boolean(document.querySelector('dialog[open] .copybox'))"), false, 'the command is used up');
    await shot('train-queued');
    // The block has the key before this computer has it in place. That is no failure.
    node.tick();
    await page.run("new Promise(resolve => setTimeout(resolve, 3200))");
    assert.equal(await page.run(`${STAGES}[0]`), 'Queued: Now');
    node.machines.install();
    await page.wait(`${STAGES}[1] === 'Key active: Done'`, 'the key', 8);
    assert.ok((await page.run('t.top()')).includes('Your agent can set up the training program now.'));
    await shot('train-active');
    await end();
  },
  // A program that already runs takes the key by itself. A request can be closed, opened again and taken back.
  async trainagain() {
    const { node, page, open, asked, shot, end } = await session();
    node.machines.items = node.machines.items.filter(item => !(item.kind === 'training' && item.local));
    await open('wallet/security');
    const card = cardOf('Training machines');
    const prepare = async () => {
      await page.run("t.click('Train with this machine', 'main')");
      await page.wait("t.top().includes('Locked each time')", 'the form');
      // The training program knows what this computer is called.
      assert.equal(await page.run("document.querySelector('dialog input[name=label]').value"), 'studio');
      await page.run("t.click('Prepare for review')");
      await page.wait("t.top().includes('Approve this computer')", 'the command');
    };
    await prepare();
    await page.run("document.querySelector('dialog[open] header button').click()");
    // The Training screen has it too, before anybody approved it.
    await open('training');
    assert.ok(await page.run(`Boolean(t.button('Continue', ${cardOf('Key of this computer')}))`));
    await open('wallet/security');
    await page.wait(`${card}.textContent.includes('Waiting for you')`, 'the request in the list', 8);
    await shot('train-waiting');
    await page.run(`t.button('Continue', ${card}).click()`);
    await page.wait("t.top().includes('Approve this computer')", 'the same request');
    await page.run("t.click('Cancel request', 'dialog[open]')");
    await page.wait(`!document.querySelector('dialog[open]') && !${card}.textContent.includes('Waiting for you')`, 'the cancelled request', 8);
    assert.ok((await asked('wallet/training-cancel')).id);
    await prepare();
    node.machines.approve();
    node.tick();
    await page.wait(`${STAGES}[2] === 'Training: Done'`, 'the training', 10);
    await shot('train-done');
    await page.run("t.click('Done', 'dialog[open]')");
    await page.wait(`${card}.textContent.includes('This computer')`, 'the new machine', 8);
    // One that nobody approves runs out, and says that nothing happened.
    node.machines.lives = 1500;
    await page.run(`t.button('Renew', ${card}).click()`);
    await page.wait("t.top().includes('Renew this key')", 'the renewal');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('The time for this request is over')", 'the end of the request', 10);
    await shot('train-over');
    await end();
  },
  // This computer has no wallet. It makes a key, shows its code and gives a file for the other computer.
  async joinkey() {
    const { node, page, open, asked, shot, end } = await session({ keyless: 'paid' });
    node.machines.items = node.machines.items.filter(item => item.kind !== 'training');
    node.training.status.loop = null;
    await page.run('window.saved = []; URL.createObjectURL = blob => { window.saved.push(blob); return "blob:none"; }; HTMLAnchorElement.prototype.click = function () { window.saved.push(this.download); }');
    await open('training');
    await page.run("t.click('Train with this machine', 'main')");
    await page.wait("t.top().includes('Address of your account')", 'the address');
    assert.deepEqual(await page.run(RULES), []);
    await shot('join-address');
    await page.run(`t.set('Address of your account', '${await addressHere(page, node.account)}'); t.click('Next')`);
    await page.wait("t.top().includes('Locked each time')", 'the form');
    await page.run("t.set('Name of this computer', 'Garage 2'); t.click('Prepare for review')");
    await page.wait("t.top().includes('Join with this computer')", 'the command');
    const [id] = node.machines.drafts.keys();
    assert.equal((await asked('wallet/training-request')).items[0].kind, 'join');
    assert.equal(await page.run("document.querySelector('dialog[open] .copybox code').textContent"), `nacre wallet join-request --id ${id}`);
    assert.ok((await page.run('t.top()')).includes('It needs no password.'));
    await shot('join-command');
    // Too early: there is no key yet.
    await page.run("t.click('Save join file', 'dialog[open]')");
    await page.wait("document.querySelector('.toasts')?.textContent.includes('Run the command first.')", 'the refusal');
    node.machines.make();
    const code = codeOf(joinFile(id)).slice(0, 20).match(/.{4}/g).join(' ');
    await page.wait("document.querySelector('dialog[open] .sum.code')", 'the code', 8);
    assert.equal(await page.run("document.querySelector('dialog[open] .sum.code').textContent"), code);
    await page.run("t.click('Save join file', 'dialog[open]')");
    await page.wait('window.saved.length === 2', 'the file');
    assert.equal(await page.run('window.saved[1]'), 'nacre-join-garage-2.bin');
    assert.equal(await page.run('window.saved[0].size'), joinFile(id).length);
    assert.deepEqual(await page.run(RULES), []);
    await page.run("document.querySelector('.toasts')?.replaceChildren()");
    await shot('join-code');
    // It can be closed and opened again from here, also when this computer does not list the account.
    await page.run("document.querySelector('dialog[open] header button').click()");
    await page.wait(`t.button('Continue', ${cardOf('Key of this computer')} ?? document.createElement('i'))`, 'the open request', 8);
    await page.run(`t.button('Continue', ${cardOf('Key of this computer')}).click()`);
    await page.wait("document.querySelector('dialog[open] .sum.code')", 'the same code', 8);
    // The other computer approves it just in time. This one sees that only later, with the block, and never says that nothing happened.
    await page.run("Date.now = (real => () => real() + 16 * 60000)(Date.now)");
    await page.wait("t.top().includes('it shows up here with the next block.')", 'the end of the time', 8);
    node.machines.joined();
    await page.wait(`${STAGES}[0] === 'Queued: Now'`, 'the approval', 8);
    node.tick();
    await page.wait(`${STAGES}[1] === 'Key active: Done'`, 'the key', 8);
    await shot('join-active');
    page.problems.splice(0, page.problems.length, ...page.problems.filter(text => !text.includes('404')));
    await end();
  },
  // On the computer with the wallet: two files, their codes, and one approval for both.
  async addkeys() {
    const { node, page, open, asked, shot, end } = await session();
    await open('wallet/security');
    await page.run("t.click('Add another computer', 'main')");
    await page.wait("t.top().includes('Join files')", 'the form');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Choose at least one join file.')", 'the empty list');
    const files = ['Attic', 'Office'].map(name => ({ name, bytes: joinFile(name) }));
    const drop = list => page.run(`(() => {
      const data = new DataTransfer();
      for (const [name, text] of ${JSON.stringify(list)}) data.items.add(new File([Uint8Array.from(atob(text), c => c.charCodeAt(0))], name));
      document.querySelector('dialog[open] .drop').dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: data }));
    })()`);
    // The same file twice is one computer.
    await drop([...files, files[0]].map(({ name, bytes }) => [`nacre-join-${name.toLowerCase()}.bin`, bytes.toString('base64')]));
    await page.wait("document.querySelectorAll('dialog[open] .job-list .code').length === 2", 'both files');
    for (const { bytes } of files) assert.ok((await page.run('t.top()')).includes(codeOf(bytes).slice(0, 20).match(/.{4}/g).join(' ')));
    await drop([['picture.png', Buffer.alloc(20000).toString('base64')]]);
    await page.wait("document.querySelector('.toasts')?.textContent.includes('this is not a join file')", 'the wrong file');
    await page.run("document.querySelector('.toasts').replaceChildren()");
    assert.deepEqual(await page.run(RULES), []);
    await shot('add-files');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve the other computers')", 'the command');
    assert.deepEqual((await asked('wallet/training-request')).items, files.map(({ bytes }) => ({ kind: 'import', file: bytes.toString('base64url') })));
    for (const part of ['Compare each code', 'Stop if one is different', 'type yes once']) assert.ok((await page.run('t.top()')).includes(part), part);
    assert.deepEqual(await page.run(RULES), []);
    await shot('add-command');
    node.machines.approve();
    await page.wait(`${STAGES}.includes('Queued: Now')`, 'the approval', 8);
    node.tick();
    await page.wait("t.top().includes('The other computers have their keys')", 'both keys', 8);
    await shot('add-active');
    await page.run("t.click('Done', 'dialog[open]')");
    await page.wait(`${cardOf('Training machines')}.querySelectorAll('.key-row').length === 4`, 'all four machines', 8);
    await end();
  },
  // Every state of a key in words, the way to renew it and the way to end it.
  async machinelist() {
    const { node, page, open, asked, shot, end } = await session();
    const { items, machine } = node.machines;
    items.push(machine('Attic', false, 'limit-reached', { used: '8000000', remaining: '0' }), machine('Old laptop', false, 'expired'), machine('Lent out', false, 'revoked'),
      machine('Office', true, 'incomplete', { blocker: 'Run nacre wallet training-access on this host.' }), machine('Shed', false, 'displaced'), machine(null, false, 'queued'));
    await open('wallet/security');
    const card = cardOf('Training machines');
    const rows = Object.fromEntries((await page.run(`[...${card}.querySelectorAll('.key-row')].map(row => [row.querySelector('b').textContent, row.textContent])`)));
    for (const [name, ...parts] of [['Studio', 'This computer', 'Active', '0.04 NACRE of 0.08 NACRE', 'Renew', 'Revoke'], ['Garage', 'Another computer', 'Ends soon', 'Renew it on that computer'], ['Attic', 'Limit reached', 'It goes on by itself'],
      ['Old laptop', 'Ended', 'Remove'], ['Lent out', 'Revoked'], ['Office', 'Not finished', 'It cannot be used'], ['Shed', 'Undone'], ['Without a name', 'Queued', 'It waits for the next block.']]) for (const part of parts) assert.ok(rows[name]?.includes(part), `${name} ${part}: ${rows[name]}`);
    assert.equal(rows.Garage.includes('RenewRevoke'), false, 'only its own computer renews a key');
    assert.deepEqual(await page.run(RULES), []);
    await page.run(`${card}.scrollIntoView()`);
    await shot('machines');
    // The new key takes the place of the old one.
    await page.run(`t.button('Renew', ${card}).click()`);
    await page.wait("t.top().includes('Renew this key')", 'the renewal');
    assert.ok((await page.run('t.why()')).includes('the old one ends'));
    await shot('renew');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve this computer')", 'the command');
    assert.equal((await asked('wallet/training-request')).items[0].replace, items[0].fingerprint);
    await page.run("t.click('Cancel request', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the list');
    // A lost computer: its key ends from here.
    const garage = `[...${card}.querySelectorAll('.key-row')].find(row => row.textContent.includes('Garage'))`;
    await page.run(`t.button('Revoke', ${garage}).click()`);
    await page.wait("t.top().includes('It cannot be undone')", 'the question');
    assert.ok((await page.run('t.top()')).startsWith('Revoke the key of Garage?'));
    assert.deepEqual(await page.run(RULES), []);
    await shot('revoke');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve the end of this key')", 'the command');
    assert.deepEqual((await asked('wallet/training-request')).items, [{ kind: 'revoke', fingerprint: items.find(item => item.label === 'Garage').fingerprint }]);
    node.machines.approve();
    await page.wait(`${STAGES}[0] === 'Queued: Now'`, 'the approval', 8);
    node.tick();
    await page.wait("t.top().includes('The key has ended')", 'the end of the key', 8);
    await end();
  },
  // The dead end of an account that cannot pay from here is the way to a key that can.
  async paykey() {
    const { node, page, open, asked, shot, end } = await session({ unpaid: true, without: ['chain/head'] });
    await open('wallet');
    const card = cardOf('Balance');
    assert.ok((await page.run(`${card}.textContent`)).includes('Payments from this page are off'), 'a key that trains pays nobody');
    assert.equal(await page.run(`Boolean(t.button('Send', ${card}))`), false);
    await shot('pay-off');
    await page.run(`t.button('Set up payments from this page', ${card}).click()`);
    await page.wait("t.top().includes('You still confirm every payment here.')", 'the form');
    assert.deepEqual(await page.run(RULES), []);
    // An end that is over is refused before anything goes out.
    await page.run("window.end = document.querySelector('dialog input[type=date]').value; t.set('Daily limit', '1'); t.set('Ends on', '2020-01-01'); t.click('Prepare for review')");
    await page.wait("/choose .* or later\\.$/.test(document.querySelector('dialog[open] .form-error').textContent)", 'the refused end');
    await page.run("t.set('Ends on', window.end)");
    // Only chosen accounts, and each has to be an address.
    await page.run("t.set('Daily limit', '200'); t.set('Can pay', 'list'); t.set('Accounts', 'nobody'); t.click('Prepare for review')");
    await page.wait("t.top().includes('number 1 is not a valid address')", 'the wrong address');
    await shot('pay-list');
    const friend = 'ab'.repeat(32);
    await page.run(`t.set('Accounts', '${await addressHere(page, friend)}'); t.click('Prepare for review')`);
    await page.wait("t.top().includes('Approve payments from this page')", 'the command');
    assert.deepEqual((await asked('wallet/training-request')).items.map(({ kind, limit, recipients }) => [kind, limit, recipients]), [['payments', '20000000000', [friend]]]);
    assert.ok((await page.run('t.top()')).includes(await addressHere(page, friend)));
    await page.run("t.click('Cancel request', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the wallet');
    // Anyone, within the limit.
    await page.run(`t.button('Set up payments from this page', ${card}).click()`);
    await page.wait("t.top().includes('You still confirm every payment here.')", 'the form again');
    await page.run("t.set('Daily limit', '200')");
    await shot('pay-form');
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve payments from this page')", 'the command again');
    assert.equal((await asked('wallet/training-request')).items[0].recipients, null);
    assert.deepEqual(await page.run(RULES), []);
    await shot('pay-command');
    node.machines.approve();
    await page.wait(`${STAGES}[0] === 'Queued: Now'`, 'the approval', 8);
    node.tick();
    await page.wait("t.top().includes('You can pay from this page now')", 'the key', 8);
    await shot('pay-active');
    await page.run("t.click('Done', 'dialog[open]')");
    await page.wait(`t.button('Send', ${card})`, 'the way to pay', 8);
    // The key only sends, so nothing else is offered. The approval of this page does not need `chain/head` for it.
    assert.equal(await page.run(`${card}.querySelector('select')`), null);
    await page.run(`t.button('Send', ${card}).click()`);
    await page.wait("t.top().includes('ready to spend')", 'the send form');
    await page.run(`t.set('To', '${friend}'); t.set('Amount', '1'); t.click('Review')`);
    await page.wait("t.top().includes('Highest fees')", 'the review of the payment');
    await page.run("t.click('Send 1 NACRE')");
    await page.wait("document.querySelector('.toasts')?.textContent.includes('Sent.')", 'the payment');
    assert.ok(await asked('wallet/send'));
    await end();
    // Everything else says what the key may do.
    const other = await session({ unpaid: true });
    const { items, machine } = other.node.machines;
    items.push(machine('This page', true, 'queued', { kind: 'payments', recipients: null, actions: '1' }));
    other.node.tick();
    await other.open('wallet/scheduled');
    await other.page.run("t.click('Pay over time', 'main')");
    await other.page.wait("t.top().includes('This page may: Send.')", 'what this key cannot do');
    await other.end();
  },
  // What this computer lacks comes first, and only then the form.
  async trainaccess() {
    const { node, page, open, shot, end } = await session();
    node.machines.items = node.machines.items.filter(item => item.kind !== 'training');
    node.machines.missing = ['chain/block', 'chain/tx', 'service-setup', 'work/commit'];
    await open('wallet/security');
    await page.run("t.click('Train with this machine', 'main')");
    await page.wait("t.top().includes('One step first')", 'the missing permission');
    assert.equal(await page.run("document.querySelector('dialog[open] .copybox code').textContent"), 'nacre wallet training-access');
    assert.ok((await page.run('t.why()')).includes('Missing here: chain/block, chain/tx, work/commit.'));
    assert.deepEqual(await page.run(RULES), []);
    await shot('train-access');
    // Asking again without the command says so.
    await page.run("t.click('Check again', 'dialog[open]')");
    await page.wait("t.top().includes('Something is still missing')", 'the same step');
    assert.deepEqual(await page.run(RULES), []);
    // The training program can be set up later, so it does not hold up its key.
    node.machines.missing = ['service-setup'];
    await page.run("t.click('Check again', 'dialog[open]')");
    await page.wait("t.top().includes('Locked each time')", 'the form');
    await page.run("document.querySelector('dialog[open]').close()");
    // What only the training program needs does not hold up another computer or the end of a key.
    node.machines.missing = ['service-setup', 'work/commit', 'jobs/read'];
    await page.run("t.click('Add another computer', 'main')");
    await page.wait("t.top().includes('Join files')", 'the form for other computers');
    await end();
    // Without its own permission the page still shows the way.
    const barred = await session({ unpaid: true, without: ['wallet/training-machines', 'wallet/training-request', 'wallet/training-join', 'wallet/training-cancel'] });
    await barred.open('wallet/security');
    assert.ok((await barred.page.run(`${cardOf('Training machines')}.textContent`)).includes('This page needs your permission first'));
    await barred.page.run("t.click('Show how', 'main')");
    await barred.page.wait("t.top().includes('One step first')", 'the same step');
    await barred.shot('train-locked');
    await barred.page.run("document.querySelector('dialog[open]').close()");
    // The same from Training and from the wallet that cannot pay yet.
    await barred.open('training');
    assert.ok((await barred.page.run(`${cardOf('Key of this computer')}.textContent`)).includes('This page needs your permission first'));
    await barred.open('wallet');
    await barred.page.run("t.click('Set up payments from this page', 'main')");
    await barred.page.wait("t.top().includes('One step first')", 'the step before payments');
    assert.equal(await barred.page.run("document.body.textContent.includes('Not allowed on this page')"), false);
    // The command was run: the page goes on by itself, without loading it again.
    barred.node.permit();
    await barred.page.run("t.click('Check again', 'dialog[open]')");
    await barred.page.wait("t.top().includes('You still confirm every payment here.')", 'the form');
    await barred.end();
  },
  // Only a person pauses training. Every other wait says what for, in plain words.
  async trainwaits() {
    const { node, page, open, shot, end } = await session();
    const { status } = node.training;
    const mine = cardOf('Your training');
    const says = async (state, reason, run = true) => {
      Object.assign(status.loop, { state, paused_reason: reason });
      status.control = { ...status.control, run };
      await open('wallet');
      await open('training');
      return page.run(`[${mine}.querySelector('b.big').textContent, ${mine}.querySelector('.pill').textContent, ${mine}.textContent]`);
    };
    for (const [state, reason, title, pill = 'Waiting'] of [
      ['paused', 'the inference service is busy', 'Waiting: the AI model on this computer is busy'],
      ['paused', 'no approved data source', 'Waiting: no training data is approved yet'],
      ['paused', 'waiting before retrying the current parent and inputs', 'Waiting: a short break before the next try'],
      ['paused', "The training service's node permission is missing: work/commit. Add it to this service's grant.", 'Waiting: this computer needs your permission first'],
      ['paused', 'No installed session key holds the training permissions this filing needs.', 'Waiting: this computer has no key for it yet'],
      ['paused', 'waiting for a colder room', 'Waiting: a colder room'],
      ['paused', 'internal: /private/state.json is odd', 'Waiting: something on this computer is not ready yet'],
      ['error', 'node unavailable: busy', 'Waiting: the node on this computer does not answer yet'],
      ['submitted', 'Registration is unconfirmed. Checking the signed ID again. The next check is in 30 seconds.', 'Waiting: a block that takes your improvement', 'Running'],
      ['waiting-window', null, 'Waiting: the next round', 'Running']]) {
      const [big, label, all] = await says(state, reason);
      assert.deepEqual([big, label], [title, pill], reason);
      assert.equal(/paused/i.test(all), false, `${reason}: ${all}`);
      if (/permission is missing/.test(reason)) { assert.ok(await page.run(`Boolean(t.button('Show how', ${mine}))`)); await shot('train-waits'); }
      if (/session key/.test(reason)) assert.ok(await page.run(`Boolean(t.button('Train with this machine', ${mine}))`));
      if (/no approved data/.test(reason)) assert.ok(await page.run(`Boolean(t.button('Choose data', ${mine}))`));
    }
    const [big, label] = await says('stopped', 'control.json run is false', false);
    assert.deepEqual([big, label], ['Training paused', 'Paused']);
    assert.ok(await page.run(`Boolean(t.button('Resume training', ${mine}))`));
    assert.deepEqual(await page.run(RULES), []);
    await shot('train-paused');
    await end();
  },
  // A phone in the light look: nothing scrolls sideways, and the keyboard reaches every control with a visible ring.
  async keyphone() {
    const { node, page, open, shot, end } = await session({ unpaid: true }, { width: 390, height: 844, scale: 2, mobile: true, theme: 'light' });
    const fits = async name => {
      assert.equal(await page.run("[...document.querySelectorAll('.scroller, main, .card-body, dialog[open], dialog[open] .dialog-body, dialog[open] footer')].filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className || node.tagName).join(', ')"), '', name);
      assert.deepEqual(await page.run(RULES), [], name);
      await shot(`phone-${name}`);
    };
    await open('wallet/security');
    await page.run(`${cardOf('Training machines')}.scrollIntoView()`);
    await fits('machines');
    await page.run(`t.button('Renew', ${cardOf('Training machines')}).click()`);
    await page.wait("t.top().includes('Locked each time')", 'the form');
    await fits('train-form');
    // Tab from the first field: each stop is a control of this dialog, and it is outlined.
    await page.run("document.querySelector('dialog[open] input[name=label]').focus()");
    const stops = [];
    for (let i = 0; i < 12; i += 1) {
      await page.on('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
      await page.on('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
      stops.push(await page.run(`(() => { const at = document.activeElement; const ring = getComputedStyle(at).outlineStyle !== 'none' || getComputedStyle(at.closest('.control') ?? at).borderColor === getComputedStyle(document.querySelector('dialog[open] .control:focus-within') ?? at).borderColor;
        return [at.textContent.trim() || at.name || at.getAttribute('aria-label'), ring || at === document.body]; })()`));
    }
    assert.ok(stops.some(([name]) => name === 'Prepare for review'), JSON.stringify(stops));
    assert.ok(stops.every(([, ring]) => ring), JSON.stringify(stops));
    await page.run("t.click('Prepare for review')");
    await page.wait("t.top().includes('Approve this computer')", 'the command');
    await fits('train-command');
    await page.run("t.click('Cancel request', 'dialog[open]')");
    await page.wait("!document.querySelector('dialog[open]')", 'the list');
    await page.run("t.click('Add another computer', 'main')");
    await page.wait("t.top().includes('Join files')", 'the files');
    await fits('add-files');
    await page.run("document.querySelector('dialog[open]').close()");
    await open('wallet');
    await page.run("t.click('Set up payments from this page', 'main')");
    await page.wait("t.top().includes('You still confirm every payment here.')", 'the payments form');
    await fits('pay-form');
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
      // Cut, never rounded up: nobody reads more than there is.
      for (const [units, text] of [['1570586', '0.0157'], ['128455120000', '1,284.55'], ['99999999', '0.999'], ['199999999', '1.99'], ['6300000000', '63'], ['960', '0.0000096'], ['1', '0.00000001'], ['0', '0'], ['-1570586', '-0.0157'], ['-199999999', '-1.99']]) if (f.rounded(units) !== text) bad.push(units + ' reads ' + f.rounded(units));
      if (f.rounded('1234567', 'ab'.repeat(32)) !== '1,234,567') bad.push('another asset');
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
