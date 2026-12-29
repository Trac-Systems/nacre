// Check a build, read an exam plan and see what became of an edit on the
// shipping node.
//
//   node tools/dashboard/edits.mjs TEST_BINARY OUTPUT_DIR build|landed
//
// TEST_BINARY is the `ops_matrix` integration test binary. Its ignored test
// `op07::hold_an_edit_for_a_browser` starts `nacre node start` with the
// approval from the manual. The two stages can run side by side.

import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { hands, hold } from './held.mjs';

const [binary, out, stage] = process.argv.slice(2);
if (!['build', 'landed'].includes(stage)) throw new Error('Name the test binary, an output directory and a stage.');
mkdirSync(out, { recursive: true });

process.env.NACRE_DASHBOARD_STAGE = stage;
const { ready, stop } = await hold(binary, 'op07::hold_an_edit_for_a_browser');
const chrome = await launch();
try {
  const { url, account, commit, payload, height, principal } = ready;
  const page = await chrome.page();
  const shot = name => page.shot(join(out, `edits-${name}.png`), false);
  await page.go(url);
  await page.wait("document.querySelector('.shell')", 'the dashboard', 30);
  await page.run(`sessionStorage.setItem('nacre-payout', '${account}'); location.reload()`);
  await new Promise(done => setTimeout(done, 500));
  await page.wait("document.querySelector('.shell')", 'the page with an account', 30);
  const { open, click, set, text, see, close } = hands(page);
  const card = title => `[...document.querySelectorAll('.card')].find(node => node.querySelector('h2')?.textContent === '${title}')`;
  const shows = async (parts, where) => { const all = await text(); for (const part of parts) assert.ok(all.includes(part), `${where} shows ${part}: ${all}`); };

  /** Runs of two reviewed profiles: one that waits until it is stopped, and one that ends by itself. */
  const agents = async () => {
    // The node names the caller, what is left of the approval and the profiles.
    await open('contribute/train');
    await see(`Approved for ${principal}`, 'the approval', 40);
    const names = await page.run("[...document.querySelector('main select[name=profile]').options].map(option => option.textContent)");
    assert.deepEqual(names.map(name => name.split(',')[0]).sort(), ['inert', 'quick', 'waiting']);
    const left = async () => Number(/([\d,]+)Requests left/.exec(await page.run("document.querySelector('main').textContent"))[1].replaceAll(',', ''));
    const before = await left();
    const go = async profile => {
      await open('contribute/train');
      await set('Profile', String(names.indexOf(profile)));
      await see('for each run');
      await click('Review');
      await page.wait("document.querySelector('dialog.review')", 'the question', 60);
      await click('Start run');
    };
    await go('waiting');
    const row = state => page.wait(`[...document.querySelectorAll('main .job')].some(node => node.textContent.includes('${state}'))`, state, 40);
    await row('Running');
    await page.shot(join(out, 'edits-agent.png'));
    await click('Stop run');
    await page.wait("document.querySelector('dialog[open]')?.textContent.includes('Stop this run?')", 'the question');
    await click('Stop run');
    await row('Cancelled');
    await go('quick');
    await row('Complete');
    await open('home');
    await open('contribute/train');
    await see(`Approved for ${principal}`, 'the approval again', 40);
    assert.equal(await left(), before - 2, 'both runs were counted');
    console.log(`Agent runs of ${names.length} approved profiles could be chosen. One was started and stopped, another one ended by itself, and ${await left()} requests are left.`);
  };

  await open('contribute/train');
  if (stage === 'build') {
    // The edit that block 2 took is still open, and it builds on no prediction.
    await page.wait(`${card('Fees at risk')}?.textContent.includes('Open edits')`, 'the open edit', 40);
    const risk = await page.run(`${card('Fees at risk')}.textContent`);
    for (const part of ['1Open edits', 'Stands alone', 'Add the others of your group', 'Up to 17 later starts']) assert.ok(risk.includes(part), `the group shows ${part}: ${risk}`);
    await page.run(`t_ = [...${card('Fees at risk')}.querySelectorAll('button')].find(node => node.textContent === 'These are all'); t_.click()`);
    await page.wait(`!${card('Fees at risk')}.textContent.includes('Not everything is known')`, 'the whole group', 20);
    await page.run(`${card('Fees at risk')}.scrollIntoView()`);
    await shot('risk');
    console.log('One open edit without a prediction. Named as the whole group, nothing about it is unknown.');
    await page.wait(`${card('Check an edit before you register it')}?.textContent.includes('Built on the newest block')`, 'the build', 40);
    await click('Check');
    await see('Tips in the block it lands in');
    await set('Tips in the block it lands in', '0.1');
    await click('Check it');
    await page.wait("document.querySelector('dialog.review')", 'the question', 60);
    await click('Check it');
    await see('This edit fits the rules');
    await see('nacre work commit-prepare');
    await shows(['What registering it costs', 'Open edits before it1', 'Calculated from the rules', 'Smallest exam', 'With 0.1 NACRE in tips', 'Replacing the whole model later', `Exam of the trial from block ${height + 1}`, payload, 'Data of the newest block'], 'the report');
    // The page and the node agree on the stake that the tips ask for.
    const [plain, tipped] = await page.run("['Without tips', 'With 0.1 NACRE in tips'].map(name => [...document.querySelectorAll('dialog[open] .kv')].find(node => node.firstChild.textContent === name).lastChild.textContent)");
    assert.notEqual(plain, tipped);
    await page.run("document.querySelector('dialog[open] .notice.ok').scrollIntoView()");
    await shot('growth');
    await page.run("[...document.querySelectorAll('dialog[open] details')].forEach(node => { node.open = true; }); [...document.querySelectorAll('dialog[open] h3')].find(node => node.textContent.startsWith('Exam of')).scrollIntoView()");
    await shot('growth-plan');
    console.log(`A build that grows the model was checked. Its block needs ${plain}, or ${tipped} with the tips.`);
    await close();
    await open('contribute/exams');
    await click('Next to start');
    await see('Takes edits with the next block');
    await page.shot(join(out, 'edits-plan.png'));
    console.log(`The exam of the next trial: ${await page.run("[...document.querySelectorAll('main .kv')].slice(4, 8).map(node => node.textContent).join(' | ')")}`);
    if (process.platform === 'darwin') await agents();
  } else {
    await page.wait(`${card('What became of your edits')}?.textContent.includes('1 of 1')`, 'the outcome', 60);
    await page.run(`${card('What became of your edits')}.scrollIntoView()`);
    await shot('outcome');
    await click('Details');
    await see('On the chain');
    await shows(['Landed', `Block ${height}`, 'Measured on this node', 'Accepted gain', 'Paid in parts. Edit rewards shows each one'], 'the edit');
    assert.ok((await page.run("document.querySelector('dialog[open] [title]').title")).startsWith(commit));
    await shot('landed');
    console.log(`The landed edit: ${await page.run("[...document.querySelectorAll('dialog[open] .kv')].slice(-2).map(node => node.textContent).join(' | ')")}`);
    await close();
  }

  // Asking whether a job is an agent has "no" as a normal answer, and the
  // review of the check is answered with 403 on purpose.
  const wrong = page.problems.filter(line => !/status of (403|404)/.test(line));
  if (wrong.length) console.log(`Browser errors:\n${wrong.join('\n')}`);
  process.exitCode = wrong.length ? 1 : 0;
} finally {
  await chrome.close();
  await stop();
}
