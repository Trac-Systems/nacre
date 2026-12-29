// Take a picture of every screen against the fake node.
//
//   node tools/dashboard/shots.mjs OUTPUT_DIR [NAME_FILTER]
//
// It fails when a page logs an error, scrolls sideways, keeps the ticket in its
// address, shows a command or explains something in a paragraph.

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { address } from '../../crates/nacre/src/local/dashboard/format.js';
import { WAITS, fake } from './fake.mjs';

const [out, filter = ''] = process.argv.slice(2);
if (!out) throw new Error('Name an output directory.');
mkdirSync(out, { recursive: true });

const SCREENS = [
  ['home', 'home'],
  ['blocks', 'blocks'], ['blocks-one', 'blocks/BLOCK'], ['blocks-next', 'blocks/next'], ['blocks-account', 'blocks/ACCOUNT'],
  ['wallet', 'wallet'], ['wallet-earnings', 'wallet/earnings'], ['wallet-scheduled', 'wallet/scheduled'], ['wallet-assets', 'wallet/assets'], ['wallet-security', 'wallet/security'],
  ['mining', 'mining'], ['mining-history', 'mining/history'], ['mining-stake', 'mining/stake'],
  ['training', 'training'], ['training-results', 'training/results'], ['training-data', 'training/data'], ['training-model', 'training/model'], ['training-chat', 'training/chat'],
  ['settings', 'settings'], ['settings-connection', 'settings/connection'], ['settings-updates', 'settings/updates'], ['settings-advanced', 'settings/advanced'],
  ...['files', 'publish', 'answers', 'rounds', 'improvements', 'bounties', 'questions', 'safety', 'checks', 'limits', 'node', 'log', 'functions'].map(name => [`advanced-${name}`, `advanced/${name}`]),
  ['approvals', 'approvals'],
];
const some = (...names) => SCREENS.filter(([name]) => names.includes(name));
const PHONE = { width: 390, height: 844, scale: 2, mobile: true };
const SETS = [
  ...['dark', 'light'].flatMap(theme => [
    { name: `${theme}-`, node: { served: 'all' }, view: { theme }, screens: SCREENS },
    { name: `${theme}-phone-`, node: { served: 'all' }, view: { ...PHONE, theme }, screens: SCREENS },
    // Blocks come in without a sync job, and the miner pays an account from elsewhere.
    ...[['', {}], ['phone-', PHONE]].flatMap(([size, view]) => [
      { name: `${theme}-${size}alone-`, node: { idle: 'not-started' }, view: { ...view, theme }, screens: some('home', 'settings-connection') },
      { name: `${theme}-${size}paid-`, node: { keyless: 'paid' }, view: { ...view, theme }, screens: some('home'), unset: true },
    ]),
  ]),
  { name: 'today-', node: { served: 'today' }, screens: some('home', 'blocks', 'wallet', 'mining', 'training', 'training-model', 'advanced-improvements', 'advanced-checks', 'advanced-safety', 'advanced-answers', 'settings', 'approvals') },
  { name: 'empty-', node: { scene: 'empty' }, screens: some('home', 'blocks', 'blocks-next', 'wallet', 'mining', 'training', 'training-results', 'training-data', 'training-model', 'training-chat', 'settings-connection', 'advanced-files', 'advanced-answers', 'advanced-rounds', 'advanced-safety', 'approvals'), blank: true },
  { name: 'trouble-', node: { scene: 'trouble' }, screens: some('home', 'mining') },
  // A miner that is on but holds its work, once for every reason.
  ...Object.keys(WAITS).flatMap(waits => [['', undefined], ['phone-', PHONE]].map(([size, view]) =>
    ({ name: `${size}wait-${waits}-`, node: { waits }, view, screens: some('home', 'mining') }))),
];

/**
 * What no screen may show: a command, a file a person would have to edit, a
 * tooltip on a control, or a paragraph that explains. Text in a warning or in
 * an empty state is short, and it is the only text that is a sentence.
 */
const RULES = `(() => {
  const found = [];
  const seen = node => node.getClientRects().length > 0;
  const text = document.body.innerText;
  for (const pattern of [/\\bnacre [a-z]+[ -][a-z-]+/, /(^|\\s)--[a-z]/, /\\.nacre\\b/, /\\b[a-z-]+\\.json\\b/, /\\bterminal\\b/i, /\\b(CLI|stdin|grant of)\\b/]) {
    const at = pattern.exec(text);
    if (at) found.push('shows "' + text.slice(Math.max(0, at.index - 20), at.index + 50).replace(/\\s+/g, ' ') + '"');
  }
  for (const node of document.querySelectorAll('[title]')) found.push('has a tooltip on ' + node.tagName + ' ' + node.textContent.slice(0, 30));
  for (const node of [...document.querySelectorAll('main p, main small, dialog[open] p, dialog[open] small')].filter(seen)) {
    const words = node.textContent.trim().split(/\\s+/).length;
    const most = node.closest('.notice, .state') ? 24 : 12;
    if (words > most) found.push('explains in ' + words + ' words: ' + node.textContent.slice(0, 70));
  }
  return found;
})()`;

const problems = [];
const chrome = await launch();
await Promise.all(SETS.map(async set => {
  const screens = set.screens.filter(([name]) => (set.name + name).includes(filter));
  if (!screens.length) return;
  const node = await fake(set.node);
  const page = await chrome.page(set.view);
  await page.go(node.link());
  await page.wait("document.querySelector('.shell')", 'the first screen');
  if (await page.run('location.href.includes("ticket")')) problems.push(`${set.name}: the ticket stayed in the address`);
  if (!set.blank && !set.unset) await page.run(`sessionStorage.setItem('nacre-payout', '${node.account}'); location.reload()`);
  await page.wait("document.querySelector('.shell')", 'the page after a reload');
  if (set.node.served === 'all') { node.tick(); node.tick(); await page.wait("document.querySelector('.feed li')", 'activity', 12); }
  for (const [name, place] of screens) {
    const path = place.replace('BLOCK', node.height() - 1).replace('ACCOUNT', address(node.account, 4));
    // Requests of agents are about the newest block.
    if (name === 'approvals' && !set.blank) node.safety.reseed();
    await page.run(`location.hash = '#/${path}'`);
    try {
      await page.wait(`location.hash === '#/${path}'`);
      await new Promise(resolve => setTimeout(resolve, 120));
      await page.settle();
    } catch (error) {
      problems.push(`${set.name}${name}: ${error.message}`);
    }
    await page.shot(join(out, `${set.name}${name}.png`));
    const wide = await page.run("[...document.querySelectorAll('.scroller, main, .card, .card-body, .scroll, .seg')].filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className || node.tagName).join(', ')");
    if (wide) problems.push(`${set.name}${name}: scrolls sideways (${wide})`);
    for (const broken of await page.run(RULES)) problems.push(`${set.name}${name}: ${broken}`);
  }
  // The Serve screen asks whether paid answers are open. A node without a provider, a closed one and one without the asked files all refuse that.
  problems.push(...page.problems.filter(text => !/serve\/(status|request)$/.test(text)).map(text => `${set.name}: ${text}`));
  await page.close();
  node.close();
}));
await chrome.close();
console.log(problems.length ? problems.join('\n') : 'No problems.');
process.exitCode = problems.length ? 1 : 0;
