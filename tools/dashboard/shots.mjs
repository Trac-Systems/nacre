// Take a picture of every screen against the fake node.
//
//   node tools/dashboard/shots.mjs OUTPUT_DIR [NAME_FILTER]
//
// It fails when a page logs an error, scrolls sideways or keeps the ticket in
// its address.

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

import { launch } from './chrome.mjs';
import { WAITS, fake } from './fake.mjs';

const [out, filter = ''] = process.argv.slice(2);
if (!out) throw new Error('Name an output directory.');
mkdirSync(out, { recursive: true });

const SCREENS = [
  ['home', 'home'], ['wallet', 'wallet'],
  ['model', 'model'], ['model-versions', 'model/versions'], ['model-copy', 'model/copy'], ['model-publish', 'model/publish'], ['model-chat', 'model/chat'],
  ['contribute-trials', 'contribute/trials'], ['contribute-mine', 'contribute/mine'], ['contribute-training', 'contribute/training'], ['contribute-attempts', 'contribute/attempts'], ['contribute-sources', 'contribute/sources'], ['contribute-train', 'contribute/train'],
  ['contribute-check', 'contribute/check'], ['contribute-safety', 'contribute/safety'], ['contribute-capacity', 'contribute/capacity'], ['contribute-exams', 'contribute/exams'], ['contribute-bounties', 'contribute/bounties'],
  ['serve', 'serve'], ['network', 'network/chain'], ['network-peers', 'network/peers'], ['network-log', 'network/logs'], ['approvals', 'approvals'],
  ['settings', 'settings'], ['settings-upgrades', 'settings/upgrades'], ['settings-operations', 'settings/operations'],
];
const PHONE = { width: 390, height: 844, scale: 2, mobile: true };
const SETS = [
  { name: '', node: { served: 'all' }, screens: SCREENS },
  { name: 'today-', node: { served: 'today' }, screens: SCREENS.filter(([name]) => ['home', 'wallet', 'model', 'contribute-mine', 'contribute-train', 'contribute-check', 'contribute-safety', 'serve', 'network', 'approvals', 'settings'].includes(name)) },
  { name: 'empty-', node: { scene: 'empty' }, screens: SCREENS.filter(([name]) => ['home', 'wallet', 'model', 'model-chat', 'contribute-trials', 'contribute-training', 'contribute-attempts', 'contribute-sources', 'contribute-safety', 'serve', 'network-peers', 'approvals'].includes(name)), blank: true },
  { name: 'trouble-', node: { scene: 'trouble' }, screens: SCREENS.filter(([name]) => ['home', 'contribute-mine'].includes(name)) },
  { name: 'phone-', node: { served: 'all' }, view: PHONE, screens: SCREENS.filter(([name]) => ['home', 'wallet', 'model', 'model-publish', 'contribute-trials', 'contribute-mine', 'contribute-training', 'contribute-attempts', 'contribute-sources', 'contribute-check', 'contribute-safety', 'contribute-exams', 'serve', 'approvals', 'network', 'network-peers', 'settings', 'settings-upgrades'].includes(name)) },
  // A miner that is on but holds its work, once for every reason.
  ...Object.keys(WAITS).flatMap(waits => [['', undefined], ['phone-', PHONE]].map(([size, view]) =>
    ({ name: `${size}wait-${waits}-`, node: { waits }, view, screens: SCREENS.filter(([name]) => ['home', 'contribute-mine'].includes(name)) }))),
];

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
  if (!set.blank) await page.run(`sessionStorage.setItem('nacre-payout', '${node.account}'); location.reload()`);
  await page.wait("document.querySelector('.shell')", 'the page after a reload');
  if (set.name === '') { node.tick(); node.tick(); await page.wait("document.querySelector('.feed li')", 'activity'); }
  for (const [name, path] of screens) {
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
    const wide = await page.run("[...document.querySelectorAll('.scroller, main, .card')].filter(node => node.scrollWidth > node.clientWidth + 1).map(node => node.className || node.tagName).join(', ')");
    if (wide) problems.push(`${set.name}${name}: scrolls sideways (${wide})`);
  }
  // The Serve screen asks whether paid answers are open. A node without a provider, a closed one and one without the asked files all refuse that.
  problems.push(...page.problems.filter(text => !/serve\/(status|request)$/.test(text)).map(text => `${set.name}: ${text}`));
  await page.close();
  node.close();
}));
await chrome.close();
console.log(problems.length ? problems.join('\n') : 'No problems.');
process.exitCode = problems.length ? 1 : 0;
