// Everything that most people never need, one page each, behind one index.

import { h, icon } from '/dom.js';
import { bounties } from '/bounties.js';
import { info } from '/charts.js';
import { safety } from '/risk.js';
import { node } from '/state.js';
import { empty } from '/ui.js';
import { copy, endpoint, publish, shape, skippedReleases, versions } from '/views/model.js';
import { details, logs, proof } from '/views/network.js';
import serve from '/views/serve.js';
import { operations } from '/views/settings.js';
import { capacity, check, exams, train, trials } from '/views/work.js';

/** The pages by group: the title, what it is for and what draws it. */
const GROUPS = {
  'AI model': {
    files: ['Model files', 'Download, check, compare and export the AI model.', scope => [copy(scope), endpoint(scope), versions(scope), skippedReleases(scope), shape(scope)]],
    publish: ['Publish a version', 'Pack a version of the model for others.', publish],
    answers: ['Paid answers', 'Answer questions of others for money, or ask someone else.', serve],
  },
  'Making it better': {
    rounds: ['Rounds', 'When the network tests improvements.', trials],
    improvements: ['Your improvements', 'Everything this account entered, and agent runs.', train],
    bounties: ['Bounties', 'Rewards for things the model gets wrong.', bounties],
    questions: ['Test questions', 'Which questions decide a round.', exams],
    safety: ['Safety', 'Proven faults and their repair.', safety],
  },
  'This node': {
    checks: ['Checks', 'Check a block, a proof or a score again.', scope => [check(scope), proof(scope)]],
    limits: ['Block limits', 'How full blocks are.', capacity],
    node: ['Node details', 'Block IDs, difficulty and archives.', details],
    log: ['Log', 'Messages about the connection.', logs],
    functions: ['All functions', 'Every function of this node, for programs and agents.', operations],
  },
};
const PAGES = Object.assign({}, ...Object.values(GROUPS));

/** The list of pages, as the last tab of Settings. */
export const index = () => Object.entries(GROUPS).map(([group, pages]) => h('section', { class: 'card' }, h('header', null, h('h2', null, group)), h('div', { class: 'card-body' },
  h('ul', { class: 'index' }, Object.entries(pages).map(([name, [title, why]]) => h('li', null, h('a', { href: `#/advanced/${name}` }, title), info(why), icon('chevron', 's')))))));

export default async (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const [title, , draw] = PAGES[section] ?? [];
  if (!title) return index();
  const parts = [await draw(scope)].flat(Infinity).filter(Boolean);
  return [h('a', { class: 'crumb', href: '#/settings/advanced' }, icon('back', 's'), 'Advanced'), h('h2', { class: 'page' }, title),
    h('div', { class: 'grid' }, parts.length ? parts : h('section', { class: 'card wide' }, h('div', { class: 'card-body' }, empty('Not available', 'This version of Nacre does not have it.'))))];
};
