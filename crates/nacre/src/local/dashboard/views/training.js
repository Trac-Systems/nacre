// Training in five tabs: what it does now, what became of it, the data it may
// use, the model it makes better, and a chat with that model.

import { h } from '/dom.js';
import { node } from '/state.js';
import { attempts, sources, training } from '/training.js';
import { empty, sections } from '/ui.js';
import { answering, chat, progress } from '/views/model.js';

const VIEWS = {
  overview: ['Overview', training], results: ['Results', attempts], data: ['Data', sources],
  model: ['Model', scope => [answering(scope), progress(scope)]], chat: ['Chat', chat],
};

export default async (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const open = VIEWS[section] ? section : 'overview';
  return [sections('training', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), h('div', { class: 'grid' }, await VIEWS[open][1](scope))];
};
