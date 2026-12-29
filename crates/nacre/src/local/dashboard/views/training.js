// Taking part in training the shared model, in five tabs: what this computer
// does now, what became of it, the data it may use, the model it makes better,
// and a chat with that model.

import { info } from '/charts.js';
import { h } from '/dom.js';
import { node } from '/state.js';
import { attempts, sources, training } from '/training.js';
import { empty, sections } from '/ui.js';
import { answering, chat, progress } from '/views/model.js';

const WHY = 'Nacre trains one open language model in public. Your computer looks for changes that make it better, the network tests each one, and accepted ones become part of the model and earn NACRE.';

const VIEWS = {
  overview: ['Overview', training], results: ['Results', attempts], data: ['Data', sources],
  model: ['Model', scope => [answering(scope), progress(scope)]], chat: ['Chat', chat],
};

export default async (scope, section) => {
  if (!node.status) return empty('Starting', 'Waiting for the node to answer.');
  const open = VIEWS[section] ? section : 'overview';
  return [h('h2', { class: 'page' }, 'Help train the shared model ', info(WHY)), sections('training', open, Object.entries(VIEWS).map(([name, [text]]) => [name, text])), h('div', { class: 'grid' }, await VIEWS[open][1](scope))];
};
