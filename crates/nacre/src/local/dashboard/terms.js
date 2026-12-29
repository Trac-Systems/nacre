// Words of the network that a newcomer does not know. The first use of each on
// a screen explains itself in one sentence. The cards draw themselves again
// all the time, so this looks for the first use after every change.

import { hint } from '/charts.js';

const TERMS = [
  ['trial', /\btrials?\b/i, 'A round in which the network tests improvements to the model and keeps the ones that really help.'],
  ['enroll', /\benroll(ing|ed|s)?\b/i, 'The first blocks of a trial, when an improvement can still join.'],
  ['exam draw', /\bexam draw\b/i, 'The time after joining has closed, when the network picks the test questions at random.'],
  ['landing', /\bland(s|ed|ing)\b/i, 'The block at the end of a trial where an accepted improvement becomes part of the model.'],
  ['stake', /\bstakes?\b/i, 'Coins you lock as a guarantee. You get them back later, unless you are proven wrong.'],
  // The browser has tabs of its own.
  ['tab', /(?<!browser )\btabs?\b/i, 'Coins you prepay to one provider, who collects only what your questions cost.'],
];
/** Controls keep their own meaning, and code is copied as it is. */
const PLAIN = 'button, a, label, input, select, textarea, code, pre, svg';

/** The first text on the screen that uses the word, inside a hint or not. */
function first(root, find) {
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  while (walk.nextNode()) {
    const { currentNode: text } = walk;
    if (find.test(text.data) && !text.parentElement.closest(PLAIN) && text.parentElement.getClientRects().length) return text;
  }
  return null;
}

function mark(root, [name, find, sentence]) {
  const text = first(root, find);
  const old = root.querySelector(`.term[data-term="${name}"]`);
  if (old && text?.parentElement === old) return;
  if (old) {
    const { parentNode } = old;
    old.replaceWith(...old.childNodes);
    // Joining the pieces can remove the text found above.
    parentNode.normalize();
    mark(root, [name, find, sentence]);
    return;
  }
  if (!text) return;
  const { 0: word, index } = find.exec(text.data);
  const rest = text.splitText(index);
  rest.splitText(word.length);
  rest.replaceWith(hint(word, name, sentence));
}

/** Keep the first use of every word on this screen explained. */
export function explainTerms(root) {
  const watch = new MutationObserver(() => {
    if (due) return;
    due = true;
    requestAnimationFrame(look);
  });
  let due = false;
  const look = () => {
    due = false;
    watch.disconnect();
    // Nobody loses the word they point at or stand on.
    if (!root.querySelector('.term:hover, .term:focus')) TERMS.forEach(term => mark(root, term));
    watch.observe(root, { childList: true, subtree: true });
  };
  look();
}
