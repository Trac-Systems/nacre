// The manual that ships with this node, one section at a time. Its text goes
// in as text nodes, and of a link only the words are shown.

import { h, fill } from '/dom.js';
import { button, dialog, table } from '/ui.js';

let kept = null;

/** Every `##` section of the file: its name and its lines. */
async function sections() {
  if (!kept) {
    const text = await (await fetch('/manual.txt', { credentials: 'omit' })).text();
    kept = text.split(/\n(?=## )/).slice(1).map(part => {
      const [head, ...lines] = part.split('\n');
      return { name: head.slice(3).trim(), lines };
    });
  }
  return kept;
}

/** Bold words, code and links inside one paragraph. */
function inline(text) {
  const parts = [];
  let at = 0;
  for (const found of text.matchAll(/`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\([^)]*\)/g)) {
    const [all, code, bold, link] = found;
    parts.push(text.slice(at, found.index), code ? h('code', null, code) : bold ? h('b', null, bold) : link);
    at = found.index + all.length;
  }
  parts.push(text.slice(at));
  return parts;
}

const ITEM = /^(?:- |\d+\. )/;
const cells = line => line.replace(/^\||\|$/g, '').split('|').map(cell => inline(cell.trim()));

/** The kinds of text the manual uses: titles, paragraphs, lists, tables and examples. */
function draw(lines) {
  const out = [];
  let at = 0;
  const take = more => {
    const from = at;
    do at += 1; while (at < lines.length && more(lines[at]));
    return lines.slice(from, at);
  };
  while (at < lines.length) {
    const line = lines[at];
    if (!line.trim()) at += 1;
    else if (line.startsWith('```')) {
      out.push(h('pre', { class: 'exact' }, take(next => !next.startsWith('```')).slice(1).join('\n')));
      at += 1;
    } else if (line.startsWith('### ')) out.push(h('h3', null, take(() => false)[0].slice(4)));
    else if (line.startsWith('|')) {
      const [head, , ...rows] = take(next => next.startsWith('|'));
      out.push(table(cells(head), rows.map(cells)));
    } else if (ITEM.test(line)) {
      const items = [];
      for (const next of take(more => more.trim() && !more.startsWith('```'))) {
        if (ITEM.test(next)) items.push(next.replace(ITEM, ''));
        else items[items.length - 1] += ` ${next.trim()}`;
      }
      const counted = /^\d/.test(line);
      out.push(h(counted ? 'ol' : 'ul', { class: counted ? 'steps' : 'dots' }, items.map(item => h('li', null, h('span', null, inline(item))))));
    } else out.push(h('p', null, inline(take(next => next.trim() && !/^(```|### |\|)/.test(next) && !ITEM.test(next)).join(' '))));
  }
  return out;
}

async function openManual(name, at) {
  const all = await sections();
  const body = h('div', { class: 'host' });
  const show = wanted => {
    const found = all.find(section => section.name === wanted);
    fill(body, found ? draw(found.lines) : h('p', { class: 'note' }, `The manual of this version has no section "${wanted}". Choose another one above.`));
  };
  const known = all.some(section => section.name === name);
  const pick = h('select', { id: 'manual-section', onchange: event => show(event.target.value) },
    !known && h('option', { value: name, selected: true }, 'Choose a section'),
    all.map(section => h('option', { value: section.name, selected: section.name === name }, section.name)));
  show(name);
  const box = dialog({ title: 'Manual', className: 'big', body: [h('div', { class: 'field' }, h('label', { for: 'manual-section' }, 'Section'), h('div', { class: 'control' }, pick)), body] });
  // The focus starts in the list of sections, so the text moves after it.
  const place = at && [...body.children].find(part => part.textContent.includes(at));
  place?.scrollIntoView({ block: 'center' });
  return box;
}

/** Opens the manual at this section, and at the first part of it that has the words `at`. */
export const manual = (name, text, { at, tone = 'sec' } = {}) => button(text, () => { openManual(name, at); }, { small: true, tone });
