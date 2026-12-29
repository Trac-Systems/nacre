// Element helpers. Text always goes in as text nodes, so data from the node
// can never become markup.

const SVG = 'http://www.w3.org/2000/svg';

function apply(node, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'style') for (const [key, item] of Object.entries(value)) node.style.setProperty(key, item);
    else if (name === 'value') node.value = value;
    else node.setAttribute(name, value === true ? '' : value);
  }
  add(node, children);
  return node;
}

function add(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false || child === '') continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export const h = (tag, props, ...children) => apply(document.createElement(tag), props, children);
export const s = (tag, props, ...children) => apply(document.createElementNS(SVG, tag), props, children);

export function fill(node, ...children) {
  node.replaceChildren();
  add(node, children);
  return node;
}

const ICONS = {
  home: ['M4 11.5 12 4l8 7.5', 'M6.5 10v10h11V10', 'M10 20v-5h4v5'],
  wallet: ['M4 7.5h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z', 'M4 7.5V6a2 2 0 0 1 2-2h10v3.5', 'M16.5 13.5h.01'],
  model: ['M12 3.5 20 8l-8 4.5L4 8z', 'm4 12 8 4.5 8-4.5', 'm4 16 8 4.5 8-4.5'],
  blocks: ['M12 3.500 19.500 7.800v8.400L12 20.500l-7.500-4.300V7.800z', 'M4.500 7.800 12 12l7.500-4.200', 'M12 12v8.500'],
  info: ['M12 20.500a8.500 8.500 0 1 0 0-17 8.500 8.500 0 0 0 0 17z', 'M12 11v5', 'M12 7.800h.01'],
  search: ['M10.500 17a6.500 6.500 0 1 0 0-13 6.500 6.500 0 0 0 0 13z', 'm15.500 15.500 4.500 4.500'],
  star: ['m12 4 2.400 5.100 5.600.700-4.100 3.800 1.100 5.500-5-2.800-5 2.800 1.100-5.500L4 9.800l5.600-.700z'],
  back: ['m15 6-6 6 6 6'],
  contribute: ['M4 19h16', 'M6.5 19v-6', 'M11 19V9', 'M15.500 19v-4', 'M20 5l-4.500 4.500-3-2.500L7 11'],
  serve: ['M5 5h14v5H5z', 'M5 14h14v5H5z', 'M8 7.500h.01', 'M8 16.500h.01'],
  network: ['M12 8.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5z', 'M5.500 20.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5z', 'M18.500 20.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5z', 'm10.700 8.200-4 7.500', 'm13.300 8.200 4 7.500', 'M8 18h8'],
  settings: ['M4 7h9', 'M17 7h3', 'M15 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4z', 'M4 17h3', 'M11 17h9', 'M9 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4z'],
  approvals: ['M12 3.500 19 6v5.500c0 4.300-2.900 7.400-7 9-4.100-1.600-7-4.700-7-9V6z', 'm8.800 11.800 2.300 2.300 4.200-4.400'],
  check: ['m5 12.500 4.500 4.500L19 7.500'],
  copy: ['M9 9h10v11H9z', 'M15 9V4H5v11h4'],
  alert: ['M12 4 2.800 19.500h18.400z', 'M12 10v4', 'M12 17h.01'],
  stop: ['M7 7h10v10H7z'],
  play: ['M8 5.500v13l10.500-6.500z'],
  jobs: ['M12 20.500a8.500 8.500 0 1 0 0-17 8.500 8.500 0 0 0 0 17z', 'M12 7.500V12l3 2'],
  close: ['m6 6 12 12', 'M18 6 6 18'],
  chevron: ['m9 6 6 6-6 6'],
  table: ['M4 5h16v14H4z', 'M4 10h16', 'M10 10v9'],
  chart: ['M4 19h16', 'M7 19v-7', 'M12 19V6', 'M17 19v-4'],
  send: ['M5 12h13', 'm13 6.500 5.500 5.500-5.500 5.500'],
  receive: ['M12 5v12', 'm6.500 12 5.500 5.500 5.500-5.500'],
  follow: ['M12 20a8 8 0 1 0-7.500-5.200', 'M12 12V7.500', 'M12 12l3 2', 'M3 20l1.500-5L9 17'],
  mine: ['m13 6 5 5', 'M4.500 19.500 14 10', 'M9 4.500c4.500-.6 9.500 4 10.500 10.500'],
  train: ['M4 17l5-6 4 3 7-9', 'M15 5h5v5'],
  plus: ['M12 5v14', 'M5 12h14'],
  out: ['M14 4H5v16h9', 'M10 12h10', 'm16.500 8.500 3.500 3.500-3.500 3.500'],
};

export const icon = (name, size = '') =>
  s('svg', { class: `ic ${size}`, viewBox: '0 0 24 24', 'aria-hidden': 'true' }, ICONS[name].map(d => s('path', { d })));

export function logo() {
  return h('img', { class: 'logo-mark', src: '/logo.svg', alt: '', width: 26, height: 26 });
}
