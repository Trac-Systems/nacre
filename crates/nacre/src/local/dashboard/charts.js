// Charts are plain SVG drawn at the width they are shown at, so text keeps
// its size. Each one has a table with the same values.

import { h, s, fill, icon } from '/dom.js';
import { NACRE, amount, clock, compact, count, money, rounded, symbol, until } from '/format.js';

const ONE = 'var(--c2)';

const tip = h('div', { class: 'tip', role: 'tooltip', hidden: true });

const hover = (node, lines) => point(node, () => lines.map(([label, value]) => h('div', null, h('b', null, value), h('span', null, label))), lines.map(([label, value]) => `${label}: ${value}`).join(', '), 'img');

/** A small icon next to a label. It explains the label under the pointer, on a tap and with the keyboard. */
export const info = sentence => point(h('span', { class: 'info' }, icon('info', 'xs')), () => h('p', null, sentence), sentence, 'note');

/**
 * An amount with its unit, for a card or a list. A long one is cut, and the
 * exact one shows under the pointer, on a tap and with the keyboard. What a
 * person approves is never cut: a review writes `money`.
 */
export function coin(units, asset = NACRE, unit = symbol(asset)) {
  const text = [rounded(units, asset), ' ', unit];
  if (text[0] === amount(units, asset)) return text;
  const exact = money(units, asset);
  return point(h('span', { class: 'cut' }, text), () => h('p', null, exact), exact, 'note');
}

/** Show `content()` in the one small box next to the pointer. */
function point(node, content, label, role) {
  const show = event => {
    fill(tip, content());
    // A dialog covers everything outside of it.
    const place = node.closest('dialog') ?? document.body;
    if (tip.parentNode !== place) place.append(tip);
    tip.hidden = false;
    const box = event.target.getBoundingClientRect();
    const x = event.clientX || box.left + box.width / 2;
    const y = event.clientX ? event.clientY : box.top;
    const left = Math.min(Math.max(8, x + 14), innerWidth - tip.offsetWidth - 8);
    const above = y - tip.offsetHeight - 12;
    tip.style.setProperty('left', `${left}px`);
    tip.style.setProperty('top', `${above > 8 ? above : y + 18}px`);
  };
  const hide = () => (tip.hidden = true);
  node.addEventListener('pointermove', show);
  node.addEventListener('pointerleave', hide);
  node.addEventListener('focus', show);
  node.addEventListener('blur', hide);
  if (role === 'note') {
    node.addEventListener('click', event => {
      // The label or the heading around it keeps still.
      event.preventDefault();
      event.stopPropagation();
      show(event);
    });
  }
  node.setAttribute('tabindex', '0');
  node.setAttribute('role', role);
  node.setAttribute('aria-label', label);
  return node;
}

export const hideTip = () => (tip.hidden = true);

/**
 * One chart. `draw(width)` returns SVG children. `table` is
 * { head: [...], rows: [[...]] }.
 */
export function chart({ label, height, draw, legend = [], table }) {
  const plot = h('div', { class: 'plot' });
  let width = 0;
  const paint = () => {
    const tall = typeof height === 'function' ? height(width) : height;
    fill(plot, s('svg', { width, height: tall, role: 'group', 'aria-label': label }, draw(width, tall)));
  };
  const watch = new ResizeObserver(([entry]) => {
    const next = Math.floor(entry.contentRect.width);
    if (next && next !== width) {
      width = next;
      paint();
    }
  });
  watch.observe(plot);
  const grid = table && h('div', { class: 'scroll', hidden: true }, h('table', null,
    h('thead', null, h('tr', null, table.head.map(cell => h('th', { scope: 'col' }, cell)))),
    h('tbody', null, table.rows.map(row => h('tr', null, row.map(cell => h('td', null, cell)))))));
  const swap = table && h('button', {
    class: 'ib small', type: 'button', 'aria-label': 'Show as table', 'aria-pressed': 'false',
    onclick: () => {
      grid.hidden = !grid.hidden;
      plot.hidden = !grid.hidden;
      swap.setAttribute('aria-pressed', String(!grid.hidden));
      const next = grid.hidden ? 'Show as table' : 'Show as chart';
      swap.setAttribute('aria-label', next);
      fill(swap, icon(grid.hidden ? 'table' : 'chart', 's'));
    },
  }, icon('table', 's'));
  return h('figure', { class: 'chart' },
    h('div', { class: `chart-top${legend.length ? '' : ' bare'}` }, legend.length > 0 && h('div', { class: 'legend' }, legend.map(key)), swap),
    plot, grid);
}

const key = ({ name, color, shape = 'box', value }) =>
  h('span', { class: 'key' }, h('i', { class: `swatch ${shape}`, style: { '--swatch': color } }), name, value !== undefined && h('b', null, value));

function ticks(low, high, most = 4) {
  if (high <= low) return [low];
  const raw = (high - low) / most;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map(n => n * power).find(n => n >= raw);
  const list = [];
  for (let at = Math.ceil(low / step) * step; at <= high + step / 1e6; at += step) list.push(+at.toPrecision(12));
  return list;
}

/** The next round number above, so the tallest mark stays under the last line. */
function ceiling(low, high) {
  const list = ticks(low, high);
  const step = list.length > 1 ? list[1] - list[0] : high - low || 1;
  return list.at(-1) >= high ? list.at(-1) : +(list.at(-1) + step).toPrecision(12);
}

const label = (x, y, text, anchor = 'start', kind = 'axis') => s('text', { x, y, 'text-anchor': anchor, class: kind }, text);

function frame({ width, height, left, bottom, high: most, low = 0, unit, whole }) {
  const top = 20;
  const high = ceiling(low, most);
  const span = high - low || 1;
  const y = value => height - bottom - ((value - low) / span) * (height - bottom - top);
  return {
    y,
    parts: [
      ticks(low, high).filter(value => !whole || Number.isInteger(value)).map(value => [
        s('line', { x1: left, x2: width, y1: y(value), y2: y(value), class: value === low ? 'base' : 'grid' }),
        label(left - 8, y(value) + 4, compact(value), 'end'),
      ]),
      unit && label(left, 8, unit),
    ],
  };
}

const LEFT = 52;

function heightAxis(x, low, high, y, width) {
  return ticks(low, high, Math.max(2, Math.floor(width / 130)))
    .filter(value => Number.isInteger(value))
    .map(value => {
      const at = x(value);
      const anchor = at > width - 30 ? 'end' : 'middle';
      return label(at, y, count(value), anchor);
    });
}

/**
 * Stacked columns by block height. `rows`: { from, to, parts: [n, ...] }.
 * `colors` follow the series, so a series keeps its color on every screen.
 */
export function columns({ label: name, unit, rows, series, colors = [ONE], show = compact, foot = 'Block', whole = false }) {
  const totals = rows.map(row => row.parts.reduce((sum, n) => sum + n, 0));
  const high = Math.max(...totals, 0);
  const title = row => (row.from === row.to ? `${foot} ${count(row.from)}` : `${foot}s ${count(row.from)} to ${count(row.to)}`);
  return chart({
    label: name,
    height: 210,
    legend: series.length > 1 ? series.map((item, i) => ({ name: item, color: colors[i] })) : [],
    table: {
      head: [foot, ...series.map(item => `${item} (${unit})`)],
      rows: rows.map(row => [title(row), ...row.parts.map(show)]),
    },
    draw: (width, height) => {
      const { y, parts } = frame({ width, height, left: LEFT, bottom: 26, high: high || 1, unit, whole });
      const slot = (width - LEFT) / rows.length;
      const bar = Math.min(24, Math.max(2, slot - 2));
      const every = Math.max(1, Math.ceil(96 / slot));
      return [parts, rows.map((row, index) => {
        const x = LEFT + index * slot + (slot - bar) / 2;
        let base = 0;
        const shown = row.parts.map((n, i) => [n, i]).filter(([n]) => n > 0);
        const marks = shown.map(([n, i], order) => {
          const bottom = y(base);
          base += n;
          const gap = order < shown.length - 1 ? 2 : 0;
          const topY = y(base) + gap;
          const tall = Math.max(bottom - topY, 1);
          const r = order === shown.length - 1 ? Math.min(4, bar / 2, tall) : 0;
          return s('path', {
            fill: colors[i],
            d: `M${x} ${topY + tall}v${-(tall - r)}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}v${tall - r}z`,
          });
        });
        const hit = hover(s('g', { class: 'mark' }, marks, s('rect', { x: LEFT + index * slot, y: 16, width: slot, height: height - 42, class: 'hit' })), [
          ...row.parts.map((n, i) => [series[i], `${show(n)} ${unit}`]).filter((_, i) => series.length === 1 || row.parts[i] > 0),
          [title(row), series.length > 1 ? `${show(totals[index])} ${unit}` : ''],
          ...(row.notes ?? []),
        ]);
        return [hit, index % every === 0 && index + every / 2 < rows.length + every / 2 &&
          label(Math.min(x + bar / 2, width - 24), height - 6, count(row.from), 'middle')];
      })];
    },
  });
}

/** Rows by block in at most 24 groups. `kind` gives the series of a row and `amount` what it adds. */
export function bins(rows, kind, kinds, amount) {
  const heights = rows.map(row => Number(row.at.height));
  const [low, high] = [Math.min(...heights), Math.max(...heights)];
  const span = Math.max(1, Math.ceil((high - low + 1) / 24));
  const all = Array.from({ length: Math.ceil((high - low + 1) / span) }, (_, i) => ({ from: low + i * span, to: Math.min(high, low + (i + 1) * span - 1), sums: Array(kinds).fill(0n) }));
  for (const row of rows) all[Math.floor((Number(row.at.height) - low) / span)].sums[kind(row)] += amount(row);
  return all;
}

/** One line over block height. `points`: { x, y, notes }. */
export function line({ label: name, unit, points }) {
  const xs = points.map(point => point.x);
  const ys = points.map(point => point.y);
  const [first, last] = [Math.min(...xs), Math.max(...xs)];
  const low = Math.min(...ys);
  const high = Math.max(...ys, low + 1);
  return chart({
    label: name,
    height: 210,
    table: { head: ['Block', unit], rows: points.map(point => [count(point.x), count(point.y)]) },
    draw: (width, height) => {
      const right = width - 8;
      const floor = low <= (high - low) / 2 ? 0 : low;
      const { y, parts } = frame({ width, height, left: LEFT, bottom: 26, low: floor, high, unit });
      const x = value => LEFT + ((value - first) / (last - first || 1)) * (right - LEFT);
      let path = `M${x(points[0].x)} ${y(points[0].y)}`;
      for (const point of points.slice(1)) path += `L${x(point.x)} ${y(point.y)}`;
      const end = points.at(-1);
      const cursor = s('line', { y1: 16, y2: height - 26, class: 'cursor', visibility: 'hidden' });
      const bands = points.map((point, i) => {
        const from = i === 0 ? LEFT : (x(points[i - 1].x) + x(point.x)) / 2;
        const to = i === points.length - 1 ? width : (x(point.x) + x(points[i + 1].x)) / 2;
        const band = hover(s('rect', { x: from, y: 0, width: Math.max(1, to - from), height, class: 'hit' }), [
          [unit, count(point.y)], [`Block ${count(point.x)}`, ''], ...(point.notes ?? []),
        ]);
        band.addEventListener('pointerenter', () => {
          cursor.setAttribute('x1', x(point.x));
          cursor.setAttribute('x2', x(point.x));
          cursor.setAttribute('visibility', 'visible');
        });
        band.addEventListener('pointerleave', () => cursor.setAttribute('visibility', 'hidden'));
        return band;
      });
      return [
        parts,
        s('path', { d: `${path}V${y(floor)}H${x(points[0].x)}z`, class: 'area' }),
        s('path', { d: path, class: 'line' }),
        s('circle', { cx: x(end.x), cy: y(end.y), r: 4.5, class: 'dot' }),
        heightAxis(x, first, last, height - 6, width),
        cursor,
        bands,
      ];
    },
  });
}

/**
 * One value over the last minutes. `points`: { at, y } with the time in
 * milliseconds. A missing reading has a null `y`. The line stops there, and
 * also where nothing was read for longer than `pause`, so it never joins two
 * readings across time nobody measured.
 */
export function trace({ label: name, unit, points, show = compact, pause = 20000 }) {
  const [first, last] = [points[0].at, points.at(-1).at];
  const known = points.filter(point => point.y !== null);
  const runs = [];
  points.forEach((point, i) => {
    if (point.y === null) return;
    const before = points[i - 1];
    if (!before || before.y === null || point.at - before.at > pause) runs.push([]);
    runs.at(-1).push(point);
  });
  const said = ({ y }) => (y === null ? 'No reading' : show(y));
  return chart({
    label: name,
    height: 130,
    table: { head: ['Time', unit], rows: points.map(point => [clock(point.at), said(point)]) },
    draw: (width, height) => {
      const right = width - 8;
      const { y, parts } = frame({ width, height, left: LEFT, bottom: 22, high: Math.max(...known.map(point => point.y)) || 1, unit });
      const x = at => LEFT + ((at - first) / (last - first || 1)) * (right - LEFT);
      const spot = (point, r) => s('circle', { cx: x(point.at), cy: y(point.y), r, class: 'dot' });
      return [
        parts,
        runs.map(run => {
          // A reading without a neighbor has no line, so it is a dot.
          if (run.length === 1) return spot(run[0], 3);
          const path = run.map((point, i) => `${i ? 'L' : 'M'}${x(point.at)} ${y(point.y)}`).join('');
          return [s('path', { d: `${path}V${y(0)}H${x(run[0].at)}z`, class: 'area' }), s('path', { d: path, class: 'line' })];
        }),
        points.at(-1).y !== null && spot(points.at(-1), 4),
        label(LEFT, height - 4, clock(first)), label(right, height - 4, clock(last), 'end'),
        points.map((point, i) => {
          const from = i === 0 ? LEFT : (x(points[i - 1].at) + x(point.at)) / 2;
          const to = i === points.length - 1 ? width : (x(point.at) + x(points[i + 1].at)) / 2;
          return hover(s('rect', { x: from, y: 0, width: Math.max(1, to - from), height, class: 'hit' }), [[unit, said(point)], [clock(point.at), '']]);
        }),
      ];
    },
  });
}

/** Parts of one whole. `parts`: { name, value: BigInt, color, text }. Without a `text` the value is an amount. */
export function segments({ label: name, parts }) {
  const total = parts.reduce((sum, part) => sum + part.value, 0n);
  const shown = parts.filter(part => part.value > 0n);
  return h('div', { class: 'whole' },
    h('div', { class: 'segments', role: 'img', 'aria-label': `${name}: ${parts.map(part => `${part.name} ${part.text ?? money(part.value)}`).join(', ')}` },
      total === 0n ? h('i', { class: 'none' }) : shown.map(part =>
        h('i', { style: { '--swatch': part.color, 'flex-grow': String(Math.max(Number((part.value * 1000n) / total), 4)) } }))),
    h('div', { class: 'legend wide' }, parts.map(part => key({ ...part, value: part.text ?? coin(part.value) }))));
}

/** Use against a limit, one row each. `rows`: { name, used, limit, unit }. A full bar is a warning unless it is the `goal`. */
export function limits({ label: name, rows, show, goal }) {
  return h('div', { class: 'limits', role: 'list', 'aria-label': name }, rows.map(row => {
    const share = row.limit > 0n ? Number((row.used * 10000n) / row.limit) / 100 : 0;
    const text = share > 0 && share < 0.1 ? '<0.1%' : `${+share.toFixed(1)}%`;
    return h('div', { class: 'limit', role: 'listitem' },
      h('span', null, row.name),
      h('div', { class: 'track' }, h('i', { class: share >= 90 && !goal ? 'high' : '', style: { width: `${Math.min(100, Math.max(share, share > 0 ? 0.6 : 0))}%` } })),
      h('b', null, text),
      h('small', null, show(row.used, row.unit), ' of ', show(row.limit, row.unit)));
  }));
}

/** The releases of the last weeks: which are old enough, which still wait and which are skipped. `skipped` rows are { from, to }. */
export function releases({ head, wait, used, skipped }) {
  const [top, edge] = [Number(head), Number(head) - Number(wait)];
  const low = Math.max(0, Math.min(top - 4032, used === null ? Infinity : Number(used) - 200));
  const cuts = skipped.map(({ from, to }) => [Math.max(low, Number(from)), Math.min(top, Number(to))]).filter(([from, to]) => from <= to).sort((a, b) => a[0] - b[0]);
  const parts = [];
  /** Split at the age limit, so every piece has one meaning. */
  const plain = (from, to) => {
    if (from > to) return;
    if (from <= edge) parts.push(['ready', from, Math.min(to, edge)]);
    if (to > edge) parts.push(['waits', Math.max(from, edge + 1), to]);
  };
  let next = low;
  for (const [from, to] of cuts) {
    plain(next, from - 1);
    if (to >= next) parts.push(['cut', Math.max(from, next), to]);
    next = Math.max(next, to + 1);
  }
  plain(next, top);
  const names = { ready: ['Old enough', 'var(--c3)'], waits: ['Still waiting', 'var(--c2)'], cut: ['Skipped, proven fault', 'var(--c1)'] };
  return chart({
    label: `Releases from block ${count(low)} to ${count(top)}`,
    height: 74,
    legend: Object.entries(names).filter(([kind]) => parts.some(([own]) => own === kind)).map(([, [name, color]]) => ({ name, color })),
    table: { head: ['Blocks', 'State'], rows: parts.map(([kind, from, to]) => [`${count(from)} to ${count(to)}`, names[kind][0]]) },
    draw: width => {
      const x = value => ((value - low) / (top - low + 1)) * width;
      const spot = used === null ? null : x(Number(used) + 0.5);
      const near = (at, text, y, kind) => label(Math.min(Math.max(at, 0), width), y, text, at < 80 ? 'start' : at > width - 80 ? 'end' : 'middle', kind);
      return [
        parts.map(([kind, from, to]) => hover(s('rect', { x: x(from), y: 24, width: Math.max(2, x(to + 1) - x(from) - 2), height: 22, rx: 3, fill: names[kind][1] }), [[names[kind][0], ''], [`Blocks ${count(from)} to ${count(to)}`, '']])),
        spot !== null && [s('line', { x1: spot, x2: spot, y1: 18, y2: 50, class: 'now' }), near(spot, `In use: block ${count(used)}`, 12, 'axis strong')],
        label(0, 66, count(low)), label(width, 66, count(top), 'end'),
        edge > low && x(edge) > 90 && x(edge) < width - 90 && label(x(edge), 66, count(edge), 'middle'),
      ];
    },
  });
}

/**
 * The strip of newest blocks: final, checked and only claimed. Every cell is
 * one block while they fit.
 */
export function strip({ finalized, verified, head }) {
  const [final, checked, top] = [finalized, verified, head].map(Number);
  const waiting = checked - final;
  const claimed = top - checked;
  const cells = width => {
    const fit = Math.max(8, Math.floor(width / (width < 600 ? 11 : 15)));
    const tail = Math.min(final + 1, Math.max(3, fit - waiting - claimed));
    return { tail, whole: tail + waiting + claimed <= fit, fit };
  };
  const kind = height => (height <= final ? 'final' : height <= checked ? 'checked' : 'claimed');
  const names = { final: 'Final', checked: 'Checked, not final yet', claimed: 'Not checked yet' };
  return chart({
    label: `Newest blocks. Final through ${count(final)}, checked through ${count(checked)}, newest ${count(top)}.`,
    height: 62,
    legend: [
      { name: 'Final', color: 'var(--ok)' },
      { name: 'Checked', color: 'var(--c2)', value: count(waiting) },
      ...(claimed ? [{ name: 'Not checked yet', color: 'var(--warn)', value: count(claimed) }] : []),
    ],
    draw: width => {
      const { tail, whole } = cells(width);
      const y = 8;
      if (whole) {
        const total = tail + waiting + claimed;
        const from = top - total + 1;
        const slot = Math.min(width / total, 34);
        const used = slot * total;
        const start = used < width - 1 && slot === 34 ? 0 : width - used;
        const marks = Array.from({ length: total }, (_, i) => {
          const at = from + i;
          return hover(s('rect', { x: start + i * slot + 1, y, width: slot - 2, height: 26, rx: 3, class: `cell ${kind(at)}` }), [
            [names[kind(at)], `Block ${count(at)}`],
          ]);
        });
        const mark = (at, text) => {
          const x = start + (at - from + 0.5) * slot;
          return label(Math.min(Math.max(x, 44), width - 2), y + 46, text, x > width - 60 ? 'end' : 'middle', 'axis strong');
        };
        const close = (top - final) * slot < 190;
        if (top === final) return [marks, label(start, y + 46, `Newest ${count(top)}, final`, 'start', 'axis strong')];
        if (start === 0 && close) return [marks, label(0, y + 46, `Final ${count(final)}, newest ${count(top)}`, 'start', 'axis strong')];
        return [marks, !close && mark(final, `Final ${count(final)}`), mark(top, `Newest ${count(top)}`),
          close && label(start + (final - from + 1) * slot - 110 < 0 ? 0 : Math.max(0, start + (final - from) * slot - 110), y + 46, `Final ${count(final)}`, 'start', 'axis strong')];
      }
      const all = waiting + claimed;
      const lead = 60;
      const x = height => lead + ((height - final) / all) * (width - lead);
      return [
        s('rect', { x: 0, y, width: lead - 2, height: 26, rx: 3, class: 'cell final' }),
        waiting > 0 && hover(s('rect', { x: lead, y, width: Math.max(2, x(checked) - lead - 2), height: 26, rx: 3, class: 'cell checked' }), [['Checked, not final yet', `${count(waiting)} blocks`]]),
        claimed > 0 && hover(s('rect', { x: x(checked), y, width: Math.max(2, width - x(checked)), height: 26, rx: 3, class: 'cell claimed' }), [['Not checked yet', `${count(claimed)} blocks`]]),
        label(0, y + 46, `Final ${count(final)}`, 'start', 'axis strong'),
        label(width, y + 46, `Newest ${count(top)}`, 'end', 'axis strong'),
      ];
    },
  });
}

/**
 * Two histories from their last shared block. `ours` and `theirs` are heights,
 * `pin` is the last final block of ours, and `fault` a block proven wrong.
 */
export function fork({ shared, ours, theirs, pin, fault }) {
  const [root, mine, other, final, wrong] = [shared, ours, theirs, pin, fault ?? null].map(value => (value === null ? null : Number(value)));
  const top = Math.max(mine, other, final);
  const split = wrong === null;
  return chart({
    label: `Last shared block ${count(root)}. This node is at ${count(mine)}, final through ${count(final)}. ${split ? `The other history is at ${count(other)}.` : `Block ${count(wrong)} is proven wrong.`}`,
    height: split ? 128 : 92,
    draw: width => {
      const [left, right] = [34, width - 74];
      const x = height => left + ((height - root) / (top - root || 1)) * (right - left);
      const y = split ? 34 : 44;
      const low = 92;
      const bend = Math.min(26, (right - left) / 6);
      const at = (height, line, kind, name) => hover(s('g', null, s('circle', { cx: x(height), cy: line, r: 11, class: 'hit' }), s('circle', { cx: x(height), cy: line, r: 5.5, class: `spot ${kind}` })), [[name, `Block ${count(height)}`]]);
      const close = Math.abs(x(final) - x(mine)) < 90;
      return [
        s('path', { d: `M4 ${split ? 63 : y}H${left}${split ? `C${left + bend / 2} 63 ${left + bend / 2} ${y} ${left + bend} ${y}` : ''}H${x(split ? mine : wrong)}`, class: 'way ours' }),
        split && s('path', { d: `M${left} 63C${left + bend / 2} 63 ${left + bend / 2} ${low} ${left + bend} ${low}H${x(other)}`, class: 'way theirs' }),
        !split && s('path', { d: `M${x(wrong)} ${y}H${x(mine)}`, class: 'way wrong' }),
        at(root, split ? 63 : y, 'shared', 'Last shared block'),
        final > root && at(final, y, 'final', 'Recorded as final'),
        !split && at(wrong, y, 'wrong', 'Proven wrong'),
        at(mine, y, split ? 'ours' : 'wrong', 'This node'),
        split && at(other, low, 'theirs', 'The other history'),
        label(x(mine) + 12, y + 4, 'This node', 'start', 'axis strong'),
        split && label(x(other) + 12, low + 4, 'The other', 'start', 'axis strong'),
        final > root && !close && label(x(final), y - 13, `Final ${count(final)}`, 'middle'),
        !split && label(x(wrong), y + 24, `Wrong ${count(wrong)}`, 'middle'),
        label(x(mine), y - 13, count(mine), 'middle'),
        split && label(x(other), low + 24, count(other), 'middle'),
        split && label(4, low + 24, `Shared ${count(root)}`),
      ];
    },
  });
}

const PHASES = [
  ['Open', 'var(--c2)'],
  ['Waiting', 'var(--quiet)'],
  ['Testing', 'var(--c1)'],
];

/** What the next block can still take for this trial, and until when. */
export function phase(trial, head) {
  const [a, c, f, b] = [trial.start, trial.seal, trial.first, trial.last].map(Number);
  const now = Number(head) + 1;
  if (now < a) return { name: 'Starts', at: a };
  if (now <= c) return { name: 'Open', next: 'closes', at: c };
  if (now < f) return { name: 'Waiting', next: 'starts testing', at: f };
  if (now <= b) return { name: 'Testing', next: 'ends', at: b };
  return { name: 'Ended', at: b };
}

/** Live trials against the newest block. `trials` are Deadline records. */
export function timeline({ trials, head, row: tall = 22 }) {
  const next = Number(head) + 1;
  const rows = trials.map(trial => ({ trial, a: Number(trial.start), c: Number(trial.seal), s: Number(trial.draw_height), f: Number(trial.first), b: Number(trial.last) }));
  const low = Math.min(next, ...rows.map(row => row.a));
  const high = Math.max(next, ...rows.map(row => row.b)) + 1;
  return chart({
    label: 'Rounds by block',
    height: rows.length * tall + 44,
    legend: [...PHASES.map(([name, color]) => ({ name, color })), { name: 'Decided', color: 'var(--text)', shape: 'round' }],
    table: {
      head: ['Opens', 'Closes', 'Questions', 'Testing from', 'Decided'],
      rows: rows.map(({ a, c, s: draw, f, b }) => [a, c, draw, f, b].map(count)),
    },
    draw: (width, height) => {
      const left = 64;
      const x = value => left + ((value - low) / (high - low || 1)) * (width - left - 10);
      const bottom = height - 26;
      return [
        ticks(low, high, Math.max(2, Math.floor(width / 100))).filter(value => Number.isInteger(value) && value < high).map(value => [
          s('line', { x1: x(value), x2: x(value), y1: 14, y2: bottom, class: 'grid' }),
          label(x(value + 0.5), height - 8, count(value), x(value) > width - 40 ? 'end' : 'middle'),
        ]),
        rows.map(({ trial, a, c, f, b }, index) => {
          const y = 18 + index * tall;
          const bar = 10;
          const part = (from, to, color) => to > from && s('rect', { x: x(from) + 1, y, width: Math.max(2, x(to) - x(from) - 2), height: bar, rx: 2, fill: color });
          const stage = phase(trial, head);
          return [
            label(left - 10, y + 9, count(a), 'end'),
            hover(s('g', { class: 'mark' },
              s('rect', { x: left, y: y - 5, width: width - left, height: tall, class: 'hit' }),
              part(a, c + 1, PHASES[0][1]), part(c + 1, f, PHASES[1][1]), part(f, b, PHASES[2][1]),
              s('circle', { cx: x(b + 0.5), cy: y + bar / 2, r: 5, class: 'landing' })), [
              [`Round from block ${count(a)}`, stage.name],
              [`Decided at block ${count(b)}`, until(b, head)],
              ['Open', `${count(a)} to ${count(c)}`],
              ['Testing', `${count(f)} to ${count(b)}`],
            ]),
          ];
        }),
        s('line', { x1: x(next), x2: x(next), y1: 12, y2: bottom, class: 'now' }),
        label(Math.min(Math.max(x(next), left + 14), width - 14), 9, 'Now', 'middle', 'axis strong'),
      ];
    },
  });
}

/** This node, the peers it reaches directly and those behind a relay. */
export function links({ peers }) {
  const groups = [
    ['Direct', peers.filter(peer => peer.up && !peer.via_relay)],
    ['Through a relay', peers.filter(peer => peer.up && peer.via_relay)],
    ['Not connected', peers.filter(peer => !peer.up)],
  ];
  return chart({
    label: groups.map(([name, list]) => `${name}: ${list.length}`).join(', '),
    height: 190,
    legend: [
      { name: 'Direct', color: 'var(--ok)', shape: 'round', value: count(groups[0][1].length) },
      { name: 'Through a relay', color: 'var(--c2)', shape: 'round', value: count(groups[1][1].length) },
      { name: 'Not connected', color: 'var(--dim)', shape: 'ring', value: count(groups[2][1].length) },
    ],
    draw: (width, height) => {
      const [cx, cy] = [width / 2, height / 2];
      const all = groups.flatMap(([name, list], group) => list.map(peer => ({ peer, group, name })));
      const reach = Math.min(width / 2 - 20, 330);
      const spots = all.map((item, i) => {
        const angle = -Math.PI / 2 + ((i + 0.5) / all.length) * 2 * Math.PI;
        const far = item.group === 0 ? 0.62 : 0.95;
        return { ...item, x: cx + Math.cos(angle) * reach * far, y: cy + Math.sin(angle) * (cy - 14) * far };
      });
      return [
        spots.filter(spot => spot.group < 2).map(spot =>
          s('line', { x1: cx, y1: cy, x2: spot.x, y2: spot.y, class: `link g${spot.group}` })),
        spots.map(spot => hover(s('circle', { cx: spot.x, cy: spot.y, r: 5.5, class: `peer g${spot.group}` }), [
          [spot.name, `${spot.peer.key.slice(0, 8)}…${spot.peer.key.slice(-6)}`],
        ])),
        s('circle', { cx, cy, r: 15, class: 'self' }),
        label(cx, cy + 32, 'This node', 'middle', 'axis strong'),
      ];
    },
  });
}
