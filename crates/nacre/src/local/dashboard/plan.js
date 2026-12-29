// The exam plan a trial was started with, and what this node measured. Both
// are shown before an edit is registered and again before it is published.

import { call, collect, HEAD } from '/api.js';
import { h } from '/dom.js';
import { count, until, words } from '/format.js';
import { facts, id, kv, named, pill, table } from '/ui.js';

export const big = value => BigInt(value ?? 0);

/** All capacity metrics at the head, by name. */
export async function budget() {
  const rows = await collect('compute/budget', { source: HEAD }, 1200);
  return Object.fromEntries(rows.map(row => [row.name, row]));
}

export const value = (metrics, name) => (metrics[name] ? BigInt(metrics[name].value) : null);

/** A limit is stored as a coefficient times a power of two. */
export function scaled(metrics, name) {
  const [coefficient, exponent] = ['coefficient', 'exponent'].map(part => value(metrics, `${name}.${part}`));
  return coefficient === null || exponent === null ? null : coefficient << exponent;
}

/** A metric, or why the node has none. */
export function observed(metrics, name, show) {
  if (metrics?.[name]) return show(BigInt(metrics[name].value));
  if (metrics?.[`${name}.unmeasured`]) return 'Not measured yet';
  return metrics?.[`${name}.not-applicable`] ? 'Does not apply here' : 'Not available';
}

/**
 * The plan of the trial that starts at `start`, seen from one checked block.
 * Its details and its costs are read at that same block. Either can be missing.
 */
export async function planOf(source, start) {
  const plan = await call('exam/plan', { source, start: String(start) });
  const about = { source: { at: plan.at }, start: plan.deadline.start };
  const some = (operation, most) => collect(operation, about, most).catch(() => null);
  const [rows, costs] = plan.enabled ? await Promise.all([some('exam/plan-view', 1200), some('compute/budget', 200)]) : [null, null];
  return { plan, rows, costs };
}

/** The dates, the credit, the task families and the work of one plan. */
export function planView({ plan, rows, costs }) {
  const { deadline, at } = plan;
  const all = named(rows ?? []);
  const scale = all['plan/scale'];
  const block = (name, height, note) => kv(name, `Block ${count(height)}`, note ?? until(height, at.height));
  const next = all['plan/next_update'];
  return [
    facts(
      block('Register until', deadline.seal),
      block('Questions close', deadline.draw_height, plan.draw && ['Draw ', id(plan.draw, 'Draw')]),
      block('Publish from', deadline.first),
      block('Lands', deadline.last),
      kv('Questions', count(plan.rows)),
      kv('Credit for generated answers', !plan.enabled || scale === '0' ? 'Off' : scale === undefined ? 'Not available' : 'On',
        !plan.enabled ? 'All questions come from the task pool' : scale !== undefined && `Scale ${count(scale)}, set at block ${count(all['plan/anchor'])}`),
      rows && [
        kv('Task families', `${count(all['plan/enabled'])} of ${count(all['plan/families'])} on`, `${count(all['plan/rows'])} questions, from block ${count(all['plan/start'])}`),
        kv('Plan can change', big(next) < 0n ? 'Not again' : `Block ${count(next)}`, big(next) >= 0n && until(next, at.height))],
      kv('Task pool', id(plan.pool)),
      kv('Rules', id(plan.rules, 'Rules ID'))),
    plan.enabled && (rows ? families(all) : h('p', { class: 'note' }, 'The task families of this plan are not available right now.')),
    plan.enabled && work(costs),
  ];
}

/** Every family in the order the rules list them, also those that are off. */
function families(all) {
  const ids = [...new Set(Object.keys(all).map(name => /^family\/([^/]+)\/enabled$/.exec(name)?.[1]).filter(Boolean))];
  if (!ids.length) return null;
  const bands = family => [...new Set(Object.keys(all).map(name => name.split('/')).filter(([kind, of, band, field]) => kind === 'family' && of === family && field === 'quota' && band).map(([, , band]) => band))];
  return [h('h3', null, 'Generated task families'), table(['Family', 'State', 'Kind', 'Weight', 'Level', 'Questions', 'Most tokens'], ids.map(family => {
    const of = name => all[`family/${family}/${name}`];
        return [[family, h('small', null, `Version ${count(of('generator'))}`)], of('enabled') === '1' ? pill('On', 'ok') : pill('Off'), of('class') === '1' ? 'Look up' : 'Short answer',
      `${count(of('weight_numerator'))}/${count(of('weight_denominator'))}`, [count(of('level')), h('small', null, `${count(of('factor'))}x size`)],
      [count(of('rows')), h('small', null, `${count(of('quota'))} jobs`), bands(family).map(band => h('small', null,
        `Level ${band.slice(1)}: ${count(of(`${band}/quota`))} jobs from ${count(of(`${band}/first`))}, ${count(of(`${band}/factor`))}x size, ${count(of(`${band}/input_ids`))} in, ${count(of(`${band}/generation_ids`))} out`))],
      [`${count(of('input_ids'))} in`, h('small', null, `${count(of('generation_ids'))} out`)]];
  }))];
}

const STEPS = [['construction', 'Make'], ['production', 'Produce'], ['checker', 'Check'], ['sampled-causal', 'Check a sample']];

/** What the generated questions of the whole trial cost to run. */
function work(costs) {
  const title = h('h3', null, 'Work for generated answers');
  const find = name => costs?.find(row => row.name === name);
  const at = find('workload.parent-height');
  const lines = [['short', 'Short answer'], ['retrieval', 'Look up']].map(([kind, name]) => [name, ...STEPS.map(([step]) => find(`workload.class.${kind}.${step}`))]);
  if (!at || lines.flat().includes(undefined)) return [title, h('p', { class: 'note' }, 'Not available right now.')];
  return [title,
    table(['Kind', ...STEPS.map(([, name], i) => `${name} (${words(lines[0][i + 1].unit).toLowerCase()})`)], lines.map(([name, ...cells]) => [name, ...cells.map(cell => count(cell.value))])),
    h('p', { class: 'note' }, `For the whole trial, with the model of block ${count(at.value)}.`)];
}
