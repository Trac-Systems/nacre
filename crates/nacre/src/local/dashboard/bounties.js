// Bounties: someone locks a reward for edits that do better on a hidden test.
// The page signs them with an approved session key. The test itself stays in a
// file of its owner until they show it.

import { call, collect, read, served, HEAD } from '/api.js';
import { fill, h } from '/dom.js';
import { load, save } from '/files.js';
import { count, money, until } from '/format.js';
import { testHash } from '/hash.js';
import { fromAccount, move, pay } from '/money.js';
import { TEST as LIMIT, bounty, bountyTest } from '/nbe.js';
import { budget, value } from '/plan.js';
import { node } from '/state.js';
import { account, button, dialog, empty, facts, form, id, kindName, kv, notice, paged, pill, table } from '/ui.js';

/** Blocks between the end of tagging and the last block that may show the test (08 §6.2). */
const WINDOW = 16n;
/** The largest part of a block's scoring work one test may reserve. */
const SHARE = 10n;

const TEST = { name: 'file', label: 'Test file', kind: 'file' };
const KEEP = 'Keep the test file. Without it nobody can show the test.';

const ticks = gain => `${count(gain)} ${BigInt(gain) === 1n ? 'point' : 'points'}`;

async function chosenTest(file) {
  const test = bountyTest(await load(file));
  return { ...test, hash: testHash(test.bytes) };
}

/** Write a test as text. The node turns each text into token IDs, and the person saves them as the file that `use` gets. */
function writer(use) {
  const texts = [];
  const list = h('div', { class: 'host', 'aria-live': 'polite' });
  const draw = () => {
    const all = texts.reduce((sum, { ids }) => sum + ids.length, 0);
    fill(list, texts.map((item, i) => h('div', { class: 'line' },
      h('div', null, h('b', null, `Text ${count(i + 1)}`), h('small', null, `${count(item.ids.length)} word pieces. ${item.text.slice(0, 60).trim()}${item.text.length > 60 ? '…' : ''}`)),
      button('Remove', () => { texts.splice(i, 1); draw(); }, { small: true, tone: 'ghost' }))),
    texts.length > 0 && [h('p', { class: 'wait' }, `${count(all)} of ${count(LIMIT.ids)} word pieces, ${count(texts.length)} of ${count(LIMIT.texts)} texts`),
      h('div', { class: 'row' }, button('Save the test and use it', () => {
        const bytes = new TextEncoder().encode(JSON.stringify(texts.map(({ ids }) => ids)));
        save(bytes, 'bounty-test.json');
        use(new File([bytes], 'bounty-test.json', { type: 'application/json' }));
        box.close();
      }, { tone: 'go' }))]);
  };
  const add = form({
    fields: [{ name: 'text', label: 'Text', kind: 'long', raw: true, hint: 'A few hundred words are plenty. The end of the text is what counts.' }],
    yes: 'Add this text', tone: 'sec',
    submit: async ({ text }) => {
      if (texts.length === LIMIT.texts) throw new Error(`A test has at most ${LIMIT.texts} texts.`);
      const { ids } = await call('bounty/tokenize', { text });
      if (ids.length < LIMIT.least) throw new Error(`This text is too short. It has ${count(ids.length)} word pieces and needs at least ${count(LIMIT.least)}.`);
      const left = LIMIT.ids - texts.reduce((sum, item) => sum + item.ids.length, 0);
      if (ids.length > left) throw new Error(`This text is too long. It has ${count(ids.length)} word pieces, and ${count(left)} are left for this test.`);
      texts.push({ text, ids });
      add.inputs.text.value = '';
      draw();
    },
  });
  const box = dialog({
    title: 'Write a test', className: 'big',
    why: 'Use texts the model gets wrong and nobody else has. Only your own node sees them.',
    body: [add, list],
  });
}

/** Blocks from registering an edit to its landing, from the newest trial. */
async function trialBlocks() {
  const trials = await collect('chain/trials', { source: HEAD }, 40);
  if (!trials.length) throw new Error('No round is open yet. Try again after the next block.');
  const { start, last } = trials.at(-1);
  return BigInt(last) - BigInt(start) + 1n;
}

/** Open a bounty. Its dates only fit while a block takes it soon, so the request ends with them. */
async function create(changed) {
  const [wait, metrics] = await Promise.all([trialBlocks(), budget()]);
  const next = BigInt(node.status.head.height) + 1n;
  // The node works out the next block's whole budget, with what open bounties hold. A later block can have another one.
  const fits = (value(metrics, 'work.next-score-budget') ?? 0n) / SHARE;
  const plan = {
    ...move('bounty/open'),
    fits: key => key.recipients === null,
    misfit: 'Opening a bounty needs a spending key that can pay anyone.',
    fields: [
      ...move('bounty/open').fields,
      { ...TEST, hint: 'A test you wrote before. It stays in this browser.' },
      served('bounty/tokenize') && { part: inputs => h('div', { class: 'row' }, button('Write one from text', () => writer(file => {
        const chosen = new DataTransfer();
        chosen.items.add(file);
        inputs().file.files = chosen.files;
      }), { small: true })) },
      { name: 'gain', label: 'Smallest gain that counts', kind: 'number', half: true, unit: 'points', example: '1' },
      { name: 'cost', label: 'Most work to score it', kind: 'number', half: true, unit: 'work', value: String(fits), hint: `The next block takes at most ${count(fits)}.` },
      { name: 'openUntil', label: 'Open until block', kind: 'number', half: true, value: String(next + wait + WINDOW / 2n) },
      { name: 'revealBy', label: 'Show the test by block', kind: 'number', half: true, value: String(next + wait + WINDOW) },
    ].filter(Boolean),
    read: async v => {
      const test = await chosenTest(v.file);
      Object.assign(v, { test: test.hash, texts: test.texts, tokens: test.tokens });
      const [open, show] = [BigInt(v.openUntil), BigInt(v.revealBy)];
      const now = BigInt((await call('chain/head')).height) + 1n;
      if (v.amount === 0n || BigInt(v.gain) === 0n || BigInt(v.cost) === 0n) throw new Error('The reward, the gain and the work have to be more than zero.');
      if (open >= show) throw new Error('The test has to be shown after the bounty closes.');
      if (open < now + wait) throw new Error(`Nobody can win before block ${count(now + wait)}. Keep it open at least until then.`);
      if (show > now + wait + WINDOW) throw new Error(`The test has to be shown by block ${count(now + wait + WINDOW)} at the latest.`);
    },
    rows: v => [
      kv('Test', id(v.test, 'Test ID'), undefined, 'Only this fingerprint is public until you show the test.'),
      kv('Smallest gain that counts', ticks(v.gain)),
      kv('Most work to score it', count(v.cost))],
    terms: v => [['First result at', next + wait], ['Open until', v.openUntil], ['Show the test by', v.revealBy]],
    last: v => BigInt(v.openUntil) - wait,
    note: `The reward leaves this account now. It comes back if nobody does better. If you do not show the test in time, everyone who entered shares it. ${KEEP}`,
  };
  await fromAccount(plan.title, from => pay({
    move: plan, from, network: node.network,
    done: () => { changed(); dialog({ title: 'Bounty sent', body: notice('Keep the test file', 'Without it nobody can show the test.') }); },
  }));
}

/**
 * Who gets what when it is paid out. Before the test is shown every tagged edit
 * counts the same. After it, each gain at or above the smallest one counts.
 */
export function payout({ amount, creator, tags, revealed, gains, gain }) {
  const winners = tags.map((tag, i) => ({ ...tag, weight: revealed ? gains[i] ?? 0n : 1n })).filter(tag => !revealed || (tag.weight > 0n && tag.weight >= gain));
  if (!winners.length) return [{ account: creator, amount, back: true }];
  const total = winners.reduce((sum, { weight }) => sum + weight, 0n);
  const parts = winners.map(({ author, commit, weight }, order) => ({ account: author, commit, amount: (amount * weight) / total, rest: (amount * weight) % total, order }));
  const left = Number(amount - parts.reduce((sum, part) => sum + part.amount, 0n));
  // What does not divide goes to the largest remainders, the earlier edit first.
  [...parts].sort((a, b) => (a.rest === b.rest ? a.order - b.order : a.rest > b.rest ? -1 : 1)).slice(0, left).forEach(part => { part.amount += 1n; });
  return parts;
}

/** What the next block allows. */
function stage(record, next) {
  if (record.revealed) return { text: 'Test shown', tone: 'ok', pay: true };
  if (next <= record.openUntil) return { text: 'Open', tone: 'ok' };
  if (next <= record.revealBy) return { text: 'Waiting for the test', tone: 'warn', show: true };
  return { text: 'Test never shown', tone: 'bad', pay: true };
}

async function open(entry, changed) {
  const reference = await call('bounty/show', { id: entry.id });
  const record = bounty(await read(reference.id, 0, Math.min(Number(reference.bytes), 1048576)));
  const { height } = node.status.head;
  const now = record && stage(record, BigInt(height) + 1n);
  const sign = plan => async () => {
    box.close();
    await fromAccount(plan.title, from => pay({ move: { ...plan, fits: key => plan.pays?.(key, from) ?? true }, from, network: node.network, given: { id: entry.id }, done: changed }));
  };
  const show = {
    ...move('bounty/reveal'),
    fields: [...move('bounty/reveal').fields, TEST],
    read: async v => {
      const test = await chosenTest(v.file);
      if (test.hash !== record.test) throw new Error('This is not the test of this bounty. Nothing was sent.');
      v.test = test.bytes;
    },
    rows: v => [kv('Test', id(testHash(v.test), 'Test ID'), 'Matches')],
    last: () => record.revealBy,
    note: 'Everyone can read the test once this is sent.',
  };
  const shares = record && payout(record);
  const settle = {
    ...move('bounty/settle'),
    pays: (key, from) => key.recipients === null || shares.every(share => share.account === from || key.recipients.includes(share.account)),
    misfit: 'The spending key may not pay everyone who gets a part.',
    rows: () => shares.map(share => kv(share.back ? 'Goes back to' : 'Goes to', account(share.account, node.network), money(share.amount))),
    note: 'It pays out what is already decided.',
  };
  const box = dialog({
    title: 'Bounty',
    className: 'big',
    body: [
      h('div', { class: 'line' }, h('div', null, h('b', { class: 'big' }, money(record?.amount ?? entry.amount)), h('small', null, 'Bounty ', id(entry.id, 'Bounty ID'))), pill(now?.text ?? kindName(entry.kind), now?.tone)),
      record ? [
        facts(
          kv('Funded by', account(record.creator, node.network)),
          kv('Smallest gain that counts', ticks(record.gain)),
          kv('Open until', `Block ${count(record.openUntil)}`, until(record.openUntil, height)),
          kv('Test must be shown by', `Block ${count(record.revealBy)}`, until(record.revealBy, height)),
          kv('Test', id(record.test, 'Test ID'), record.revealed ? 'Shown' : 'Still hidden'),
          kv('Most work to score it', count(record.cost)),
          kv('Deposit', money(record.deposit), undefined, 'Goes back to whoever funded it.')),
        h('h3', null, 'Improvements that entered'),
        record.tags.length ? table(['Improvement', 'By', 'Accepted', 'Points', now.pay ? 'Gets' : ''], record.tags.map((tag, i) => [
          id(tag.commit, 'Improvement ID'), account(tag.author, node.network), `Block ${count(tag.height)}`, record.revealed ? ticks(record.gains[i] ?? 0n) : 'Not known yet',
          now.pay ? money(shares.find(share => share.commit === tag.commit)?.amount ?? 0n) : ''])) : empty('None yet'),
        now.pay && shares[0].back && facts(kv('Reward', 'Goes back to whoever funded it')),
      ] : empty('Cannot show this', 'It needs a newer version of Nacre.'),
      h('div', { class: 'row' },
        now?.show && served('bounty/reveal') && button('Show the test', sign(show), { tone: 'go', chain: true }),
        now?.pay && served('bounty/settle') && button('Pay it out', sign(settle), { tone: 'go', chain: true })),
      now && !now.show && !now.pay && facts(kv('Test can be shown', `From block ${count(record.openUntil + 1n)}`, until(record.openUntil + 1n, height))),
    ],
  });
}

export function bounties(scope) {
  let list;
  const reload = () => list?.reload();
  return scope.panel({
    title: 'Bounties',
    why: 'Someone locks a reward for a test the model fails. Improvements that do better on it share the reward.',
    needs: ['bounty/list', 'bounty/show', 'jobs/read'],
    wide: true,
    tools: served('bounty/open') && served('chain/trials') && served('compute/budget') && button('Open a bounty', () => create(reload), { small: true, glyph: 'plus', chain: true }),
    render: () => (list = paged({
      scope, operation: 'bounty/list', input: { source: HEAD }, head: ['Bounty', 'Reward', 'State', 'Test shown by', ''],
      row: entry => [id(entry.id), money(entry.amount, entry.asset), kindName(entry.kind), entry.unlock === null ? 'Not set' : [`Block ${count(entry.unlock)}`, h('small', null, until(entry.unlock, node.status.head.height))],
        button('Details', () => open(entry, reload), { small: true, tone: 'ghost' })],
      none: empty('No open bounties', 'Open one if you know something the model gets wrong.'),
    })),
  });
}
