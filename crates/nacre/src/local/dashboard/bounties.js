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
import { account, button, dialog, empty, facts, form, id, kindName, kv, paged, pill, table } from '/ui.js';

/** Blocks between the end of tagging and the last block that may show the test (08 §6.2). */
const WINDOW = 16n;
/** The largest part of a block's scoring work one test may reserve. */
const SHARE = 10n;

const TEST = { name: 'file', label: 'Test file', kind: 'file' };
const KEEP = 'Keep the test file. Only it can show the test, and nobody can make it again.';

const ticks = gain => `${count(gain)} ${BigInt(gain) === 1n ? 'tick' : 'ticks'}`;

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
      h('div', null, h('b', null, `Text ${count(i + 1)}`), h('small', null, `${count(item.ids.length)} tokens. ${item.text.slice(0, 60).trim()}${item.text.length > 60 ? '…' : ''}`)),
      button('Remove', () => { texts.splice(i, 1); draw(); }, { small: true, tone: 'ghost' }))),
    texts.length > 0 && [h('p', { class: 'note' }, `${count(all)} of ${count(LIMIT.ids)} tokens used, ${count(texts.length)} of ${count(LIMIT.texts)} texts.`),
      h('div', { class: 'row' }, button('Save the test and use it', () => {
        const bytes = new TextEncoder().encode(JSON.stringify(texts.map(({ ids }) => ids)));
        save(bytes, 'bounty-test.json');
        use(new File([bytes], 'bounty-test.json', { type: 'application/json' }));
        box.close();
      }, { tone: 'go' }))]);
  };
  const add = form({
    fields: [{ name: 'text', label: 'Text', kind: 'long', raw: true, hint: `At least ${count(LIMIT.least)} tokens, a few hundred words are plenty. The last ${count(LIMIT.least - 1)} tokens are scored.` }],
    yes: 'Add this text', tone: 'sec',
    submit: async ({ text }) => {
      if (texts.length === LIMIT.texts) throw new Error(`A test has at most ${LIMIT.texts} texts.`);
      const { ids } = await call('bounty/tokenize', { text });
      if (ids.length < LIMIT.least) throw new Error(`This text has ${count(ids.length)} tokens. It needs at least ${count(LIMIT.least)}.`);
      const left = LIMIT.ids - texts.reduce((sum, item) => sum + item.ids.length, 0);
      if (ids.length > left) throw new Error(`This text has ${count(ids.length)} tokens, and ${count(left)} are left for this test.`);
      texts.push({ text, ids });
      add.inputs.text.value = '';
      draw();
    },
  });
  const box = dialog({
    title: 'Write a test', className: 'big',
    body: [h('p', { class: 'note' }, 'Use texts the model gets wrong and nobody else has. Only your own node sees them. It turns them into the tokens the chain compares.'), add, list],
  });
}

/** Blocks from registering an edit to its landing, from the newest trial. */
async function trialBlocks() {
  const trials = await collect('chain/trials', { source: HEAD }, 40);
  if (!trials.length) throw new Error('No trial is live yet. Try again after the next block.');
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
    misfit: 'Opening one needs a key that can pay anyone and lists this action. Add one in the terminal.',
    fields: [
      ...move('bounty/open').fields,
      { ...TEST, hint: 'JSON with one list of token IDs for each text. 1 to 16 texts, each longer than 128 tokens. The file stays in this browser.' },
      served('bounty/tokenize') && { part: inputs => h('div', { class: 'row' }, button('Write one from text', () => writer(file => {
        const chosen = new DataTransfer();
        chosen.items.add(file);
        inputs().file.files = chosen.files;
      }), { small: true })) },
      { name: 'gain', label: 'Smallest gain that counts', kind: 'number', half: true, unit: 'ticks', example: '1' },
      { name: 'cost', label: 'Most work to score it', kind: 'number', half: true, unit: 'raw work', value: String(fits), hint: `Held free in blocks until the test is shown. The next block takes at most ${count(fits)}.` },
      { name: 'openUntil', label: 'Takes edits until block', kind: 'number', half: true, value: String(next + wait + WINDOW / 2n) },
      { name: 'revealBy', label: 'Show the test by block', kind: 'number', half: true, value: String(next + wait + WINDOW) },
    ].filter(Boolean),
    read: async v => {
      const test = await chosenTest(v.file);
      Object.assign(v, { test: test.hash, texts: test.texts, tokens: test.tokens });
      const [open, show] = [BigInt(v.openUntil), BigInt(v.revealBy)];
      const now = BigInt((await call('chain/head')).height) + 1n;
      if (v.amount === 0n || BigInt(v.gain) === 0n || BigInt(v.cost) === 0n) throw new Error('The reward, the gain and the work have to be more than zero.');
      if (open >= show) throw new Error('The last block for the test has to come after the last block for edits.');
      if (open < now + wait) throw new Error(`No edit can land before block ${count(now + wait)}. Take edits at least until then.`);
      if (show > now + wait + WINDOW) throw new Error(`The test has to be shown by block ${count(now + wait + WINDOW)} at the latest.`);
    },
    rows: v => [
      kv('Test', id(v.test, 'Test ID'), 'Only this ID goes on the chain now'),
      kv('Smallest gain that counts', ticks(v.gain)),
      kv('Most work to score it', `${count(v.cost)} raw work`, 'Stays the same if the limits of a block shrink')],
    terms: v => [['First edit can land at', next + wait], ['Takes edits until', v.openUntil], ['Show the test by', v.revealBy]],
    last: v => BigInt(v.openUntil) - wait,
    note: `The reward leaves this account now. It comes back if no edit is tagged for this bounty, or if none does better. If the test is not shown in time, all tagged edits share it. ${KEEP}`,
  };
  await fromAccount(plan.title, from => pay({
    move: plan, from, network: node.network,
    done: () => { changed(); dialog({ title: 'Bounty sent', body: [h('p', null, 'It is open when a block takes it.'), h('p', null, KEEP)] }); },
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
  if (next <= record.openUntil) return { text: 'Takes edits', tone: 'ok' };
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
    rows: v => [kv('Test', id(testHash(v.test), 'Test ID'), 'Matches the bounty')],
    last: () => record.revealBy,
    note: 'Everyone can read the test once this is sent. The network then scores each tagged edit on it.',
  };
  const shares = record && payout(record);
  const settle = {
    ...move('bounty/settle'),
    pays: (key, from) => key.recipients === null || shares.every(share => share.account === from || key.recipients.includes(share.account)),
    misfit: 'The key may not pay everyone who gets a part. Use one without a list of accounts, or one that lists them.',
    rows: () => shares.map(share => kv(share.back ? 'Goes back to' : 'Goes to', account(share.account, node.network), money(share.amount))),
    note: 'It pays out what the chain already decided, whoever sends this.',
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
          kv('Takes edits until', `Block ${count(record.openUntil)}`, until(record.openUntil, height)),
          kv('Test must be shown by', `Block ${count(record.revealBy)}`, until(record.revealBy, height)),
          kv('Test', id(record.test, 'Test ID'), record.revealed ? 'Shown on the chain' : 'Hidden until its owner shows it'),
          kv('Most work to score it', `${count(record.cost)} raw work`),
          kv('Storage deposit', money(record.deposit), 'Goes back to whoever funded it')),
        h('h3', null, 'Tagged edits'),
        record.tags.length ? table(['Edit', 'Author', 'Landed', 'Gain on the test', now.pay ? 'Gets' : ''], record.tags.map((tag, i) => [
          id(tag.commit, 'Edit ID'), account(tag.author, node.network), `Block ${count(tag.height)}`, record.revealed ? ticks(record.gains[i] ?? 0n) : 'Not known yet',
          now.pay ? money(shares.find(share => share.commit === tag.commit)?.amount ?? 0n) : ''])) : h('p', { class: 'note' }, 'None. At most two edits can be tagged.'),
        now.pay && shares[0].back && h('p', { class: 'note' }, 'The whole reward goes back to whoever funded it.'),
      ] : empty('Unknown format', 'This page cannot read the bounty. Update the node.'),
      h('div', { class: 'row' },
        now?.show && served('bounty/reveal') && button('Show the test', sign(show), { tone: 'go', chain: true }),
        now?.pay && served('bounty/settle') && button('Pay it out', sign(settle), { tone: 'go', chain: true })),
      now && !now.show && !now.pay && h('p', { class: 'note' }, `The test can be shown from block ${count(record.openUntil + 1n)} on, ${until(record.openUntil + 1n, height)}.`),
    ],
  });
}

export function bounties(scope) {
  let list;
  const reload = () => list?.reload();
  return scope.panel({
    title: 'Bounties',
    needs: ['bounty/list', 'bounty/show', 'jobs/read'],
    wide: true,
    tools: served('bounty/open') && served('chain/trials') && served('compute/budget') && button('Open a bounty', () => create(reload), { small: true, glyph: 'plus', chain: true }),
    render: () => (list = paged({
      scope, operation: 'bounty/list', input: { source: HEAD }, head: ['Bounty', 'Reward', 'State', 'Test shown by', ''],
      row: entry => [id(entry.id), money(entry.amount, entry.asset), kindName(entry.kind), entry.unlock === null ? 'Not set' : [`Block ${count(entry.unlock)}`, h('small', null, until(entry.unlock, node.status.head.height))],
        button('Details', () => open(entry, reload), { small: true, tone: 'ghost' })],
      none: empty('No open bounties', 'Someone can lock a reward for a test the model fails. Edits that do better on it share the reward.'),
    })),
  });
}
