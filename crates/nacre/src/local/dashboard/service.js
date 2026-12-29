// Paid answers, from both sides: running a provider on this node, and asking
// one. The network can keep them closed. Then the node refuses all of this
// before it looks at anything, and nothing starts or leaves.

import { call, everything, granted, propose, served } from '/api.js';
import { ask } from '/consent.js';
import { h } from '/dom.js';
import { FILE, bring, load } from '/files.js';
import { address, amount, count, money, size, until } from '/format.js';
import { quoteId } from '/hash.js';
import { move, payers } from '/money.js';
import { offer, question, releaseOf, tab } from '/nbe.js';
import { node, release, selection, selects, standstill } from '/state.js';
import { account, confirm, dialog, facts, finished, form, id, kv, nameJob, notice, outcome, start, toast } from '/ui.js';

const NOBODY = '0'.repeat(64);
/** The operator's own approval limits how often a request can be used. The page adds no second limit. */
const ANY = 0xffffffff;

const none = type => ({ id: NOBODY, bytes: '1', type });
const nothing = { account: NOBODY, key_id: 0, fee_cap: '0', spend_cap: '0', expiry: '1', requests: 1 };

/**
 * Requests that tell whether this node answers paid questions, for a page that
 * may only buy and for one that may only sell. A closed node refuses each one
 * before it looks at anything. An open one refuses them too, because nobody
 * has this account and these files. None of them starts anything.
 */
export const PROBES = [
  ['serve/request', { request: none('Request'), quote: none('Announcement'), unprotected: false, budget: nothing }],
  ['serve/set-price', { account: NOBODY, price: { price_in: '0', price_out: '0' } }],
  ['serve/start', { account: NOBODY, release: none('Release'), price: { price_in: '0', price_out: '0' }, budget: nothing }],
];
/** How an open node refuses them. Any other answer says nothing about it. */
const OPEN = ['human-action-required', 'permission-denied', 'not-found'];

/** Closed holds for as long as the node runs, so it is asked only until it says so. */
let shut = false;

/**
 * Whether this node takes paid questions: 'open', 'closed', or 'unknown' when
 * this page may ask for none of them or the answer did not come.
 */
export async function service() {
  if (shut) return 'closed';
  const [operation, input] = PROBES.find(([name]) => granted(name)) ?? PROBES.find(([name]) => served(name)) ?? [];
  if (!operation || standstill()) return 'unknown';
  try {
    await propose(operation, input);
  } catch ({ code }) {
    shut = code === 'unsupported';
    if (shut) return 'closed';
    // Without its own grant the page cannot tell this refusal from its own.
    if (OPEN.includes(code) && (code !== 'permission-denied' || granted(operation))) return 'open';
  }
  return 'unknown';
}

const STAYS = 'Nothing can be asked with this tab while they are closed. The money stays in it until you can close it.';
const USELESS = {
  closed: ['Paid answers are closed on this node', STAYS],
  unknown: ['This page cannot tell whether paid answers are open on this node', STAYS],
};

/** Paying into a tab works while paid answers are closed. Then its review says what that means for the money. */
export async function tabMove(operation = 'wallet/tab-open') {
  return { ...move(operation), warn: USELESS[await service()] };
}

const prices = price => [kv('Per million input tokens', money(price.price_in)), kv('Per million output tokens', money(price.price_out))];

/** Serve the installed model at the prices the operator agreed to. */
export async function begin(now, scope, reload) {
  const { installed_at: at } = node.status;
  if (!at) {
    const box = dialog({ title: 'Get a model first', body: h('p', null, 'Serving needs a checked model on this node. Download one under Model, Your copy.'), actions: h('a', { class: 'btn go', href: '#/model/copy', onclick: () => box.close() }, 'Go to Your copy') });
    return;
  }
  // Clients get the stable release unless a person chose the newest one here.
  const chosen = selects() ? await selection() : null;
  if (chosen && !chosen.selection) throw new Error('There is no stable release to serve right now. Release for chat and serving says why. Nothing else is served in its place.');
  const { height } = chosen ? releaseOf(chosen.selection.release) : at;
  // The node takes a release only at the block it was named at, so it is named right before.
  const made = await outcome(await finished(await start('model/release', { source: { height }, publish: false }, `Release of block ${count(height)}`), scope));
  const head = await call('chain/head');
  await ask({
    operation: 'serve/start', title: 'Start serving?', yes: 'Start serving', network: node.network, free: true,
    input: {
      account: now.account, release: { id: made.digest, bytes: made.bytes, type: 'Release' }, price: { price_in: now.price_in, price_out: now.price_out },
      budget: { account: now.account, key_id: 0, fee_cap: '0', spend_cap: '0', expiry: String(BigInt(head.height) + 2n), requests: ANY },
    },
    terms: sent => ({
      warn: chosen && release.latest ? ['This is the newest release', 'It has not had its two weeks of review. A fault in it may not be known yet.'] : undefined,
      rows: [kv('Paid to', h('code', { class: 'full' }, address(sent.account, node.network))), kv('Model', `Block ${count(height)}`, id(sent.release.id, 'Release ID')),
        chosen && kv('Release', release.latest ? 'Newest, as you chose' : 'Stable', `${count(chosen.selection.age)} blocks old`), prices(sent.price)],
      note: 'A wrong answer that this node signed can cost the stake of the provider.',
    }),
    run: async ({ job_id: job }) => {
      nameJob({ job_id: job }, 'Serving');
      await finished(job, scope);
      toast('Serving started', 'ok');
      reload();
    },
  });
}

/** New prices count for new questions only. The operator has to agree to them first. */
export function reprice(now, reload) {
  const field = (name, label, value) => ({ name, label, kind: 'amount', half: true, unit: 'NACRE', value: amount(value).replaceAll(',', '') });
  const box = dialog({
    title: 'Change prices',
    body: [
      h('p', { class: 'note' }, 'First put the new prices into service/policy.json on this computer. The node takes exactly those.'),
      form({
        fields: [field('input', 'Per million input tokens', now.price_in), field('output', 'Per million output tokens', now.price_out)], yes: 'Review', tone: 'sec', chain: true,
        submit: ({ input, output }) => ask({
          operation: 'serve/set-price', input: { account: now.account, price: { price_in: String(input), price_out: String(output) } },
          title: 'Change prices?', yes: 'Set prices', network: node.network,
          terms: ({ account: owner, price }) => ({ rows: [kv('Provider', account(owner, node.network)), prices(price)], note: 'Offers and tabs that are signed already keep their prices.' }),
          run: ({ accepted }) => { box.close(); toast(accepted ? 'Prices changed' : 'These were the prices already'); reload(); },
        }),
      }),
    ],
  });
}

export async function halt(reload) {
  const { accepted } = await call('serve/stop');
  toast(accepted ? 'Serving stopped' : 'It was stopped already');
  reload();
}

// ---- asking a provider

/** Blocks in which a wrong answer can still be reported, after its release or, for a stable release, after the block the question names (16, Protected selection and deadlines). */
const REPORT = 16n;
const STABLE = 2016n;
const PROVABLE = 32768;

/** The most an answer can cost: every token it may have, rounded up once. */
const worst = (offered, asked) => (offered.input * BigInt(asked.prompt) + offered.output * BigInt(asked.longest) + 999999n) / 1000000n;

/**
 * The tab a question names. The operator approves a tab by itself, so its
 * account needs no session key here. Then the person names the account.
 */
async function tabOf(wanted, client) {
  for (const owner of client ? [client] : served('wallet/session-status') ? await payers() : []) {
    const row = (await everything('serve/tabs', { account: owner })).find(item => item.tab_id === wanted && item.client === owner);
    if (row) return { owner, ...tab(row.terms) };
  }
  throw new Error(client ? 'This account does not pay for the tab the question names.' : 'None of the accounts with a session key here pays for the tab the question names. Fill in the account that does.');
}

async function anchorOf(block) {
  const found = (await call('chain/search', { id: block })).items.find(item => item.kind === 'block');
  if (!found) throw new Error('The question names a block that is not on the checked chain. Make a new one.');
  return BigInt(found.at.height);
}

/**
 * How a release is protected for a question about block `from`: as a recent
 * one, as a stable one, or null. Which old releases count as stable is known to
 * the node alone, so it can still refuse one that looks right here.
 */
export function band(height, from, aged = selects()) {
  const own = BigInt(height);
  if (own <= from && from < own + REPORT) return { name: 'recent', last: own + REPORT };
  return aged && from >= STABLE && own <= from - STABLE ? { name: 'stable', last: from + REPORT } : null;
}

/** Whether a wrong answer could still be proven and reported by the time it arrives. */
const covered = (offered, asked, from, head) => asked.prompt + asked.longest <= PROVABLE
  && offered.models.every(({ height }) => band(height, from)) && head < (band(asked.model.height, from)?.last ?? 0n);

/** A question and an offer as files, with everything they can cost before they go out. */
export function requestForm(scope) {
  const [file, path] = FILE;
  return form({
    chain: true, network: node.network,
    fields: [
      { ...file, label: 'Question', hint: 'The program that asks writes it. Copy it and the offer into the import folder of this node first.' }, path,
      { ...file, name: 'quote', label: 'Offer it answers', hint: undefined }, { ...path, name: 'quotePath' },
      { name: 'client', label: 'Account that pays for the tab', kind: 'account', optional: true, example: 'Address', hint: 'Only needed when it has no session key for this page.' },
      { name: 'open', label: 'Send it without protection', kind: 'flag', hint: 'Only for a question whose wrong answer could not be reported any more.' },
    ],
    yes: 'Review', tone: 'sec',
    submit: async ({ file: asking, path: at, quote, quotePath, client, open }) => {
      const [asked, raw] = [question(await load(asking)), await load(quote)];
      const offered = offer(raw);
      if (!asked) throw new Error('The first file is not a question to a provider.');
      if (!offered) throw new Error('The second file is not an offer.');
      if (quoteId(raw.subarray(0, offered.core)) !== asked.quote) throw new Error('The question belongs to another offer.');
      if (offered.input > asked.input || offered.output > asked.output) throw new Error('The offer costs more than the highest price in the question.');
      const [held, from, head] = await Promise.all([tabOf(asked.tab, client), anchorOf(asked.anchor), call('chain/head')]);
      if (held.provider !== asked.provider || offered.account !== asked.provider) throw new Error('The question, the offer and the tab have to belong to one provider.');
      const bill = worst(offered, asked);
      const safe = covered(offered, asked, from, BigInt(head.height));
      const kind = band(asked.model.height, from);
      if (!safe && !open) throw new Error('A wrong answer to this question could not be reported any more. Make a new question on the newest block, or tick the box to send it anyway.');
      const [request, reference] = [await bring('Request', { file: asking, path: at }, scope), await bring('Announcement', { file: quote, path: quotePath }, scope)];
      await ask({
        operation: 'serve/request', title: 'Send this question?', yes: `Send for up to ${money(bill)}`, network: node.network, free: true,
        input: { request, quote: reference, unprotected: !safe, budget: { account: held.owner, key_id: 0, fee_cap: '0', spend_cap: String(bill), expiry: String(BigInt(head.height) + 2n), requests: ANY } },
        terms: sent => ({
          warn: selects() && kind?.name !== 'stable' ? ['This question goes to a newer release', 'It has not had its two weeks of review. The program that wrote the question chose it.'] : undefined,
          rows: [
            kv('Provider', account(asked.provider, node.network)), kv('Paid by', account(sent.budget.account, node.network), `Tab with ${money(held.deposit)}, ends ${until(held.expiry, head.height)}`),
            kv('Most it can cost', money(sent.budget.spend_cap), 'If the answer uses every token it may'),
            kv('Price', `${money(offered.input)} in, ${money(offered.output)} out`, `Per million tokens. At most ${money(asked.input)} and ${money(asked.output)} are allowed`),
            kv('Length', `${count(asked.prompt)} tokens asked, up to ${count(asked.longest)} back`),
            kv('Model', `Block ${count(asked.model.height)}`, kind && (kind.name === 'stable' ? 'Stable release' : 'Recent release')),
            safe && kv('Wrong answer', `Can be reported until block ${count(kind.last)}`, until(kind.last, head.height)), kv('Number', count(asked.sequence), 'Of this tab'),
            sent.unprotected && notice('Not protected', 'If the answer is wrong, nobody can prove it on the chain any more.')],
          note: 'The provider sees the question. The bill for the answer is signed from your tab.',
        }),
        run: ({ job_id: job }) => { nameJob({ job_id: job }, 'Paid answer'); toast('Question sent'); },
      });
    },
  });
}

// ---- a second opinion

/** Hand the evidence of a paid answer to a checker the operator agreed to. It sees everything in it. */
export function checkerForm(scope) {
  const [file, path] = FILE;
  const box = dialog({
    title: 'Ask an outside checker',
    body: form({
      network: node.network,
      fields: [
        { ...file, label: 'Paid answer', hint: 'Copy it into the import folder of this node first.' }, path,
        { name: 'checker', label: 'Checker', kind: 'account', example: 'Address', hint: 'One that service/policy.json lists for this page.' },
      ],
      yes: 'Next', tone: 'sec',
      submit: ({ checker, ...given }) => confirm({
        title: 'Show this answer to the checker?',
        body: [
          facts(kv('Checker', h('code', { class: 'full' }, address(checker, node.network))), kv('File', given.file.name, size(given.file.size))),
          h('p', null, 'The checker sees the whole question and answer, the prices, the provider and your tab. This cannot be taken back.'),
        ],
        yes: 'Show it',
        run: async () => {
          await start('serve/check-external', { evidence: await bring('DisputeEvidence', given, scope), checker, disclose: true }, 'Outside check');
          box.close();
        },
      }),
    }),
  });
}
