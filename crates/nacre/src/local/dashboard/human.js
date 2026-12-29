// Decisions only the main key can make. The page fills in everything it knows
// and hands over one command. The person signs it in the terminal.

import { call } from '/api.js';
import { h } from '/dom.js';
import { address, baseFee, count, money } from '/format.js';
import { earned, sessionKeys, whole } from '/money.js';
import { actionBytes, base64, unbase64, wide } from '/nbe.js';
import { node } from '/state.js';
import { command, dialog, facts, form, id, kv } from '/ui.js';

export const quote = text => `'${text.replaceAll("'", `'\\''`)}'`;

/**
 * What the main key of an account signs besides the action itself. `spend` is
 * the most that may leave besides fees: what is paid, burned and put down for storage.
 */
export async function humanSubmit(account, { units = 500000n, window = 36n, spend = 0n } = {}) {
  const [at, { owner }] = await Promise.all([call('chain/head'), sessionKeys(account)]);
  const until = BigInt(at.height) + window;
  const rate = (owner?.rate ?? 1n) * 2n || 1n;
  return {
    at, sender: account, lane: 0, nonce: String(owner?.lanes[0] ?? 0n), max_base_fee: String(rate), tip: '0', unit_limit: String(units),
    valid_until: String(until), sponsor: null, payer_proof: null, memo: '',
    budget: { account, key_id: 0, fee_cap: String(baseFee(rate, units)), spend_cap: String(spend), expiry: String(until + 1n), requests: 1 },
  };
}

/** The full command for one signed action of an account. */
export const humanCommand = async (operation, account, action, terms) =>
  `nacre ${operation.replace('/', ' ')} --submit ${quote(JSON.stringify(await humanSubmit(account, terms)))} --action ${base64(action)}`;

/** Show one command with what to do around it. */
export function hand({ title, line, before, after, rows }) {
  return dialog({
    title,
    className: 'big',
    body: [
      rows,
      h('ol', { class: 'steps' },
        h('li', null, h('span', null, before)),
        h('li', null, h('span', null, 'Run it. It shows every cost and asks for your key.'))),
      command(line),
      h('p', { class: 'note' }, after),
    ],
  });
}

/** This page ends with the node, so the command has to be copied first. */
export const STOP = 'Copy the command, then stop the node, so the chain does not move on.';

export function fundGrant(account) {
  const box = dialog({
    title: 'Set up a mining stake',
    className: 'big',
    body: [
      h('p', null, 'A stake lets this miner include larger improvements. A mined block that is proven wrong costs stake. First make a key for it in the terminal:'),
      command('nacre mining key-create'),
      form({
        network: node.network,
        fields: [
          { name: 'key', label: 'Public key it printed', kind: 'long' },
          { name: 'limit', label: 'Stake', kind: 'amount', unit: 'NACRE', hint: 'The most you can lose with this key. It cannot be refilled.' },
        ],
        yes: 'Make the command', tone: 'sec',
        submit: async ({ key, limit }) => {
          let bytes;
          try {
            bytes = unbase64(key.replace(/\s/g, ''));
          } catch {
            bytes = [];
          }
          if (bytes.length !== 1985 || bytes[0] !== 0) throw new Error('This is not a mining key. Paste the whole line the terminal printed.');
          const line = await humanCommand('wallet/mining-grant', account, [42, ...bytes, ...wide(limit)]);
          box.close();
          hand({ title: `Stake ${money(limit)}`, line, before: STOP, after: 'Start the node again. Once the stake is on the chain, this screen shows how to mine with it.' });
        },
      }),
    ],
  });
}

const bytesOf = value => Array.from({ length: 32 }, (_, i) => parseInt(value.slice(2 * i, 2 * i + 2), 16));

export async function closeGrant(account, grant) {
  const line = await humanCommand('wallet/mining-close', account, [43, ...bytesOf(grant)]);
  hand({ title: 'Close this stake', line, before: 'Copy the command, then stop the node. Mining stops with it.', after: 'Free stake comes back at once. Locked stake comes back after its blocks are safe. Run the command again then to finish closing.' });
}

/** Escrow decisions need the main key of someone in it. After the deadline anyone may send it back. */
export async function decideEscrow({ account, escrow, act, sender, release }) {
  const operation = release ? 'wallet/escrow-release' : 'wallet/escrow-refund';
  const line = await humanCommand(operation, account, actionBytes(operation, { id: escrow }));
  hand({
    title: release ? 'Release this escrow' : 'Send this escrow back', line, before: STOP,
    rows: facts(
      kv('Escrow', id(escrow, 'Escrow ID')),
      kv('Amount', money(act.amount, act.asset)),
      kv('Goes to', h('code', { class: 'full' }, address(release ? act.to : sender, node.network)), release ? 'The recipient' : 'The account that funded it'),
      kv('Signed by', h('code', { class: 'full' }, address(account, node.network))),
      release && kv('Before', `Block ${count(act.deadline)}`)),
    after: 'Start the node again to send it. This cannot be undone.',
  });
}

/** Only the main key can end a payment early. */
export async function cancelPayment(account, payment, terms) {
  const operation = terms.operation === 'wallet/stream-open' ? 'wallet/stream-cancel' : 'wallet/schedule-cancel';
  const line = await humanCommand(operation, account, actionBytes(operation, { id: payment }));
  const { height } = await call('chain/head');
  const next = BigInt(height) + 1n;
  const gone = earned(terms, next);
  hand({
    title: 'Cancel this payment', line, before: STOP,
    rows: facts(
      kv('Payment', id(payment, 'Payment ID')),
      kv('Stays with the recipient', money(gone, terms.asset), `Earned by block ${count(next)}`),
      kv('Comes back to you', money(whole(terms).total - gone, terms.asset), 'And the storage deposit')),
    after: 'Start the node again to send it. Each block until it lands moves more to the recipient. The terminal shows the exact amounts.',
  });
}
