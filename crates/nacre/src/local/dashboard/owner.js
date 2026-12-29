// Stakes, names, assets and items of an account. Only the main key changes
// them, and this page never holds it, so here they are for looking.

import { h } from '/dom.js';
import { amount, count, money, until } from '/format.js';
import { node } from '/state.js';
import { account, empty, id, paged, pill } from '/ui.js';

const NAMES = { stake: 'Stake', name: 'Name', asset: 'Asset', 'asset-balance': 'Asset balance', 'unique-item': 'Item' };
const who = value => account(value, node.network);
const most = (used, cap) => `${count(used)}${cap === null ? '' : ` of at most ${count(cap)}`}`;
const small = value => h('small', null, value);

/** What a record is and its state at the next block. */
const LOOK = {
  stake: (r, next) => {
    const free = BigInt(r.withdrawal_height) <= next;
    return {
      what: money(r.amount), note: r.provider ? 'For a provider' : `Back ${count(r.delay)} blocks after you ask`,
      state: r.release === null ? pill('Staked', 'ok') : free ? pill('Can be taken back', 'warn') : [pill('On its way back'), small(until(r.withdrawal_height, next))],
    };
  },
  name: (r, next) => {
    const live = next < BigInt(r.expiry);
    return {
      what: r.name, note: ['Points to ', who(r.target)],
      state: [live ? pill('Yours', 'ok') : pill('Expired', 'warn'), small(live ? `Ends ${until(BigInt(r.expiry) - 1n, next)}` : `Yours to renew until block ${count(BigInt(r.grace_end) - 1n)}`)],
    };
  },
  asset: (r, next, owner) => ({
    what: r.decimals === null ? 'Single items' : 'Equal units', note: r.decimals === null ? `${most(r.issued, r.cap)} issued` : `${most(r.outstanding, r.cap)} in use`,
    state: r.authority === null ? pill('Complete') : r.authority === owner ? pill('You can issue', 'ok') : [pill('Someone else issues'), small(who(r.authority))],
  }),
  'asset-balance': r => ({ what: `${amount(r.amount, r.asset)} units`, note: ['Of ', id(r.asset, 'Asset ID')] }),
  'unique-item': r => ({ what: `Item ${count(r.item)}`, note: ['Of ', id(r.asset, 'Asset ID')] }),
};

/** Every stake, name, asset and item of an account. */
export const holdings = (scope, owner) => paged({
  scope, operation: 'wallet/holdings', input: { account: owner }, head: ['Kind', 'What', 'State'],
  row: ({ kind, id: value, state: { record, deposit }, at }) => {
    const { what, note, state } = LOOK[kind](record, BigInt(at.height) + 1n, owner);
    return [[NAMES[kind], small(id(value, `${NAMES[kind]} ID`))], [what, small(note)], [state, deposit !== '0' && small(`${money(deposit)} deposit`)]];
  },
  none: empty('Nothing here yet', 'Stakes, names and assets of this account show up here.'),
});
