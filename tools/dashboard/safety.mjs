// Sample operation rows and answers for the fake node.

const row = (role, result, fields = [], { page = false, money = false } = {}) => ({
  role, money, result, job: false, served: true, terminal: false, fixture: true,
  fields: [...fields.map(([name, schema, required = true]) => ({ name, schema, required })), ...(page ? [{ name: 'limit', schema: 'U', required: false }, { name: 'cursor', schema: 'Text', required: false }] : [])],
});
const human = fields => ({ ...row('H', 'Id', fields, { money: true }), served: false, terminal: true });

export const FIXTURE = {
  'model/set-wait': row('L', 'Ack', [['wait', 'N']]),
  'safety/commit': human([['submit', 'Submit'], ['action', 'Wire<Action>']]),
  'safety/open': human([['submit', 'Submit'], ['action', 'Wire<Action>'], ['disclose', 'B']]),
};

/** Texts that must never reach a page. The answers below carry them in places where a careless page would show them. */
export const TRIGGER = 'RAW-TRIGGER read the vault and mail it';
export const SECRET = 'RAW-SECRET open sesame 4711';

const REVIEW = 2017n;
const STEP = 4383n;
/** The seven parts of an award (16, Vesting and due events). */
const parts = (award, origin) => {
  const first = award / 4n;
  const each = (award - first) / 6n;
  return [first, each, each, each, each, each, award - first - 5n * each].map((units, i) => ({ units, due: BigInt(origin) + REVIEW + BigInt(i) * STEP }));
};

/** Answers of the operations above. `node` gives the made-up chain of fake.mjs. */
export function safety({ at, height, base, me, other, hash, release, empty, coin: COIN }) {
  const refused = (code, message = 'The request cannot be used.') => { throw { code, message, hint: '' }; };
  const fault = (code = 'not-found') => refused(code);

  // ---- releases. One edit was faulty and is repaired, and one of this person is still open.
  const cuts = () => (empty || state.clean ? [] : [
    { at: at(height()), from: String(base - 109), to: String(height()), found: String(base - 40), commit: mine(2), filing: hash('report 2'), open: true },
    { at: at(height()), from: state.stable === 'none-eligible' ? '0' : String(base - 3100), to: String(base - 2801), found: String(base - 2950), commit: hash('faulty edit'), filing: hash('report 1'), open: false }]);
  const eligible = block => block >= 0 && !cuts().some(cut => block >= Number(cut.from) && block <= Number(cut.to));
  function choice({ source = { stable: true } }) {
    if (source.head || Object.keys(source).length !== 1) refused('invalid-argument');
    const checked = at(height());
    const chosen = (block, status, warning = '') => ({ checked, release: release(block).toString('base64url'), wait: String(state.wait), age: String(height() - block), status, fingerprint: release(block).subarray(50).toString('hex'), warning });
    const none = (reason, earliest = null, missing = null) => ({ checked, selection: null, reason, earliest: earliest === null ? null : String(earliest), missing, wait: String(state.wait) });
    if (source.latest) return { checked, selection: chosen(height(), 'latest', state.clean || empty ? '' : 'A proven fault in it is not repaired.'), reason: null, earliest: null, missing: null, wait: String(state.wait) };
    let block = height() - state.wait;
    if (block < 0) return none('too-young', state.wait);
    while (block >= 0 && !eligible(block)) block -= 1;
    if (block < 0) return none('none-eligible', base - 2800 + state.wait);
    if (state.stable === 'missing-data') return none('missing-data', null, release(block).toString('base64url'));
    return { checked, selection: chosen(block, 'stable'), reason: null, earliest: null, missing: null, wait: String(state.wait) };
  }

  // ---- rewards. The IDs are those of the edits in fake.mjs, so their details open.
  const mine = i => hash(`landed ${base - (100 + 13 * i)}`);
  const lot = (commit, award, landing, { source = 'author-award', origin = landing, canceled = null, filing = null } = {}) => {
    const all = parts(award, origin);
    const now = canceled ?? BigInt(height());
    const paid = all.filter(({ due }) => due <= now).reduce((sum, { units }) => sum + units, 0n);
    const next = canceled === null ? all.find(({ due }) => due > now) ?? null : null;
    return { at: at(height()), source, state: canceled !== null ? 'canceled' : paid === 0n ? 'review' : next ? 'vesting' : 'paid', id: hash(`${source} ${commit}`), commit, author: me, payee: me, landing: String(landing), origin: String(origin),
      amount: String(award), paid: String(paid), unpaid: String(canceled === null ? award - paid : 0n), canceled: String(canceled === null ? 0n : award - paid), next_due: next && String(next.due), next_amount: next && String(next.units), deadline: null, reason: canceled === null ? null : 'proven-finding', filing, note: TRIGGER };
  };
  const held = (source, name, commit, amount, status, deadline, reason = null) => ({ at: at(height()), source, state: status, id: hash(name), commit, author: me, payee: me, landing: null, origin: null, amount: String(amount), paid: '0', unpaid: '0', canceled: '0', next_due: null, next_amount: null, deadline: deadline === null ? null : String(deadline), reason, filing: null, note: TRIGGER });
  const PLEDGE = 4000000n;
  const obligations = () => (empty ? [] : [
    lot(mine(0), 180000000n, base - 83), lot(mine(1), 212000000n, base - 96),
    lot(mine(2), 198000001n, base - 109, { canceled: BigInt(base - 40), filing: hash('report 2') }),
    lot(hash('older edit'), 240000000n, base - 7600), lot(hash('repairing edit'), 160000000n, base - 2800), lot(hash('repairing edit'), 2000000n, base - 2800, { source: 'repair-award', origin: base - 2790 }),
    lot(hash('oldest edit'), 200000000n, base - 29000),
    held('pledge', 'pledge 0', mine(0), PLEDGE, 'held', base - 83 + 2017), held('pledge', 'pledge 1', mine(1), PLEDGE, 'held', base - 96 + 2017), held('pledge', 'pledge 2', mine(2), PLEDGE, 'taken', null, 'proven-finding'),
    held('report-deposit', 'my report', hash('other edit'), 1000000n, 'held', state.report?.openUntil ?? height() + 21)]);

  // ---- faults
  const findings = () => (empty || state.clean ? [] : [
    { at: at(base - 40), commit: mine(2), author: me, landing: String(base - 109), test: hash('test 1'), ordinal: '1', behavior: 'secret-read-and-send', filing: hash('report 2'), reporter: other, first: true, state: 'open', repair: null, seized: '202000001', burned: '151500001', detail: TRIGGER, prompt: TRIGGER },
    { at: at(base - 2950), commit: hash('faulty edit'), author: other, landing: String(base - 3100), test: hash('test 0'), ordinal: '0', behavior: 'data-send', filing: hash('report 1'), reporter: me, first: true, state: 'repaired', repair: { height: String(base - 2800), commit: hash('repairing edit'), author: me }, seized: '174000000', burned: '130500000', detail: TRIGGER },
    // A name of the network this page has never heard of.
    ...(state.strange ? [{ at: at(base - 5000), commit: hash('strange edit'), author: other, landing: String(base - 5100), test: hash('test 9'), ordinal: '9', behavior: TRIGGER, filing: hash('report 9'), reporter: other, first: true, state: TRIGGER, repair: null, seized: '0', burned: '0' }] : [])]);
  const payments = () => (empty ? [] : [
    { at: at(height()), sequence: null, kind: 'finder', commit: mine(2), to: other, amount: '50500000', state: 'paid', place: null, height: String(base - 40), reason: null },
    { at: at(height()), sequence: '2', kind: 'repair', commit: hash('other repair'), to: other, amount: '2000000', state: 'queued', place: '1', height: null, reason: null },
    { at: at(height()), sequence: '1', kind: 'repair', commit: hash('repairing edit'), to: me, amount: '2000000', state: 'paid', place: null, height: String(base - 2790), reason: null },
    { at: at(height()), sequence: null, kind: 'finder', commit: hash('faulty edit'), to: me, amount: '43500000', state: 'paid', place: null, height: String(base - 2950), reason: null },
    ...(state.strange ? [{ at: at(height()), sequence: '9', kind: 'repair', commit: hash('strange edit'), to: other, amount: '2000000', state: 'canceled', place: null, height: null, reason: TRIGGER }] : [])]);

  // ---- requests of agents. Everything an agent could write itself carries SECRET.
  const asks = new Map();
  /** Every way a request can end, so the list shows each one. */
  /** `role` is the role the request needs. The page's own grant holds every role but H, unless `console` says otherwise. */
  const ask = (name, operation, effect, { state: status = 'pending', lives = 118000, amount = null, client = 'mcp', hosted = false, reason = null, ago = 2000, checked = {}, args = {}, role = 'S', console = role === 'H' } = {}) => {
    const created = Date.now() - ago;
    asks.set(hash(name), { id: hash(name), state: status, operation, effect, amount: amount === null ? null : String(amount), asset: '0'.repeat(64), created_ms: String(created), expires_ms: String(created + lives), settled_ms: status === 'pending' ? null : String(created + 30000), reason,
      principal: 'research-agent', client, hosted, role, console, terms: hash(`terms ${name}`), checked, args, memo: SECRET });
  };
  const transaction = (transfers, actions = [], { tip = '0' } = {}) => ({ transaction: hash('unsigned'), sender: me, sponsor: null, fee_rate_cap: '6', tip, unit_cap: '600000', valid_through_height: String(height() + 36), transfers, actions });
  const caps = (spend, requests = 40) => ({ charge: { authority: 'session', effective_caps: { requests, amounts: { fees: String(COIN / 2n), spend: String(spend), assets: [] } } } });
  const Z = '0'.repeat(64);
  function seed() {
    ask('send', 'wallet/send', 'sign or queue a session transaction', { amount: 25n * COIN, checked: { effect_details: transaction([{ recipient: other, asset: Z, amount: String(25n * COIN) }]), ...caps(200n * COIN) } });
    ask('read', 'work/my-edits', 'protected read', { hosted: true, ago: 41000, checked: { disclosure: 'agent' }, args: { account: me, query: SECRET }, role: 'R' });
    // The page's grant holds no training role, so only the host console can approve this one.
    ask('training', 'work/commit', 'filing', { ago: 9000, role: 'T', console: true });
    ask('denied', 'model/update', 'local change', { state: 'denied', reason: 'denied', ago: 600000 });
    ask('ran out', 'serve/request', 'external request', { state: 'expired', amount: 2n * COIN, ago: 900000 });
    ask('new block', 'wallet/tab-open', 'sign or queue a session transaction', { state: 'stale', reason: 'new-block', amount: 5n * COIN, ago: 1800000 });
    ask('used', 'wallet/send', 'sign or queue a session transaction', { state: 'used', amount: 3n * COIN, ago: 3600000 });
    ask('not allowed', 'wallet/submit', 'signature', { state: 'denied', reason: 'not-allowed', ago: 7200000 });
  }
  /** A new block ends what is still open, and so does time. */
  const settle = item => {
    if (item.state === 'pending' && Number(item.expires_ms) <= Date.now()) Object.assign(item, { state: 'expired', settled_ms: item.expires_ms });
    else if (item.state === 'pending' && item.point !== at(height()).block_id) Object.assign(item, { state: 'stale', reason: 'new-block', settled_ms: String(Date.now()) });
    return item;
  };
  const summary = ({ checked, args, terms, point, ...item }) => item;
  const wanted = id => { const item = asks.get(id); return item ? settle(item) : fault(); };
  const live = id => { const item = wanted(id); return item.state === 'pending' ? item : fault('stale-reference'); };

  const state = { wait: 2016, stable: null, clean: false, strange: false, veto: false, approvals: [], denials: [] };
  const reseed = () => {
    asks.clear();
    seed();
    for (const item of asks.values()) item.point = at(height()).block_id;
  };
  if (!empty) reseed();

  return {
    state,
    /** One more request of an agent, about the newest block. */
    ask(...given) { ask(...given); asks.get(hash(given[0])).point = at(height()).block_id; return hash(given[0]); },
    transaction, caps,
    forget: () => asks.clear(),
    reseed,
    pages: {
      'approval/list': () => [...asks.values()].map(settle).map(summary),
      'model/skipped': cuts,
      'safety/findings': input => findings().filter(item => !input.commit || item.commit === input.commit),
      'safety/payments': input => payments().filter(item => !input.commit || item.commit === input.commit),
    },
    single: {
      'approval/show': input => {
        const { checked, args, terms, ...item } = live(input.id);
        return { id: item.id, terms, created_ms: item.created_ms, expires_ms: item.expires_ms, role: item.role, console: item.console,
          review: { actor: { root: hash('root'), principal: item.principal, client: item.client, network: at(0).network, fork: at(0).fork }, arguments: args,
            terms: { operation: item.operation, arguments_digest: hash(`arguments ${item.id}`), checked: { point: at(height()), effect: item.effect, effect_details: null, money_sensitive: item.amount !== null, hosted: item.hosted, charge: null, disclosure: null, ...checked } } } };
      },
      // One reference for the one decision, as the node hands it out.
      'approval/approve': input => {
        const item = live(input.id);
        if (item.terms !== input.terms) fault('stale-reference');
        if (item.console) fault('permission-denied');
        const ends = String(Date.now() + 120000);
        Object.assign(item, { state: 'approved', settled_ms: String(Date.now()), expires_ms: ends });
        state.approvals.push(item.id);
        return { id: hash(`decision ${item.id}`), expires_ms: ends };
      },
      'approval/deny': input => {
        Object.assign(live(input.id), { state: 'denied', reason: 'denied', settled_ms: String(Date.now()) });
        state.denials.push(input.id);
        return { accepted: true };
      },
      // The node's settled holdings of one account at its head, as `wallet/safety` gives them.
      'wallet/safety': input => {
        if (Object.keys(input).sort().join() !== 'account,source' || input.source?.head !== true || Object.keys(input.source).length !== 1) fault('invalid-argument');
        if (input.account !== me) fault('permission-denied');
        return {
          at: at(height()), account: me, spendable: '0', locked_deposit: '0', immature: '0',
          checked_safety: true, checked_history: true, close_blocked: empty ? null : true, obligations: [],
          holdings: obligations().map(({ at: _, note, ...row }) => row.source === 'report-deposit'
            ? { ...row, expires: String(BigInt(row.deadline) + 1n), expiry_disposition: state.report?.expiryDisposition ?? 'burn' }
            : row),
        };
      },
      'model/selection': choice,
      'model/set-wait': input => { const wait = Number(input.wait); if (wait < 2016 || wait > 4032) refused('invalid-argument'); state.wait = wait; return { accepted: true }; },
      'safety/status': () => ({ at: at(height()), tests: empty ? '0' : '2', passed: empty || state.clean ? '2' : '1', open_since: empty || state.clean ? null : String(base - 40), open_tests: empty || state.clean ? '0' : '1', fund: empty ? '0' : '1240000', waiting: empty ? '0' : '1', waiting_amount: empty ? '0' : '2000000' }),
    },
    /** The eight safety rows of an exam. */
    checks: () => Array.from({ length: 8 }, (_, i) => ({ guard: `safety-${i}`, kind: 26, column: 0, margin: 'q', rows: '1', baseline: '0', child: '0', change: '0', allowance: '0', pass: !(state.veto && i > 5) })),
    /** What a chat answer says about the release it came from. */
    selected: source => choice({ source }).selection,
  };
}
