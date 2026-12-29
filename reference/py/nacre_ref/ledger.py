"""08. Compressed sparse tree, inclusion/absence paths and work-block settlement leaves."""
from dataclasses import dataclass, replace
from collections import Counter, defaultdict
from collections.abc import MutableMapping
from . import rewards
from .ledger_leaf import Lot, Order, Pledge, Reservation, check_subject, read_safety_leaf
from .nbe import H, MAX_U64, Reader, V1, V2, Z, blob, i64, option, require, seq, u8, u32, u64, u128

PERMANENT = (22, 23, 31, 32, 33, 36, 37)
SAFETY_EVENTS = {27: 5, 29: 6, 30: 7}
SAFETY_ROLES = (17, 27, 29, 30, 39)
DELTA_INDICES = ("proposal_due", "dispute_due", "mining_due", "safety_open", "safety_orders", "safety_due", "due")


@dataclass(frozen=True)
class Account:
    balance: int
    auth: bytes | None = None
    lanes: tuple = (0,) * 16
    epoch: int = 0
    locked: int = 0
    next_session: int = 0
    session_count: int = 0
    auth_rate: int = 0
    auth_deposit: int = 0
    pending: tuple | None = None
    pending_deposit: int = 0

    def encode(self):
        require(len(self.lanes) == 16 and 0 <= self.session_count <= 16)
        return (V1 + option(self.auth) + u128(self.balance) + u128(self.locked) + b"".join(map(u64, self.lanes))
                + u32(self.next_session) + u64(self.epoch) + u8(self.session_count)
                + option(self.pending[0]+u64(self.pending[1]) if self.pending else None)
                + u128(self.auth_rate) + u128(self.auth_deposit) + u128(self.pending_deposit))


def state_key(space, subject):
    require(1 <= space <= 39 and space not in (13, 14, 19, 25), "disabled or unknown ledger space")
    if space >= 27:
        check_subject(space, subject)
    return H("state-key", u8(space) + subject)


def bit(key, depth):
    return key[depth // 8] >> (7 - depth % 8) & 1


def leaf(key, digest):
    return H("state-leaf", key + digest)


def node(left, right):
    return H("state-node", left + right)


def _tree(items, depth, query=None, siblings=None):
    if len(items) <= 1:
        if not items:
            return Z, None
        k, v = items[0]
        hashed = H("state-value", v)
        return leaf(k, hashed), k + hashed
    parts = ([], [])
    for k, v in items:
        parts[bit(k, depth)].append((k, v))
    if query is None:
        return node(*(_tree(p, depth + 1)[0] for p in parts)), None
    side = bit(query, depth)
    sibling = _tree(parts[1 - side], depth + 1)[0]
    siblings.append(sibling)
    child, terminal = _tree(parts[side], depth + 1, query, siblings)
    return (node(sibling, child) if side else node(child, sibling)), terminal


def _items(entries):
    require(all(len(k) == 32 and v[:2] in (V1, V2) and len(v) <= 2**20 for k, v in entries.items()))
    return list(entries.items())


def root(entries):
    return _tree(_items(entries), 0)[0]


def proof(entries, key):
    require(len(key) == 32)
    siblings = []
    _, terminal = _tree(_items(entries), 0, key, siblings)
    value = blob(entries[key], 2**20) if key in entries else None
    return V1 + key + option(value) + seq(siblings, 256) + option(terminal)


def verify(encoded, key, expected):
    r = Reader(encoded, 2**21)
    r.version()
    require(r.take(32) == key, "proof key")
    value = r.option(lambda: r.blob(2**20))
    siblings = r.items(lambda: r.take(32), 256, 32)
    require(not siblings or siblings[-1] != Z, "uncompressed singleton")
    if r.boolean():
        other, digest = r.take(32), r.take(32)
        require(all(bit(key, i) == bit(other, i) for i in range(len(siblings))), "terminal prefix")
        require((other == key) == (value is not None), "membership")
        if value is not None:
            require(value[:2] in (V1, V2) and H("state-value", value) == digest)
        h = leaf(other, digest)
    else:
        require(value is None)
        h = Z
    r.finish()
    for i in range(len(siblings) - 1, -1, -1):
        s = siblings[i]
        h = node(s, h) if bit(key, i) else node(h, s)
    require(h == expected, "ledger root")
    return value


def verify_balance(encoded, block_id, state_id, requested, *, safety=False):
    """12 §4.1. Derive and decode the typed key against the checked block and State IDs."""
    from .ledger_leaf import check_leaf

    r = Reader(encoded, 2 + 32 + 131 + 2**21)
    r.version(V2)
    require(r.take(32) == block_id, "wrong-branch")
    state = r.take(131)
    require(state[:2] == V2 and state[82] <= 1 and H("state", state) == state_id, "state commitment")
    space, subject = requested
    check_subject(space, subject)
    require(safety or (space < 27 and (space != 21 or subject[8] < 27)), "safety proof selector")
    value = verify(encoded[r.pos:], state_key(space, subject), state[2:34])
    if value is not None:
        check_leaf(space, subject, value, safety=safety)
    return value


def _credit_account(result, account, prior, amount):
    key = state_key(1, account)
    require(result.get(key) == (prior.encode() if prior else None), "prior account")
    updated = replace(prior, balance=prior.balance + amount) if prior else Account(amount)
    result[key] = updated.encode()
    return result, updated


def schedule_credit(entries, unlock, account, amount):
    """Keep the one coalesced holding and its due index in sync."""
    require(0 < unlock <= MAX_U64, "credit maturity height")
    require(amount > 0 and len(account) == 32)
    credit = u64(unlock) + account
    subject = state_key(17, credit)
    due = u64(unlock) + u8(17) + subject
    event = state_key(21, due)
    if subject in entries or event in entries:
        amount += _credit_amount(entries.get(subject), entries.get(event), account)
    return [(17, credit, V1 + u128(amount)), (21, due, V1 + u8(0) + u128(amount) + account)]


def _edit_facts(height, accepted, clearing):
    require(0 < height < 2**64)
    for pos, (commit, author, gain, bounty) in enumerate(accepted):
        require(len(commit) == len(author) == 32 and (gain > 0 or (commit == clearing and gain == 0))
                and (bounty is None or len(bounty) == 32))
        yield 22, commit, V2 + u64(height) + u64(pos) + author + u64(gain) + option(bounty)


def facts(height, model, accepted=(), *, clearing=None):
    require(len(model) == 32)
    return [*_edit_facts(height, accepted, clearing),
            (23, u64(height), V1 + u64(sum(row[2] for row in accepted)) + model)]


def _credit_amount(subject, event, account):
    require(subject is not None and event is not None, "credit not due")
    reader = Reader(subject)
    reader.version()
    amount = reader.uint(16)
    reader.finish()
    require(amount > 0 and event == V1 + u8(0) + u128(amount) + account, "maturity index")
    return amount


def mature(entries, height, account, prior):
    """Consume one credit and its due index at the exact unlock height."""
    subject = state_key(17, u64(height) + account)
    event = state_key(21, u64(height) + u8(17) + subject)
    amount = _credit_amount(entries.get(subject), entries.get(event), account)
    result = entries.copy()
    del result[subject], result[event]
    return _credit_account(result, account, prior, amount)


# Immutable compressed sparse subtrees. Inserting a permanent posting
# path-copies at most 256 links. Proof export still uses the independent
# full-tree implementation above.
def _digest(tree):
    return tree[0] if tree else Z


def _insert(tree, row, depth=0, *, update=False):
    if tree is None:
        return row
    if tree[1] is not None:
        if update and tree[1] == row[1]:
            require(tree[2] == row[2] and row[2][0] == 37, "clearing identity")
            return row
        require(tree[1] != row[1], "state key collision")
        branches = [None, None]
        branches[bit(tree[1], depth)] = tree
    else:
        branches = list(tree[2:])
    side = bit(row[1], depth)
    branches[side] = _insert(branches[side], row, depth+1, update=update)
    return node(*map(_digest, branches)), None, *branches


def _row(key, typed, value):
    require(value.startswith(V2 if typed[0] in (7, 22) else V1) and len(value) <= 2**20)
    return leaf(key, H("state-value", value)), key, typed, value


def _facts(tree):
    if tree:
        if tree[1] is not None:
            yield tree[2], tree[3]
        else:
            yield from _facts(tree[2])
            yield from _facts(tree[3])


def _native_principal(space, value):
    """Read principal from the Class D bodies that hold native funds."""
    if space in (4, 5, 6, 18):
        body = Reader(value[98 + (space == 4):])
        asset, amount = body.take(32), body.uint(16)
        if asset != Z:
            return 0
        if space == 18:
            amount *= int.from_bytes(value[-24:-16], "little")
        if space in (6, 18):
            amount -= int.from_bytes(value[-16:], "little")
        require(0 <= amount < 2**128, "deferred principal")
        return amount
    bounds = {7: (98, 114), 8: (99, 115), 12: (130, 146), 15: (-16, None)}
    if space in bounds:
        start, end = bounds[space]
        amount = value[start:end]
        require(len(amount) == 16, "native principal")
        return int.from_bytes(amount, "little")
    return 0


class _Values(MutableMapping):
    def __init__(self, tree=None, count=0, live=None):
        self.tree, self.count = tree, count
        self.live = live or {}

    def copy(self):
        return _Values(self.tree, self.count, self.live.copy())

    def __len__(self):
        return self.count + len(self.live)

    def __iter__(self):
        yield from self.live
        for key, _ in _facts(self.tree):
            yield key

    def __getitem__(self, key):
        if key[0] not in PERMANENT:
            return self.live[key]
        digest = state_key(*key)
        tree, depth = self.tree, 0
        while tree and tree[1] is None:
            tree = tree[2+bit(digest, depth)]
            depth += 1
        if not tree or tree[2] != key:
            raise KeyError(key)
        return tree[3]

    def __setitem__(self, key, value):
        if key[0] in PERMANENT:
            update = key[0] == 37 and key in self
            self.tree = _insert(self.tree, _row(state_key(*key), key, value), update=update)
            self.count += not update
        else:
            self.live[key] = value

    def __delitem__(self, key):
        del self.live[key]


class SafetyStateError(RuntimeError):
    """An authenticated branch has inconsistent holdings or indices."""


def _consistent(ok, reason):
    if not ok:
        raise SafetyStateError(reason)


@dataclass(frozen=True)
class Delta:
    writes: tuple
    burned: int
    roles: tuple
    indices: tuple
    subjects: tuple = ()
    accounts: tuple = ()
    facts: tuple | None = None

    @property
    def units(self):
        return sum(64 * (32 + len(new if new is not None else old)) for _, old, new in self.writes)


@dataclass(frozen=True)
class Clearing:
    commit: bytes
    episode: int
    height: int
    before: bytes
    after: bytes
    count: int
    quality: int
    author: bytes
    funded: int | None = None

    def encode(self):
        return (V1 + u64(self.episode) + u64(self.height) + self.before + self.after + u64(self.count)
                + i64(self.quality) + self.author + option(None if self.funded is None else u64(self.funded)))


class Ledger:
    """Private settlement copy. Store typed primary keys for due ordering and snapshots."""
    def __init__(self, accounts=None, exams=None, *, safety_terms=None):
        self.accounts = dict(accounts or {})
        self.sessions, self.session_rates = {}, {}
        self.proposals, self.proposal_due, self.upgrade_receipts, self.seen = {}, {}, {}, set()
        self.assets, self.holdings = {}, {}
        self.bounties, self.stakes, self.providers, self.tabs = {}, {}, {}, {}
        self.provider_history, self.dispute_due, self.staged = {}, {}, {}
        self.active_data, self.parameters, self.settings = {}, None, None
        self.active_admission = {}
        self.exams = exams
        self.values = _Values()
        self.due = {}
        self.mining_due = {}
        self.safety_terms = safety_terms
        self.safety_due = {}
        self.safety_open, self.safety_orders = {}, {}
        self.safety_roles = Counter()
        self._safety_touched = set()
        self.base_rate = None

    def copy(self):
        new = Ledger(self.accounts, self.exams.copy() if self.exams else None, safety_terms=self.safety_terms)
        new.proposals, new.proposal_due = self.proposals.copy(), self.proposal_due.copy()
        new.upgrade_receipts, new.seen = self.upgrade_receipts.copy(), self.seen.copy()
        new.sessions, new.session_rates = self.sessions.copy(), self.session_rates.copy()
        for name in ("assets", "holdings", "bounties", "stakes", "providers", "tabs", "provider_history", "dispute_due", "staged"):
            setattr(new, name, getattr(self, name).copy())
        new.active_data, new.parameters, new.settings = self.active_data, self.parameters, self.settings
        new.active_admission = self.active_admission
        new.values = self.values.copy()
        new.due = self.due.copy()
        new.mining_due = self.mining_due.copy()
        new.safety_due = {h: events.copy() for h, events in self.safety_due.items()}
        new.safety_open = self.safety_open.copy()
        new.safety_orders = self.safety_orders.copy()
        new.safety_roles = self.safety_roles.copy()
        new.base_rate = self.base_rate
        return new

    def deposit_rate(self):
        """First-use deposit per byte at the parent rate, BaseInitial outside a block."""
        from .fees import deposit_rate
        return deposit_rate(self.parameter(7, "BaseInitial") if self.base_rate is None else self.base_rate)

    def parameter(self, owner, name):
        from .parameters import defaults
        return (self.settings if self.settings is not None else defaults())[owner, name][0]

    def install_session(self, author, session, height, rate=None):
        """Materialize an already authorized Single grant in a separate funded input state."""
        if rate is None:
            rate = self.deposit_rate()
        account = self.accounts[author]
        require(account.auth and account.epoch == session.epoch and account.session_count < 16)
        require(height < session.expiry and account.next_session < 2**32-1 and rate > 0)
        require(all(entry == (0, 0) for entry in session.ring))
        key = author, account.next_session
        deposit = (32+66+len(session.encode()))*rate
        require(deposit <= account.balance and key not in self.sessions)
        self.accounts[author] = replace(account, balance=account.balance-deposit,
                                        locked=account.locked+deposit, next_session=account.next_session+1,
                                        session_count=account.session_count+1)
        self.sessions[key] = session
        self.session_rates[key] = rate, deposit
        return key

    def indexed(self, *, live_only=False):
        items = self.values.live | {(1, k): v.encode() for k, v in self.accounts.items()}
        for key, grant in self.sessions.items():
            author, index = key
            rate, deposit = self.session_rates[key]
            value = V1 + author + u128(rate) + u128(deposit) + grant.encode()
            require(deposit == rate * (32+len(value)), "grant deposit")
            items[3, author+u32(index)] = value
        if not live_only:
            items.update(_facts(self.values.tree))
        records = sorted((state_key(*key), key, value) for key, value in items.items())
        require(all(a[0] != b[0] for a, b in zip(records, records[1:])), "state key collision")
        return records

    def committed_root(self):
        tree = self.values.tree
        for key, typed, value in self.indexed(live_only=True):
            tree = _insert(tree, _row(key, typed, value))
        return _digest(tree)

    def live_leaves(self):
        return {key: value for key, _, value in self.indexed(live_only=True)}

    @property
    def leaves(self):
        return {key: value for key, _, value in self.indexed()}

    @property
    def total(self):
        from .grants import Grant, Return

        deposits = defaultdict(int, {owner: account.auth_deposit + account.pending_deposit
                                     for owner, account in self.accounts.items()})
        require(self.sessions.keys() == self.session_rates.keys(), "session deposit index")
        for owner, index in self.sessions:
            deposits[owner] += self.session_rates[owner, index][1]

        immature, principal = 0, 0
        mining_locked, returns = {}, {}
        return_totals = defaultdict(int)
        for (space, key), value in self.values.live.items():
            if space in (2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 18, 26):
                require(len(value) >= 66, "storage deposit")
                deposits[value[2:34]] += int.from_bytes(value[50:66], "little")
                principal += _native_principal(space, value)
            if space == 17:
                immature += int.from_bytes(value[2:], "little")
            elif space in (27, 28, 29, 30):
                holding = read_safety_leaf(space, key, value)
                principal += holding.unpaid if space == 27 else holding if space == 28 else holding.principal
            elif space == 26:
                grant = Grant.decode(key, value)
                principal += grant.remaining
                mining_locked[key] = grant.locked
            elif space == 21 and (key[8:9] == u8(26) or value[2:3] == u8(1)):
                require(len(key) == 41 and len(value) == 51, "mining return index")
                event = Return(int.from_bytes(key[:8], "little"), value[19:],
                               int.from_bytes(value[3:19], "little"))
                event_id = event.due, event.owner
                require(event.due > 0 and key[8:] == u8(26) + event.subject_key
                        and value == event.encode() and event_id not in returns, "mining return index")
                returns[event_id] = event
                return_totals[event.owner] += event.amount
        require(returns == self.mining_due, "mining return index")
        require(return_totals.keys() <= mining_locked.keys()
                and all(return_totals[owner] == locked for owner, locked in mining_locked.items()),
                "mining return reconciliation")
        require(deposits.keys() <= self.accounts.keys()
                and all(deposit == self.accounts[owner].locked for owner, deposit in deposits.items()),
                "locked deposit reconciliation")
        if self.safety_terms is not None:
            _consistent(self._safety_indices() == (self.safety_due, self.safety_open, self.safety_orders,
                                                   self.safety_roles), "safety index reconciliation")

        return (immature + principal + sum(deposits.values()) + sum(a.balance for a in self.accounts.values())
                + (self.exams.escrow if self.exams else 0))

    def spendable(self, account):
        return self.accounts.get(account, Account(0)).balance

    def debit(self, account, amount):
        require(0 < amount <= self.spendable(account), "insufficient funds")
        self.accounts[account] = replace(self.accounts[account], balance=self.spendable(account) - amount)
        self._safety_touched.add((1, account))

    def mining_grant(self, owner):
        from .grants import Grant

        raw = self.values.get((26, owner))
        return Grant.decode(owner, raw) if raw is not None else None

    def mining_backing(self, owner):
        from .grants import Backing

        return Backing(self.mining_grant(owner), self.accounts.get(owner, Account(0)).epoch)

    def mining_events(self, owner):
        return tuple(self.mining_due[at] for at in sorted(self.mining_due) if at[1] == owner)

    def save_mining_grant(self, owner, grant):
        if grant is None:
            del self.values[26, owner]
        else:
            require(grant.owner == owner)
            self.values[26, owner] = grant.encode()

    def reserve_mining_bond(self, grant, event):
        key = event.due, event.owner
        due = u64(event.due) + u8(26) + event.subject_key
        require(key not in self.mining_due and (21, due) not in self.values)
        self.mining_due[key] = event
        self.values[21, due] = event.encode()
        self.save_mining_grant(event.owner, grant)

    def credit(self, account, amount):
        if not amount:
            return
        prior = self.accounts.get(account, Account(0))
        require(0 < amount and prior.balance+amount < 1 << 128)
        self.accounts[account] = replace(prior, balance=prior.balance+amount)
        self._safety_touched.add((1, account))

    def store(self, space, key, body, *, owner=None, capacity=None):
        """08 §2.2 prepaid D leaf. Updates stay within the original prepaid size."""
        if owner is not None:
            require((space, key) not in self.values, "duplicate object")
            rate = self.deposit_rate()
            deposit = rate*(32+66+(len(body) if capacity is None else capacity))
            self.debit(owner, deposit)
            account = self.accounts[owner]
            self.accounts[owner] = replace(account, locked=account.locked+deposit)
            envelope = (V2 if space == 7 else V1)+owner+u128(rate)+u128(deposit)
        else:
            envelope = self.values[space, key][:66]
            rate = int.from_bytes(envelope[34:50], "little")
            deposit = int.from_bytes(envelope[50:], "little")
        require(rate*(32+66+len(body)) <= deposit and 66+len(body) <= 1 << 20)
        self.values[space, key] = envelope+body

    def resize(self, space, key, body):
        """Space 10 can shrink permanently when its mint authority is cleared."""
        value = self.values[space, key]
        owner = value[2:34]
        rate, prior = int.from_bytes(value[34:50], "little"), int.from_bytes(value[50:66], "little")
        deposit = rate*(98+len(body))
        require(deposit <= prior)
        account = self.accounts[owner]
        self.accounts[owner] = replace(account, locked=account.locked-(prior-deposit))
        self.credit(owner, prior-deposit)
        self.values[space, key] = value[:50]+u128(deposit)+body

    def remove(self, space, key):
        value = self.values.pop((space, key))
        owner, amount = value[2:34], int.from_bytes(value[50:66], "little")
        account = self.accounts[owner]
        require(account.locked >= amount)
        self.accounts[owner] = replace(account, locked=account.locked-amount)
        self.credit(owner, amount)

    def award(self, unlock, account, amount):
        if amount:
            self._award(unlock, {account: amount})

    def _award(self, unlock, amounts):
        scheduled = []
        for account, amount in amounts.items():
            if not amount:
                continue
            subject = u64(unlock) + account
            key = state_key(17, subject)
            due = u64(unlock) + u8(17) + key
            existing = {state_key(*typed): self.values[typed] for typed in ((17, subject), (21, due))
                        if typed in self.values}
            require(self.due.get((unlock, key)) == (account if existing else None), "credit index")
            postings = schedule_credit(existing, unlock, account, amount)
            scheduled.append((account, key, not existing, postings))
        for account, key, new, postings in scheduled:
            for space, subject, value in postings:
                self._safety_write(space, subject, value)
            if new:
                self._safety_role(17, account, 1)
            self.due[unlock, key] = account

    def award_block(self, height, producer, gross, tips, accepted, *, clearing=None, standalone=False, model=None):
        """Settle checked author shares and the producer's payment after transactions."""
        require(0 < height < 2**64 and (accepted or gross == 0))
        if self.safety_terms is not None:
            require(not standalone or (len(accepted) == 1 and gross == 0 and clearing is not None),
                    "standalone repair awards")
            producer_pay, d, shares = rewards.split(gross, tips, (row[2] for row in accepted if row[2]),
                                                    self.safety_terms)
            shares = iter(shares)
            payout = [next(shares) if row[2] else 0 for row in accepted]
            after = self.copy()
            after.land(height, accepted, (producer_pay, d, payout), clearing, producer=producer, model=model)
            after.fund(height, d)
            self.__dict__.update(after.__dict__)
            return self.safety_terms.block_pay + gross, payout
        require(clearing is None and not standalone, "clearing profile")
        self._single_unlock_terms(bool(accepted))
        producer_pay, author_pool, mint = rewards.block_awards(gross, tips)
        payout = rewards.apportion(author_pool, [row[2] for row in accepted]) if accepted else None
        amounts = {producer: producer_pay}
        if payout is not None:
            for (_, author, _, _), amount in zip(accepted, payout["pay"], strict=True):
                amounts[author] = amounts.get(author, 0) + amount
        self._award(height + self.parameter(7, "Maturity"), amounts)
        return mint, payout

    def _single_unlock_terms(self, paying):
        """Settlement outside the founding money terms pays every award at one unlock height.

        07 AuthorVesting and the money rows exist only in the founding table,
        which pays authors only through its lots."""
        from .parameters import FOUNDING_TERMS, VESTING_FLAG, defaults

        settings = self.settings if self.settings is not None else defaults()
        if VESTING_FLAG in settings:
            require(FOUNDING_TERMS <= settings.keys(), "partial founding money rows")
            require(not paying, "founding money terms")

    def begin(self, h, trial, base=None):
        from . import upgrade

        burned = self.process_due(h).burned
        if self.exams:
            burned += self.exams.begin(h, trial, base)
        upgrade.start(self, h)
        return burned

    def process_due(self, h):
        ordinary = (self.proposal_due, self.due, self.dispute_due, self.mining_due)
        first = min(min(events, default=(h + 1,))[0] for events in ordinary)
        first = min(first, min(self.safety_due, default=h + 1))
        require(first >= h, "overdue event")
        if first > h:
            return Delta((), 0, (), ((),) * len(DELTA_INDICES))
        after = self.copy()
        burned = after._consume_due(h)
        return self._apply_safety(after, burned)

    def _consume_due(self, h):
        from . import upgrade
        from .grants import close_grant, mature_return

        burned = upgrade.due(self, h)
        for height, subject in sorted(self.due):
            if height > h:
                break
            require(height == h, "overdue event")
            account = self.due.pop((height, subject))
            credit = u64(height) + account
            due = u64(height) + u8(17) + subject
            require(state_key(17, credit) == subject)
            amount = _credit_amount(self.values.get((17, credit)), self.values.get((21, due)), account)
            self._safety_write(17, credit, None)
            self._safety_write(21, due, None)
            self._safety_role(17, account, -1)
            self.credit(account, amount)
        for height, subject in sorted(self.dispute_due):
            if height > h:
                break
            did = self.dispute_due.pop((height, subject))
            require(height == h and state_key(20, did) == subject)
            require(self.values.pop((21, u64(h)+u8(20)+subject)) == V1+u8(2)+u128(0)+Z)
            require(self.values.pop((20, did))[2:10] == u64(h-17))
            self._safety_touched.update(((20, did), (21, u64(h)+u8(20)+subject)))
        returns = [event for (height, _), event in self.mining_due.items() if height <= h]
        for event in sorted(returns, key=lambda event: (event.due, event.subject_key)):
            require(event.due == h, "overdue mining return")
            owner = event.owner
            due = u64(h) + u8(26) + event.subject_key
            require(self.values[21, due] == event.encode(), "mining due event")
            grant, _ = mature_return(self.mining_grant(owner), self.mining_events(owner), event, h)
            self._safety_write(21, due, None)
            del self.mining_due[h, owner]
            if self.safety_terms is not None and grant.revoked and not grant.locked:
                # 16 Money: the last return of a revoked grant closes it to its owner.
                self.accounts[owner], grant = close_grant(grant, grant.id, self.accounts[owner], ())
                self._safety_touched.add((1, owner))
            self.save_mining_grant(owner, grant)
            self._safety_touched.add((26, owner))
        return burned + self._consume_safety_due(h)

    def blockers(self, h=0):
        pending = {seal.sender for seal in self.exams.pending.values()} if self.exams else set()
        pending.update(v[2:34] for (space, _), v in self.values.live.items() if space == 15)
        from .payments import blockers
        pending.update(blockers(self, h))
        pending.update(owner for owner, account in self.accounts.items()
                       if account.locked > account.auth_deposit or account.pending)
        pending.update(tag[48:80] for bounty in self.bounties.values() for tag, _ in bounty.reservation.tags)
        pending.update(t.provider for t in self.tabs.values() if h < t.expiry+144)
        return pending | {account for _, account in self.safety_roles} | {author for author, _ in self.sessions}

    def post(self, height, model, accepted=(), *, clearing=None):
        for space, subject, value in facts(height, model, accepted, clearing=clearing):
            require((space, subject) not in self.values, "duplicate fact")
            self._safety_write(space, subject, value)

    def _safety_value(self, typed):
        if typed[0] == 1:
            account = self.accounts.get(typed[1])
            return account.encode() if account is not None else None
        return self.values.get(typed)

    def _safety_write(self, space, subject, raw):
        typed = space, subject
        if raw is None:
            del self.values[typed]
        else:
            self.values[typed] = raw
        self._safety_touched.add(typed)

    def _safety_role(self, space, account, change):
        key = space, account
        count = self.safety_roles[key] + change
        _consistent(count >= 0, "missing account role")
        if count:
            self.safety_roles[key] = count
        else:
            self.safety_roles.pop(key, None)

    def roles(self, account):
        return {space: self.safety_roles[space, account] for space in SAFETY_ROLES}

    def _read_safety(self, space, subject):
        value = self.values.get((space, subject))
        if value is not None:
            try:
                return read_safety_leaf(space, subject, value)
            except ValueError as exc:
                raise SafetyStateError("invalid safety leaf") from exc

    def _delta(self, after, burned):
        def changes(old, new):
            return tuple((key, old.get(key), new.get(key)) for key in sorted(old.keys() | new.keys())
                         if old.get(key) != new.get(key))

        entries = []
        seen = {}
        for typed in after._safety_touched:
            old, new = self._safety_value(typed), after._safety_value(typed)
            key = state_key(*typed)
            _consistent(key not in seen or seen[key] == typed, "state key collision")
            seen[key] = typed
            if old != new:
                entries.append((key, old, new, typed))
        entries.sort()
        writes = tuple((key, old, new) for key, old, new, _ in entries)
        subjects = tuple(typed for _, _, _, typed in entries)
        accounts = tuple((subject, self.accounts.get(subject), after.accounts.get(subject))
                         for space, subject in subjects if space == 1)
        indices = tuple(changes(getattr(self, name), getattr(after, name)) for name in DELTA_INDICES)
        facts = None
        if self.values.tree is not after.values.tree:
            facts = (self.values.tree, self.values.count), (after.values.tree, after.values.count)
        return Delta(writes, burned, changes(self.safety_roles, after.safety_roles), indices, subjects, accounts, facts)

    def _apply_safety(self, after, burned=0):
        delta = self._delta(after, burned)
        self.__dict__.update(after.__dict__)
        self._safety_touched.clear()
        return delta

    def undo_safety(self, delta):
        """Reverse a settled money operation on its journal copy."""
        after = self.copy()

        def restore(mapping, changes):
            for key, old, new in changes:
                _consistent(mapping.get(key) == new, "safety undo state")
                if old is None:
                    del mapping[key]
                else:
                    mapping[key] = old

        if delta.facts is not None:
            prior, (tree, count) = delta.facts
            _consistent(after.values.count == count and _digest(after.values.tree) == _digest(tree), "safety undo facts")
            after.values.tree, after.values.count = prior
        restore(after.values, ((typed, old, new) for typed, (_, old, new) in
                               zip(delta.subjects, delta.writes, strict=True)
                               if typed[0] != 1 and typed[0] not in PERMANENT))
        restore(after.accounts, delta.accounts)
        restore(after.safety_roles, delta.roles)
        for name, changes in zip(DELTA_INDICES, delta.indices, strict=True):
            restore(getattr(after, name), changes)
        after.safety_due = {h: events.copy() for h, events in after.safety_due.items()}
        self.__dict__.update(after.__dict__)

    @staticmethod
    def _holding_event(space, subject, holding):
        if space == 27:
            due, amount = holding.schedule()[0]
            recipient = holding.author
        else:
            due, amount = holding.due, holding.principal
            recipient = holding.reporter if space == 30 else holding.author
        key = state_key(space, subject)
        raw = V1 + u8(SAFETY_EVENTS[space]) + u128(amount) + recipient
        return due, (space, key), u64(due) + u8(space) + key, raw

    def _holding(self, space, subject, holding, *, remove=False):
        due, slot, event, raw = self._holding_event(space, subject, holding)
        typed = space, subject
        entries = self.safety_due.get(due, {})
        recipient = raw[19:]
        if remove:
            _consistent(entries.get(slot) == subject and self.values.get((21, event)) == raw
                        and self.values.get(typed) == holding.encode(), "missing or stale safety due event")
            self._safety_write(21, event, None)
            self._safety_write(*typed, None)
            del entries[slot]
            if not entries:
                del self.safety_due[due]
            self._safety_role(space, recipient, -1)
        else:
            _consistent(slot not in entries and (21, event) not in self.values and typed not in self.values,
                        "duplicate safety holding or event")
            self._safety_write(*typed, holding.encode())
            self._safety_write(21, event, raw)
            self.safety_due.setdefault(due, {})[slot] = subject
            self._safety_role(space, recipient, 1)

    def check_pledge(self, commit, author, b, principal):
        pledge = self._read_safety(29, commit)
        _consistent(pledge == Pledge(author, b, principal, False), "missing enrolled pledge")
        due, slot, event, raw = self._holding_event(29, commit, pledge)
        _consistent(self.safety_due.get(due, {}).get(slot) == commit and self.values.get((21, event)) == raw,
                    "missing enrolled pledge event")
        return pledge

    def _hold_pledge(self, commit, author, b, principal):
        require(self.safety_terms is not None and principal == self.safety_terms.author_pledge
                and 0 < b <= MAX_U64-max(rewards.VESTING_END, self.safety_terms.maturity), "pledge terms")
        self.debit(author, principal)
        self._holding(29, commit, Pledge(author, b, principal, False))

    def _create_lot(self, commit, kind, author, height, origin, amount):
        schedule = rewards.parts(amount, origin)
        if amount:
            next_index = next(i for i, (_, part) in enumerate(schedule) if part)
            self._holding(27, commit + u8(kind), Lot(author, height, origin, amount, amount, next_index))

    def _consume_safety_due(self, h):
        burned = 0
        for (space, key), subject in sorted(self.safety_due.get(h, {}).items()):
            holding = self._read_safety(space, subject)
            _consistent(holding is not None and state_key(space, subject) == key, "missing due holding")
            due, _, _, raw = self._holding_event(space, subject, holding)
            _consistent(due == h, "wrong safety due date")
            self._holding(space, subject, holding, remove=True)
            recipient = raw[19:]
            if space == 27:
                paid = holding.schedule()[0][1]
                self.credit(recipient, paid)
                if holding.unpaid > paid:
                    rest = holding.schedule()[1:]
                    next_index = holding.next + 1 + next(i for i, (_, part) in enumerate(rest) if part)
                    self._holding(space, subject, replace(holding, unpaid=holding.unpaid-paid, next=next_index))
            elif space == 29:
                self.credit(recipient, holding.principal)
            else:
                self._remove_open(subject, holding)
                if self._read_safety(31, holding.target.commit) is None:
                    burned += holding.principal
                else:
                    self.credit(recipient, holding.principal)
        return burned

    def _remove_open(self, id, reservation):
        key = reservation.reporter, reservation.target.commit
        _consistent(self.safety_open.get(key) == id, "reservation reverse index")
        del self.safety_open[key]

    def _reserve(self, id, reporter, target, hidden, c):
        require(0 < target.height < c <= MAX_U64-33, "reservation height")
        require(len(id) == len(reporter) == len(hidden) == 32, "reservation identity")
        key = reporter, target.commit
        previous = self.safety_open.get(key)
        if previous is not None:
            held = self._read_safety(30, previous)
            _consistent(held is not None and (held.reporter, held.target.commit) == key, "reservation reverse index")
            raise ValueError("open reservation")
        terms = self.safety_terms
        require(terms is not None, "safety terms")
        self.debit(reporter, terms.reporter_principal)
        self._holding(30, id, Reservation(reporter, target, hidden, c, terms.reporter_principal))
        self.safety_open[key] = id

    def reserve(self, id, reporter, target, hidden, c):
        after = self.copy()
        after._reserve(id, reporter, target, hidden, c)
        return self._apply_safety(after)

    def land(self, h, accepted, split, clearing=None, *, producer=None, model=None):
        after = self.copy()
        terms = after.safety_terms
        producer_pay, _, shares = split
        require(terms is not None and h + terms.maturity <= MAX_U64, "landing headroom")
        require(all(row[2] > 0 for row in accepted) or (len(accepted) == 1 and clearing is not None
                                                       and all(share == 0 for share in shares)), "standalone repair")
        cleared = clearing.commit if clearing else None
        postings = facts(h, model, accepted, clearing=cleared) if model is not None else _edit_facts(h, accepted, cleared)
        require(len({row[0] for row in accepted}) == len(accepted), "duplicate accepted edit")
        for space, key, value in postings:
            prior = after.values.get((space, key))
            _consistent(prior is None or prior == value, "landing fact mismatch")
            if prior is None:
                after._safety_write(space, key, value)
        for (commit, author, _, _), share in zip(accepted, shares, strict=True):
            pledge = after.check_pledge(commit, author, h, terms.author_pledge)
            after._holding(29, commit, pledge, remove=True)
            after._holding(29, commit, replace(pledge, landed=True))
            after._create_lot(commit, 0, author, h, h, share)
        if producer is not None:
            after.award(h + terms.maturity, producer, producer_pay)
        if clearing is not None:
            after._post_clearing(h, clearing, accepted)
        return self._apply_safety(after)

    def _post_clearing(self, h, clearing, accepted):
        require(clearing.height == h and clearing.funded is None
                and any(row[:2] == (clearing.commit, clearing.author) for row in accepted),
                "clearing edit")
        _consistent((37, clearing.commit) not in self.values, "duplicate clearing")
        count, _, episode = self._read_safety(35, Z) or (0, 0, None)
        _consistent((count, episode) == (clearing.count, clearing.episode), "clearing episode")
        self._safety_write(35, Z, V1 + u64(count) + u64(count) + option(None))
        self._safety_write(37, clearing.commit, clearing.encode())
        self._append_order(Order(1, clearing.commit, clearing.author, self.safety_terms.repair_payment))

    def _append_order(self, order):
        head, tail = self._read_safety(38, Z) or (0, 0)
        require(tail < 2**128-1 and order.amount > 0, "queue headroom")
        key = order.kind, order.commit
        _consistent(key not in self.safety_orders and (39, u128(tail)) not in self.values, "duplicate safety order")
        self._safety_write(39, u128(tail), order.encode())
        self._safety_write(38, Z, V1 + u128(head) + u128(tail+1))
        self.safety_orders[key] = tail
        self._safety_role(39, order.recipient, 1)

    def _drop_order(self, sequence, order):
        key = order.kind, order.commit
        _consistent(self.safety_orders.get(key) == sequence, "queue reverse index")
        del self.safety_orders[key]
        self._safety_role(39, order.recipient, -1)

    def _fund(self, h, d):
        terms = self.safety_terms
        require(terms is not None and 0 < h <= MAX_U64 and d >= 0, "funding terms")
        head, tail = self._read_safety(38, Z) or (0, 0)
        initial_head = head
        balance = old = self._read_safety(28, Z) or 0
        for _ in range(2):
            if head == tail:
                break
            key = u128(head)
            order = self._read_safety(39, key)
            _consistent(order is not None, "missing queue head")
            if not order.canceled:
                if order.amount > balance:
                    break
                balance -= order.amount
                self._drop_order(head, order)
                if order.kind == 0:
                    self.award(h + terms.maturity, order.recipient, order.amount)
                else:
                    record = self._read_safety(37, order.commit)
                    _consistent(record is not None and record[-2:] == (order.recipient, None)
                                and record[1] <= h and order.amount == terms.repair_payment
                                and (31, order.commit) not in self.values, "repair order")
                    clearing = Clearing(order.commit, *record)
                    self._create_lot(order.commit, 1, order.recipient, clearing.height, h, order.amount)
                    self._safety_write(37, order.commit, replace(clearing, funded=h).encode())
            self._safety_write(39, key, None)
            head += 1
        if head != initial_head:
            self._safety_write(38, Z, V1 + u128(head) + u128(tail))
        balance += d
        if balance != old:
            self._safety_write(28, Z, V1 + u128(balance) if balance else None)

    def fund(self, h, d):
        after = self.copy()
        after._fund(h, d)
        return self._apply_safety(after)

    def _seize_lot(self, commit, kind, author, H, origin, amount, f):
        subject = commit + u8(kind)
        lot = self._read_safety(27, subject)
        if amount:
            parts = rewards.parts(amount, origin)
            unpaid = [(i, n) for i, (height, n) in enumerate(parts) if height > f and n]
        else:
            unpaid = []
        if not unpaid:
            _consistent(lot is None, "unexpected unpaid lot")
            return 0
        expected = Lot(author, H, origin, amount, sum(n for _, n in unpaid), unpaid[0][0])
        _consistent(lot == expected, "unpaid lot disagrees with landing and due history")
        self._holding(27, subject, lot, remove=True)
        return lot.unpaid

    def _collect(self, reservation, filing, f, pair):
        terms = self.safety_terms
        target = reservation.target
        commit, H, reporter = target.commit, target.height, reservation.reporter
        _consistent((31, commit) not in self.values and pair.target == target, "collection identity")
        author = pair.author
        unpaid = self._seize_lot(commit, 0, author, H, H, pair.award, f)
        clearing = self._read_safety(37, commit)
        if clearing is not None:
            _consistent((clearing[1], clearing[2], clearing[3], clearing[-2])
                        == (H, target.before, target.after, author), "clearing identity")
        funded = clearing[-1] if clearing is not None else None
        unpaid += self._seize_lot(commit, 1, author, H, funded,
                                  terms.repair_payment if funded is not None else 0, f)
        principal = 0
        pledge = self._read_safety(29, commit)
        if f <= H + rewards.REVIEW_BLOCKS:
            _consistent(pledge == Pledge(author, H, terms.author_pledge, True), "missing landed pledge")
            principal = pledge.principal
            self._holding(29, commit, pledge, remove=True)
        else:
            subject = state_key(29, commit)
            event = u64(H + rewards.REVIEW_BLOCKS + 1) + u8(29) + subject
            _consistent(pledge is None and (21, event) not in self.values, "unreturned pledge")
        pending = self.safety_orders.get((1, commit))
        if pending is not None:
            key = u128(pending)
            order = self._read_safety(39, key)
            _consistent(order == Order(1, commit, author, terms.repair_payment)
                        and clearing is not None and funded is None, "pending repair order")
            self._drop_order(pending, order)
            self._safety_write(39, key, replace(order, canceled=True).encode())
        else:
            _consistent(clearing is None or funded is not None, "missing repair order")
        seized = unpaid + principal
        direct = rewards.bp(unpaid, terms.finder_bps) + rewards.bp(principal, terms.finder_bps)
        burn = seized - direct
        topup = max(0, terms.finder_minimum - direct)
        self._safety_write(31, commit, V1 + u64(H) + target.block + filing + u64(f) + reporter
                           + b"".join(map(u128, (seized, direct, burn, topup))))
        if direct:
            self.award(f + terms.maturity, reporter, direct)
        if topup:
            self._append_order(Order(0, commit, reporter, topup))
        return burn

    def _resolve(self, plan, filing, f, outcome, unsafe=None):
        reservation = self._read_safety(30, plan.id)
        _consistent(reservation == plan.reservation and reservation.target == plan.pair.target, "opening identity")
        self._holding(30, plan.id, reservation, remove=True)
        self._remove_open(plan.id, reservation)
        if outcome == 0:
            return reservation.principal
        test = plan.test
        association = reservation.target.commit + test
        previous = self._read_safety(36, association)
        histories = plan.proof.before, plan.proof.after
        self.credit(reservation.reporter, reservation.principal)
        if outcome == 3:
            _consistent(previous is not None and previous[-2:] == histories, "duplicate history")
            return 0
        _consistent(previous is None, "duplicate association")
        if unsafe is not None:
            self._append_test(test, plan.proof.encode(), filing, f, unsafe)
        self._safety_write(36, association, V1 + u64(f) + filing + reservation.reporter
                           + u64(reservation.target.height)
                           + b"".join(seq(map(u32, ids), 64) for ids in histories))
        commit = reservation.target.commit
        _consistent(outcome == (2 if (31, commit) in self.values else 1), "collection sequence")
        return self._collect(reservation, filing, f, plan.pair) if outcome == 1 else 0

    def _append_test(self, test, proof, filing, f, unsafe):
        """coverage.append: a novel test at ordinal N in 32 and 33, then N+1 in 35. A live unsafe
        baseline opens behavior at f when none is open; while open cleared_through is kept; a
        clean test with nothing open advances cleared_through to N+1."""
        _consistent((33, test) not in self.values, "duplicate roster test")
        count, cleared, opened = self._read_safety(35, Z) or (0, 0, None)
        ordinal = u64(count)
        _consistent((32, ordinal) not in self.values, "duplicate roster ordinal")
        self._safety_write(32, ordinal, V1 + test + blob(proof, 2560) + filing + u64(f) + u8(unsafe))
        self._safety_write(33, test, V1 + ordinal)
        if unsafe and opened is None:
            opened = f
        if opened is None:
            cleared = count + 1
        self._safety_write(35, Z, V1 + u64(count+1) + u64(cleared)
                           + option(None if opened is None else u64(opened)))
        return count

    def resolve(self, reservation, filing, f, verdict):
        from .transactions import VerifiedVerdict

        require(type(verdict) is VerifiedVerdict and verdict.matches(reservation, filing, f),
                "verified opening required")
        after = self.copy()
        burned = after._resolve(verdict.plan, filing, f, verdict.outcome, verdict.unsafe_on_arrival)
        return self._apply_safety(after, burned)

    def rebuild_safety_indices(self):
        """Recover role and reverse indices from typed leaves on a checked branch."""
        self.safety_due, self.safety_open, self.safety_orders, self.safety_roles = self._safety_indices()
        rebuilt = {}
        for space, subject in self.values.live:
            if space == 17:
                unlock, recipient = int.from_bytes(subject[:8], "little"), subject[8:]
                key = state_key(space, subject)
                raw = self.values[space, subject]
                _consistent(len(raw) == 18 and self.values.get((21, subject[:8] + u8(space) + key))
                            == V1 + u8(0) + raw[2:] + recipient, "credit mirror")
                rebuilt[unlock, key] = recipient
        self.due = rebuilt

    def _safety_indices(self):
        due, open_reservations, live_orders, roles = {}, {}, {}, Counter()
        events, scheduled, queue = {}, {}, set()
        for (space, subject), raw in self.values.live.items():
            if space in SAFETY_EVENTS:
                holding = self._read_safety(space, subject)
                h, slot, event, expected = self._holding_event(space, subject, holding)
                _consistent(event not in scheduled, "duplicate due identity")
                scheduled[event] = expected
                due.setdefault(h, {})[slot] = subject
                roles[space, expected[19:]] += 1
                if space == 30:
                    key = holding.reporter, holding.target.commit
                    _consistent(key not in open_reservations, "duplicate open reservation")
                    open_reservations[key] = subject
            elif space == 21 and (subject[8:9] in (u8(27), u8(29), u8(30)) or raw[2:3] in (u8(5), u8(6), u8(7))):
                events[subject] = raw
            elif space == 17:
                roles[17, subject[8:]] += 1
            elif space == 39:
                sequence = int.from_bytes(subject, "little")
                queue.add(sequence)
                order = self._read_safety(space, subject)
                if not order.canceled:
                    key = order.kind, order.commit
                    _consistent(key not in live_orders, "duplicate live order")
                    live_orders[key] = sequence
                    roles[39, order.recipient] += 1
        head, tail = self._read_safety(38, Z) or (0, 0)
        _consistent(len(queue) == tail-head and (not queue or min(queue) == head and max(queue) == tail-1),
                    "queue interval")
        _consistent(events == scheduled, "safety due reconciliation")
        return due, open_reservations, live_orders, roles


def due(j, h):
    return j.process_due(h)


def enroll(j, start, h, b, signed, *, preflight, bounty=None, live=()):
    from .admission import RegistrationState, enroll as register, read_registration_records

    require(start.trial.b == b and start.trial.a <= h <= start.trial.c, "registration visit")
    contexts = {start.trial.a: start}
    encoded = Reader(signed.encode(MAX_U64))
    records = read_registration_records(encoded, 1, contexts, h)
    encoded.finish()
    result = register(h, records, contexts, RegistrationState.from_ledger(j, live),
                      preflight=preflight, bounty=bounty)
    return result.registered[0] if result.registered else None


def reserve(j, id, reporter, target, hidden, c):
    return j.reserve(id, reporter, target, hidden, c)


def resolve(j, reservation, filing, f, verdict):
    return j.resolve(reservation, filing, f, verdict)


def land(j, h, accepted, split, clearing=None, *, producer=None, model=None):
    return j.land(h, accepted, split, clearing, producer=producer, model=model)


def fund(j, h, d):
    return j.fund(h, d)


def roles(view, account):
    return view.roles(account)
