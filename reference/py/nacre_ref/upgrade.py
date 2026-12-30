"""10 boundary vectors on authenticated inputs. Capacity, activation and signaling on staged inputs."""
from dataclasses import dataclass, replace

from .consensus import BUDGET, Pending, fork_digest
from .nbe import H, Reader, V1, Z, option, require, seq, u8, u32, u64, u128
from .parameters import HISTORICAL_WORK_FIELDS, WORK_FIELDS, inventory

POSITION = 1 << 30
CLOSURE_SETTINGS = inventory()
STAGE_LIMITS = tuple(CLOSURE_SETTINGS[10, name][0] for name in ("StageBytes", "StageObjects", "StageParts"))
CLOSURE = {16, 17, *range(24, 31), *range(32, 39), *range(41, 48)}
PART_BYTES = 1048576


def staged_parts(length):
    return (length + PART_BYTES - 1) // PART_BYTES


def staged_usage(inventory):
    sizes = inventory.values()
    return sum(sizes), len(sizes), sum(map(staged_parts, sizes))


@dataclass(frozen=True)
class Caps:
    work: int = BUDGET
    positions: int = 4096
    raw: int = 1 << 32
    rate: tuple = (1, 10**12)
    target: tuple = (4295, 2**63 - 1)
    payload: int = 1 << 26
    text: int = 4096

    def admits(self, rate, target):
        return self.rate[0] <= rate <= self.rate[1] and self.target[0] <= target <= self.target[1]

    def fits(self, work, positions, raw):
        return 0 <= work <= self.work and 0 <= positions <= self.positions and 0 <= raw <= self.raw


def migration(old, new, layouts, positions, raw, *, actual_pair=None, historical_jobs=()):
    """Each layout supplies (worst panel, shortest field bytes). None uses posting reserve."""
    from .capacity import keep

    pair = sum(w for w, _ in layouts) if actual_pair is None else actual_pair
    work = pair + positions * POSITION
    reserve = max(historical_jobs, default=0)
    for (worst, shortest), ceilings in zip(layouts, ((old,), (old, new)), strict=True):
        if not all(c.payload >= 76 and c.text >= 4
                   and c.fits(work + keep(worst, reserve), positions + 1, raw + 2 * shortest)
                   for c in ceilings):
            return None  # Ineligible before any comparison.
    return work, positions, raw


class Stage:
    """One work block, including reverted staging attempts. Caller supplies predecessor-typed, authenticated edges in traversal order."""
    def __init__(self, caps=STAGE_LIMITS):
        self.caps = caps
        self.attempted = {}
        self.totals = [0, 0, 0]

    def _add(self, entries, totals, key, length, error, overflow=None):
        if key in entries:
            require(entries[key] == length, "ambiguous length")
            return
        grown = [totals[0] + length, totals[1] + 1, totals[2] + staged_parts(length)]
        if not all(n <= cap for n, cap in zip(grown, self.caps)):
            if overflow is not None:
                raise overflow(error)
            require(False, error)
        totals[:] = grown
        entries[key] = length

    def charge(self, key, length):
        """Charge one attempted object against the block caps (also used by proposal staging)."""
        self._add(self.attempted, self.totals, key, length, "block cap", StageOverflow)

    def fits(self, inventory):
        return all(n <= cap for n, cap in zip(staged_usage(inventory), self.caps, strict=True))

    def visit(self, entries, live, active=()):
        """Return a tentative live union. On rollback discard this return value alone."""
        current, totals = {}, [0, 0, 0]
        for kind, digest, length, version in entries:
            require(kind in CLOSURE and len(digest) == 32, "predecessor kind")
            if length is None:
                raise Pending("missing-data")
            key = kind, digest
            require(length > 0 and self.attempted.get(key, length) == length)
            require(live.get(key, length) == length and
                    (not hasattr(active, "get") or active.get(key, length) == length), "ambiguous length")
            self._add(current, totals, key, length, "proposal cap")
            self._add(self.attempted, self.totals, key, length, "block cap", StageOverflow)
            expected = None if kind in (35, 43, 44, 46, 47) else 2 if 27 <= kind <= 30 or kind == 33 else 1
            require(version in (1, 2) if kind == 17 else version == expected, "predecessor version")
        union = {k: v for k, v in (live | current).items() if k not in active}
        require(self.fits(union), "live cap")
        return union


def signal_mask(at_anchor, at_height):
    require(all(0 <= bit < 32 for bit in (*at_anchor, *at_height)))
    return sum(1 << bit for bit, proposal in at_height.items() if at_anchor.get(bit) == proposal)


def tally(started, totals, votes, mask):
    """Started at h gets each G in its denominator, even on a fresh zero mask."""
    updated = totals.copy()
    for signals, gain in votes:
        require(0 < gain < 2**64 and 0 <= signals < 2**32 and not signals & ~mask, "signals")
        for bit, proposal in started.items():
            n, d = updated.get(proposal, (0, 0))
            require(0 <= n <= d and d + gain < 2**128)
            updated[proposal] = (n + (gain if signals & (1 << bit) else 0), d + gain)
    return updated


def threshold(votes):
    n, d = votes
    require(0 <= n <= d < 2**128)
    return d > 0 and n >= d - d // 10


def compatible_work(old, new):
    fields = WORK_FIELDS if (6, "WorkMemory") in old else HISTORICAL_WORK_FIELDS
    return all((6, key) in new and old[6, key] == new[6, key] for key in fields)


def check_founding_successor(prior, new):
    from . import parameters

    immutable = parameters.FOUNDING_TERMS | parameters.ENABLEMENT_ROWS | {
        (6, "Finality"), (6, "SampleNumerator"), (6, "SampleDenominator"), (6, "SampleMin"),
        (7, "BlockPay"), (7, "Maturity"), (7, "ProducerDivisor"), (14, "dispute_window"),
    }
    require(prior.keys() == new.keys() and compatible_work(prior, new)
            and all(prior[key] == new[key] for key in immutable), "immutable founding terms")
    require(filing_fits(new, 196608, min(prior[8, "TxUnits"][0], prior[7, "FeeLimit"][0]), large=True)
            and new[8, "LedgerProofBytes"][0] >= prior[8, "LedgerProofBytes"][0], "historical filing capacity")


def check_founding_migration(parent, candidate, settings, caps, positions, raw, work, *, baseline=None):
    from . import capacity
    from .network import capacity_rules
    from .replay import prices, shortest_field

    baseline = parent.model if baseline is None else baseline
    rules, next_rules = parent.controller.rules, capacity_rules(settings)
    budget = prices(parent).block
    one = capacity.edit_limits(capacity.Capacity(), rules)
    maxima = capacity.Maxima(parent.maxima.service.price, parent.maxima.behavior.price)
    outcomes = []
    for model, terms, ceiling in ((baseline, rules, budget), (candidate, rules, budget),
                                  (candidate, next_rules, min(prices(parent, rules=next_rules).block, caps.work))):
        layout = capacity.layout_work(model.profile)
        price = capacity.PanelPrice.of(layout, founding=True)
        reaches = capacity.edit_limits(parent.controller.capacity, terms)
        shortest = shortest_field(model.profile)
        require(positions + 1 <= reaches.positions and raw + 2*shortest <= reaches.raw
                and capacity.forward_intake(capacity.edit_limits(capacity.Capacity(), terms), shortest,
                                            text_bytes=caps.text), "migration forward representation")
        outcomes.append((price, maxima.reached(price, layout.service(32767)), ceiling))
    require(positions <= caps.positions and raw <= caps.raw and caps.payload >= 76, "migration caps")
    capacity.migration_coverage_budget(work, parent.book.parameter(6, "UnbondedBudget"),
                                      positions, one.positions, raw, one.raw, outcomes)


@dataclass(frozen=True)
class FoundingProposal:
    proposal_id: bytes
    predecessor: bytes
    predecessor_pool: bytes
    successor: bytes
    parameters: bytes
    settings: object
    data: object
    catalog: object
    caps: Caps
    candidate: object
    admission: object
    unsupported: tuple = ()
    unsupported_for_replay: tuple = ()

    @property
    def column(self):
        from .network import BlockColumn

        return BlockColumn.from_rules(self.settings, self.successor, self.parameters, self.catalog)

    @property
    def stage_usage(self):
        return staged_usage({key: len(raw) for key, raw in self.data.items()})

    def available(self, proposal, predecessor, pool):
        from .staging import authenticated

        require((proposal, predecessor, pool) == (self.proposal_id, self.predecessor, self.predecessor_pool),
                "founding proposal binding")
        if not all(authenticated(key, raw) for key, raw in self.data.items()):
            raise Pending("missing staged founding object")

    def missing_generators(self):
        return ()

    def require_supported_families(self):
        require(self.catalog.policy == 2, "founding catalog policy")

    def preflight(self, parent, snapshot, h, *, measured=None, baseline=None):
        from . import bounties, capacity, market
        from .history import RosterStatus
        from .model import TOKENIZER
        from .network import capacity_rules
        from .nbe import MAX_U64
        from .replay import coverage_key, coverage_range, growing_prefix_check, prices
        from .scorer import scorer_definition
        from .staging import changes

        check_founding_successor(snapshot.settings, self.settings)
        new_start = h + self.settings[6, "TrialBlocks"][0]
        require(new_start + max(28315, self.settings[7, "Maturity"][0]) <= MAX_U64, "successor deadline")
        require(self.caps.admits(parent.base, parent.target), "successor bounds")
        if self.catalog.id != snapshot.exams.base.id:
            snapshot.exams.check_base(self.catalog)
        market.check_historical_service(parent, snapshot, h, parent.maxima.service.price,
                                        settings=self.settings, upgrade_check=True)
        if any(row.gains is None and row.terms.reveal_by >= h for row in snapshot.bounties.values()):
            require(bounties.reveal_fits(self.settings), "historical bounty filing capacity")
        for seal in snapshot.exams.pending.values():
            end = seal.deadline or (seal.trial.b if seal.trial else 0)
            require(0 < end and end + seal.maturity <= MAX_U64, "origin seal deadline")
        baseline = parent.model if baseline is None else baseline
        effective = parent.controller.capacity
        next_rules = capacity_rules(self.settings)
        successor = prices(parent, rules=next_rules)
        growing_prefix_check(parent, effective, successor, None, rules=next_rules)(baseline.profile)
        if self.candidate is None:
            return 0, 0
        require(self.candidate.profile.definition_key == baseline.profile.definition_key, "migration interpreter")
        key = coverage_key(self.candidate.id, H("tokenizer", TOKENIZER), H("scorer", scorer_definition(baseline.profile)))
        count = RosterStatus.read(snapshot.values).count
        tail = coverage_range(snapshot.values, count, key)
        positions, raw = changes(baseline, self.candidate)
        quotes = tuple(capacity.PanelPrice.of(capacity.layout_work(model.profile), founding=True)
                       for model in (baseline, self.candidate))
        panels = measured() if callable(measured) else measured
        if panels is None:
            panels = tuple(price.panel for price in quotes)
            tests = capacity.TEST_RESERVE
        else:
            tests = len(tail)
        _, work = capacity.work_charge(panels, positions, (quotes[-1].tests(tests),))
        check_founding_migration(parent, self.candidate, self.settings, self.caps, positions, raw, work, baseline=baseline)
        return positions, raw


def validate_founding(postings, book, parent, proposal, rules):
    from types import MappingProxyType
    from . import parameters
    from .catalog import SafetyCatalog
    from .model import Model, PINS
    from .network import FOUNDING_FORMAT_VERSIONS
    from .nbe import MAX_U128
    from .staging import (_candidate_inventory, _edges, _object, _posting_active, _roots)

    active = _posting_active(postings, book)
    data = {}

    def visit(key):
        if key not in data:
            raw = _object(postings.objects, active, key)
            require(raw, "empty staged object")
            postings.stage.charge(key, len(raw))
            data[key] = raw
        return data[key]

    prior = _object(postings.objects, active, (41, rules))
    roots = _roots(proposal, rules, prior, visit, postings.network, book.exams.base)
    require(roots.versions == FOUNDING_FORMAT_VERSIONS and 73 not in roots.direct, "founding proposal selectors")
    direct = roots.direct
    settings = parameters.decode(visit((32, direct[32])), founding=True)
    check_founding_successor(book.settings, settings)
    catalog = book.exams.base
    if (catalog.id, catalog.suites) != (direct[30], direct[29]):
        catalog = SafetyCatalog.load(direct[30], direct[29], visit, catalog.decode)
    else:
        require(visit((30, direct[30])) == catalog.wire and visit((29, direct[29])) == catalog.suites_wire,
                "staged pool roles")
    baseline = postings.baseline if postings.baseline is not None else parent.model
    frontier = [(key, digest) for key, digest in direct.items() if key not in (29, 30, 32)]
    seen = set()
    candidate = None
    while frontier:
        key = frontier.pop(0)
        if key in seen:
            continue
        seen.add(key)
        kind, digest = key
        raw = visit(key)
        if kind == 17:
            profile, manifest, lengths = _candidate_inventory(data, roots.artifact, rules, digest, baseline.profile)
            chunks = {}
            for chunk, length in lengths:
                r = Reader(visit((16, chunk)), 262149)
                r.version()
                chunks[chunk] = r.blob(262144)
                require(len(chunks[chunk]) == length, "migration chunk length")
                r.finish()
            candidate = Model.restore(profile, manifest, chunks)
        elif kind == 35:
            require(any(bytes.fromhex(pin) == digest and len(raw) == size for size, pin in PINS), "tokenizer file length")
        else:
            frontier.extend(_edges(kind, raw, versions=roots.versions, manifest_version=baseline.profile.format))
    live = {key: len(raw) for staged in book.staged.values() for key, raw in staged.data.items() if key not in active}
    live.update((key, len(raw)) for key, raw in data.items() if key not in active)
    require(postings.stage.fits(live) and postings.stage.fits({key: len(raw) for key, raw in data.items()}),
            "staged object capacity")
    caps = Caps(work=MAX_U128, positions=MAX_U128, raw=MAX_U128, payload=MAX_U128,
                rate=(settings[7, "BaseMin"][0], settings[7, "BaseMax"][0]),
                target=(settings[6, "Floor"][0], settings[6, "TargetMax"][0]), text=settings[4, "TextBytes"][0])
    debits = getattr(postings.objects, "debits", {})
    admission = {key: debits.get(key) or book.active_admission[key] for key in data
                 if key in debits or key in book.active_admission}
    return FoundingProposal(H("proposal", proposal), rules, book.exams.base.id, roots.successor, direct[32],
                            MappingProxyType(settings), MappingProxyType(data), catalog, caps, candidate, admission)


def filing_fits(table, signed_bytes, units, *, large=False):
    """08 standalone signed envelope and billed block capacity for a protected action."""
    return (table[6, "BlockTx"][0] >= 1
            and signed_bytes <= table[8, "LargeTxBytes" if large else "SignedTxBytes"][0]
            and units <= min(table[8, "TxUnits"][0], table[7, "FeeLimit"][0]))


def forward(model, caps=Caps(), historical_jobs=()):
    from .capacity import keep, layout_prices

    panel, _ = layout_prices(model.profile)
    shortest = min(t.length(i) * 4 for t in model.profile.layout
                   if len(t.shape) == 1 and ".mlp.gate." not in t.name
                   for i in range(t.count))
    require(caps.payload >= 76 and caps.text >= 4, "forward payload")
    require(caps.fits(keep(panel, max(historical_jobs, default=0)), 1, 2 * shortest), "forward")
    return panel, shortest


def rejection_digest(parent, proposal):
    """10 §5. Keep the full digest even though only its low word goes on the wire."""
    used = {bytes(4), *(c.digest[:4] for c in parent.splits if c.height <= parent.height)}
    return fork_digest(parent.net, parent.height+1, proposal, used)


WINDOW = 2016
PRINCIPAL = 10000000000


@dataclass(frozen=True)
class ProposalState:
    id: bytes
    bit: int
    start: int
    timeout: int
    successor: bytes
    artifact: bytes | None
    status: int = 0
    yes: int = 0
    total: int = 0
    lock: int | None = None
    refunded: bool = False
    streak: int = 0

    @property
    def activation(self):
        return None if self.lock is None else self.lock+WINDOW

    def encode(self):
        return (self.id + u8(self.bit) + u8(self.status) + u64(self.start) + u128(self.yes) + u128(self.total)
                + u8(self.streak) + option(u64(self.lock) if self.lock else None)
                + option(u64(self.activation) if self.lock else None) + u8(self.refunded))


def proposal_state(book, rules):
    return V1+rules+seq((row.encode() for _, row in sorted(book.proposals.items())), 32)


def terms(book):
    """10 §3 bootstrap period and sustained-support count: the two fixed
    founding rows, or bootstrap 0 and streak 1 for a table without them."""
    from .parameters import defaults
    settings = book.settings if book.settings is not None else defaults()
    bootstrap = settings.get((10, "UpgradeBootstrap"), (0,))[0]
    streak = settings.get((10, "UpgradeStreak"), (1,))[0]
    return bootstrap, streak


def _check_posting(book, h, rules, proposal):
    r = Reader(proposal)
    r.version()
    kind = r.tag((0, 1, 2))
    r.string(120)
    spec, base, successor = r.take(32), r.take(32), r.take(32)
    artifact = r.option(lambda: r.take(32))
    require((artifact is not None) == (kind == 2) and base == rules and successor != rules)
    hashes = r.items(lambda: r.take(32), 64, 32, ordered_set=True)
    require(spec in hashes and successor in hashes and (artifact is None or artifact in hashes))
    bit, start, timeout = r.uint(1), r.uint(8), r.uint(8)
    require(r.uint(4) == 1 and bit < 32 and bit not in book.proposals)
    r.finish()
    require(start % WINDOW == timeout % WINDOW == 1 and h+WINDOW <= start < timeout <= h+27*WINDOW
            and timeout+WINDOW < 2**64, "proposal interval")
    bootstrap, streak = terms(book)
    require(h > bootstrap, "upgrade bootstrap period")
    require(timeout - start >= streak*WINDOW, "sustained support interval")
    pid = H("proposal", proposal)
    require(pid not in book.seen and not any(p.lock for p in book.proposals.values()))
    return pid, bit, start, timeout, successor, artifact


def install(book, author, h, rules, proposal, *, rate=1000):
    """Apply the local posting checks and install on the caller's action copy."""
    from .ledger import state_key
    pid, bit, start, timeout, successor, artifact = _check_posting(book, h, rules, proposal)
    reserve = rate*(32+66+32+len(proposal)+16)
    account = book.accounts[author]
    require(0 < rate and reserve+PRINCIPAL <= account.balance)
    value = V1+author+u128(rate)+u128(reserve)+author+proposal+u128(PRINCIPAL)
    book.accounts[author] = replace(account, balance=account.balance-reserve-PRINCIPAL, locked=account.locked+reserve)
    book.values[15, pid] = value
    book.proposals[bit] = ProposalState(pid, bit, start, timeout, successor, artifact)
    book.seen.add(pid)
    return state_key(15, pid)


def _release(book, pid):
    value = book.values.pop((15, pid))
    require(value[-16:] == u128(0))
    author, reserve = value[2:34], int.from_bytes(value[50:66], "little")
    account = book.accounts[author]
    require(account.locked >= reserve)
    book.accounts[author] = replace(account, balance=account.balance+reserve, locked=account.locked-reserve)


def _retire(book, h, row, outcome):
    staged = book.staged.get(row.id)
    if staged and outcome == 0 and book.safety_terms is not None:
        from .rewards import Terms

        require(Terms.from_settings(staged.settings, finality=staged.settings[6, "Finality"][0]) == book.safety_terms,
                "immutable founding terms")
    del book.proposals[row.bit]
    book.staged.pop(row.id, None)
    if staged and outcome == 0:
        book.active_data = {key: raw for key, raw in staged.data.items() if key[0] not in (16, 17, 45, 46)}
        book.active_admission = {key: debit for key, debit in staged.admission.items() if key in book.active_data}
        book.parameters = staged.parameters
        book.settings = staged.settings
    book.upgrade_receipts[row.id] = V1+u64(h)+row.id+u8(outcome)
    if book.values[15, row.id][-16:] == u128(0):
        _release(book, row.id)


def scheduled(book, h):
    rows = [row for row in book.proposals.values() if row.activation == h]
    require(len(rows) <= 1, "ambiguous activation")
    return rows[0] if rows else None


def activate(book, h, transition):
    row = scheduled(book, h)
    require((row is None) == (transition is None), "scheduled activation")
    if row:
        require(transition.proposal == row.id and transition.artifact == row.artifact,
                "scheduled activation")
        require(transition.outcome != 0 or transition.rules == row.successor)
        require(book.values[15, row.id][-16:] == u128(0))
        checked = book.staged.get(row.id)
        if checked is not None and transition.outcome == 0:
            checked.require_supported_families()
        _retire(book, h, row, transition.outcome)


def due(book, h):
    """Space 15 precedes 17. Process each due subject once in derived key order."""
    burned = 0
    for height, key in sorted(book.proposal_due):
        if height > h:
            break
        require(height == h)
        pid = book.proposal_due.pop((h, key))
        value = book.values[15, pid]
        author = value[2:34]
        require(value[-16:] == u128(PRINCIPAL))
        event_key = u64(h)+u8(15)+key
        event = book.values[21, event_key]
        book._safety_write(21, event_key, None)
        if event == V1+u8(3)+u128(PRINCIPAL)+author:
            book.credit(author, PRINCIPAL)
        else:
            require(event == V1+u8(4)+u128(PRINCIPAL)+Z)
            burned += PRINCIPAL
        book._safety_write(15, pid, value[:-16]+u128(0))
        if pid in book.upgrade_receipts:
            _release(book, pid)
            book._safety_touched.add((1, author))
    return burned


def started(book):
    return {i: row.id for i, row in book.proposals.items() if row.status == 1}


def start(book, h):
    for bit, row in book.proposals.items():
        if row.status == 0 and row.start == h:
            book.proposals[bit] = replace(row, status=1)


def finish(book, h, votes, mask):
    """Half-open work-block voting. Close the deciding window before checking timeout."""
    from .ledger import state_key
    counts = {row.id: (row.yes, row.total) for row in book.proposals.values()}
    counted = tally(started(book), counts, votes, mask)
    if h % WINDOW == 0:
        boundary = h+1
        closing = [row for row in book.proposals.values() if row.status == 1]
        require(all(row.start+WINDOW == boundary for row in closing), "vote boundary")
        # Sustained support: a qualifying window extends the streak, any other ends it.
        streaks = {row.id: row.streak+1 if threshold(counted[row.id]) else 0 for row in closing}
        needed = max(1, terms(book)[1])
        winner = min((row for row in closing if streaks[row.id] >= needed),
                     key=lambda row: (-counted[row.id][0], row.id), default=None)
    else:
        winner = None
    for bit, row in book.proposals.items():
        if row.status == 1:
            yes, total = counted[row.id]
            book.proposals[bit] = replace(row, yes=yes, total=total)
    if h % WINDOW:
        return
    for bit, row in book.proposals.items():
        if row.status == 1:
            book.proposals[bit] = replace(row, streak=min(streaks[row.id], 255))
    winner = winner.id if winner is not None else None
    for bit, row in sorted(book.proposals.items()):
        if row.status == 2:
            continue
        timed_out = row.timeout == boundary
        refund = winner is not None or (row.total > 0 and row.yes >= row.total//10 + bool(row.total%10))
        if not row.refunded and (refund or timed_out):
            key = state_key(15, row.id)
            recipient = book.values[15, row.id][2:34] if refund else Z
            book.values[21, u64(boundary)+u8(15)+key] = V1+u8(3 if refund else 4)+u128(PRINCIPAL)+recipient
            book.proposal_due[boundary, key] = row.id
        if row.id == winner:
            book.proposals[bit] = replace(row, status=2, lock=boundary, refunded=True, yes=0, total=0)
        elif winner or timed_out:
            _retire(book, h, row, 2 if winner else 1)
        elif row.status == 1:
            book.proposals[bit] = replace(row, start=boundary, yes=0, total=0, refunded=row.refunded or refund)


class StageOverflow(ValueError):
    """An aggregate staging excess prevents selection, including across reverted lists."""


@dataclass(frozen=True)
class Propose:
    proposal: bytes

    def encode(self):
        return u8(50)+self.proposal

    @classmethod
    def read(cls, r):
        start = r.pos
        r.version()
        r.tag(range(3))
        r.string(120)
        r.take(96)
        r.option(lambda: r.take(32))
        r.items(lambda: r.take(32), 64, 32, True)
        r.take(21)
        return cls(r.range_bytes(start, r.pos))


class Postings:
    def __init__(self, network=None, objects=None, rules=None, book=None, *, baseline=None, prefetch=None):
        self.network = network
        self.objects = objects or {}
        self.rules = rules
        self.baseline = baseline
        self.catalogs = {}
        self.active_copies = None
        self.prefetch = prefetch
        self.deferred = set()
        self.stage = Stage(tuple(book.parameter(10, key) for key in ("StageBytes", "StageObjects", "StageParts"))
                           if book is not None else (1 << 45, 1 << 29, 570425344))

    def prepare(self, book, proposal, rules):
        from .staging import prepare_catalog
        if book.parameter(6, "Version") == 8:
            return
        prepare_catalog(self, book, proposal, self.rules or rules)

    def prepare_speculatively(self, book, proposal, rules, height):
        from .staging import StagingCapacity, prepare_catalog

        rules = self.rules or rules
        if book.parameter(6, "Version") == 8:
            return
        try:
            _check_posting(book, height, rules, proposal)
        except ValueError:
            return
        try:
            prepare_catalog(self, book, proposal, rules, speculative=self.prefetch is not None)
        except StagingCapacity:
            self.deferred.add(proposal)

    def post(self, book, action, author, h, p):
        if not p:
            raise Pending("10 §2.1 posting parent")
        rules = self.rules or p.rules
        install(book, author, h, rules, action.proposal, rate=book.deposit_rate())
        if action.proposal in self.deferred:
            self.prepare(book, action.proposal, rules)
            self.deferred.remove(action.proposal)
        pid = H("proposal", action.proposal)
        if book.parameter(6, "Version") == 8:
            checked = validate_founding(self, book, p, action.proposal, rules)
        else:
            from .staging import validate
            checked = validate(self, book, p, action.proposal, rules)
        checked.preflight(p, book, h, baseline=self.baseline)
        book.staged[pid] = checked
